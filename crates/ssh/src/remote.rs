//! Exec channels on an established connection: probe (§4), sudo check (§9),
//! and the long-lived collector (§2). Each is one more channel on the same
//! SSH connection.

use std::time::{Duration, Instant};

use russh::ChannelMsg;
use russh::client::{self, Handle};
use secrecy::{ExposeSecret, SecretString};
use sw_core::FrameDecoder;
use sw_core::frame::Frame;
use sw_core::parse::{Probe, parse_probe};
use tokio::sync::mpsc::UnboundedSender;

use crate::api::{EventKind, Throttle};
use crate::collector;
use crate::pipeline::Pipeline;

const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const SUDO_TIMEOUT: Duration = Duration::from_secs(20);
/// Probe output larger than this is not a probe.
const PROBE_MAX: usize = 16 * 1024;
/// Packets arriving this close together reach the UI as one batch (one repaint).
const COALESCE: Duration = Duration::from_millis(30);

pub(crate) type Writer = russh::ChannelWriteHalf<client::Msg>;

/// Run `probe.sh` and parse its `key=value` output. When it doesn't run to the end (no POSIX
/// shell: cmd.exe or PowerShell answered) or ran in a POSIX shell on Windows, ask the Windows
/// probe (protocol §18); only its own `os_family=windows` makes the host a Windows host.
pub(crate) async fn run_probe<H: client::Handler>(h: &Handle<H>) -> Result<Probe, String> {
    let posix = run_posix_probe(h).await;
    if posix
        .as_ref()
        .is_ok_and(|p| p.complete && !p.posix_on_windows)
    {
        return posix;
    }
    let win = run_exec(
        h,
        &collector::win::bootstrap(""),
        Some(&collector::win::stdin(collector::win::PROBE)),
        None,
        PROBE_TIMEOUT,
        PROBE_MAX,
    )
    .await
    .map(|(out, _)| parse_probe(&out));
    match win {
        Ok(w) if w.windows && w.complete => Ok(w),
        _ => posix,
    }
}

async fn run_posix_probe<H: client::Handler>(h: &Handle<H>) -> Result<Probe, String> {
    let fut = async {
        let mut ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
        ch.exec(false, collector::PROBE_COMMAND)
            .await
            .map_err(|e| e.to_string())?;
        ch.data(collector::PROBE.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        ch.eof().await.map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    out.extend_from_slice(&data);
                    if out.len() > PROBE_MAX {
                        return Err("probe output too large".to_owned());
                    }
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok(parse_probe(&String::from_utf8_lossy(&out)))
    };
    tokio::time::timeout(PROBE_TIMEOUT, fut)
        .await
        .map_err(|_| "probe timed out".to_owned())?
}

/// `sudo -S -k -p "" true` with the password as the only stdin line.
/// Ok(true) = accepted. The password never touches argv or the environment.
pub(crate) async fn verify_sudo<H: client::Handler>(
    h: &Handle<H>,
    password: &SecretString,
) -> Result<bool, String> {
    let fut = async {
        let mut ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
        ch.exec(false, collector::SUDO_VERIFY_COMMAND)
            .await
            .map_err(|e| e.to_string())?;
        let mut line = Vec::with_capacity(password.expose_secret().len() + 1);
        line.extend_from_slice(password.expose_secret().as_bytes());
        line.push(b'\n');
        let sent = ch.data(&line[..]).await;
        line.iter_mut().for_each(|b| *b = 0);
        sent.map_err(|e| e.to_string())?;
        ch.eof().await.map_err(|e| e.to_string())?;
        let mut status = None;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok(status == Some(0))
    };
    tokio::time::timeout(SUDO_TIMEOUT, fut)
        .await
        .map_err(|_| "sudo check timed out".to_owned())?
}

pub(crate) enum CollectorMsg {
    Rtt(u32),
    /// A watched unit changed state (Live service mode).
    UnitEvent,
    /// Last journal position seen (for resuming after a reconnect).
    JournalCursor(String),
    /// A log channel ended; `reason` = its stderr when it produced nothing.
    LogEnded {
        generation: u64,
        reason: Option<String>,
    },
    WatcherEnded {
        generation: u64,
    },
    /// Monitoring bytes per second over the last window.
    Overhead(f64),
    Ended {
        generation: u64,
    },
}

/// Start the collector channel. Frames are parsed on this (net) thread by the
/// reader task; the UI receives ready-to-draw events, one wake-up per chunk.
/// How to launch a collector.
pub(crate) struct Launch {
    pub throttle: Throttle,
    pub privilege: collector::Priv,
    pub password: Option<SecretString>,
    pub generation: u64,
    /// Shared clock for PING/PONG round-trip times.
    pub clock: Instant,
    /// Windows host: the PowerShell collector (protocol §18).
    pub windows: bool,
}

pub(crate) async fn start_collector<H: client::Handler>(
    h: &Handle<H>,
    launch: Launch,
    emit: impl Fn(Vec<EventKind>) + Send + 'static,
    msgs: UnboundedSender<CollectorMsg>,
) -> Result<Writer, String> {
    let Launch {
        throttle,
        privilege,
        password,
        generation,
        clock,
        windows,
    } = launch;
    let ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
    if windows {
        // Elevated administrator = "root"; there is no password to pass on Windows.
        let admin = privilege == collector::Priv::Root;
        ch.exec(
            false,
            collector::win::launch_collector(throttle.tiers(), admin),
        )
        .await
        .map_err(|e| e.to_string())?;
        ch.data(collector::win::stdin(collector::win::COLLECTOR).as_bytes())
            .await
            .map_err(|e| e.to_string())?;
    } else {
        start_posix_collector(&ch, throttle, privilege, password).await?;
    }
    let (mut read, write) = ch.split();
    tokio::spawn(async move {
        let mut dec = FrameDecoder::new();
        let mut pipe = Pipeline::new();
        let mut frames = Vec::new();
        let mut window = (Instant::now(), 0usize);
        let mut open = true;
        while open {
            // Block for the first packet, then gather whatever follows within
            // COALESCE: bash writes each section separately, and one tick should
            // cost the UI one wake-up, not one per packet.
            let mut msg = read.wait().await;
            let mut out = Vec::new();
            loop {
                match msg {
                    None | Some(ChannelMsg::Close) => {
                        open = false;
                        break;
                    }
                    Some(ChannelMsg::Data { data }) => {
                        window.1 += data.len();
                        dec.push(&data, &mut frames);
                        for f in frames.drain(..) {
                            if let Frame::Pong(n) = f {
                                let now = clock.elapsed().as_millis() as u64;
                                let rtt = now.saturating_sub(n).min(u32::MAX as u64) as u32;
                                let _ = msgs.send(CollectorMsg::Rtt(rtt));
                            } else {
                                pipe.on_frame(f, &mut out);
                            }
                        }
                    }
                    Some(_) => {}
                }
                match tokio::time::timeout(COALESCE, read.wait()).await {
                    Ok(next) => msg = next,
                    Err(_) => break,
                }
            }
            if let Some(proto) = pipe
                .protocol
                .take()
                .filter(|&p| p > sw_core::frame::PROTOCOL_VERSION)
            {
                out.push(EventKind::Error(format!(
                    "Collector protocol {proto} is newer than this app understands"
                )));
            }
            if !out.is_empty() {
                emit(out);
            }
            let elapsed = window.0.elapsed();
            if elapsed >= Duration::from_secs(5) {
                let _ = msgs.send(CollectorMsg::Overhead(
                    window.1 as f64 / elapsed.as_secs_f64(),
                ));
                window = (Instant::now(), 0);
            }
        }
        let _ = msgs.send(CollectorMsg::Ended { generation });
    });
    Ok(write)
}

/// bash collector: exec, the sudo password line when needed, then the script.
async fn start_posix_collector<S>(
    ch: &russh::Channel<S>,
    throttle: Throttle,
    privilege: collector::Priv,
    password: Option<SecretString>,
) -> Result<(), String>
where
    S: From<(russh::ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    ch.exec(false, collector::launch_command(throttle, privilege))
        .await
        .map_err(|e| e.to_string())?;
    // sudo -S reads the password line first; bash then reads the script (D-029).
    if privilege == collector::Priv::Password {
        let pw = password.ok_or("no sudo password held")?;
        send_secret_line(ch, &pw).await?;
    }
    ch.data(collector::SCRIPT.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Write one control line; errors mean the channel is gone (the reader reports it).
pub(crate) async fn send_line(w: &Writer, line: &str) {
    let mut b = Vec::with_capacity(line.len() + 1);
    b.extend_from_slice(line.as_bytes());
    b.push(b'\n');
    let _ = w.data_bytes(b).await;
}

/// Write `secret\n` to a channel, wiping the temporary buffer afterwards.
async fn send_secret_line<S>(ch: &russh::Channel<S>, secret: &SecretString) -> Result<(), String>
where
    S: From<(russh::ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    let mut line = Vec::with_capacity(secret.expose_secret().len() + 1);
    line.extend_from_slice(secret.expose_secret().as_bytes());
    line.push(b'\n');
    let r = ch.data(&line[..]).await.map_err(|e| e.to_string());
    line.iter_mut().for_each(|b| *b = 0);
    r
}

/// One-shot command: optional secret line on stdin, then EOF. Returns stdout
/// (capped) and the exit status. Used for the unit list, discovery and actions.
pub(crate) async fn run_exec<H: client::Handler>(
    h: &Handle<H>,
    command: &str,
    script: Option<&str>,
    secret: Option<&SecretString>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(String, Option<u32>), String> {
    let fut = async {
        let mut ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
        ch.exec(false, command).await.map_err(|e| e.to_string())?;
        if let Some(sc) = script {
            ch.data(sc.as_bytes()).await.map_err(|e| e.to_string())?;
        }
        if let Some(s) = secret {
            send_secret_line(&ch, s).await?;
        }
        ch.eof().await.map_err(|e| e.to_string())?;
        let (mut out, mut status) = (Vec::new(), None);
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } if out.len() < max_bytes => out.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        out.truncate(max_bytes);
        Ok((String::from_utf8_lossy(&out).into_owned(), status))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// Live service mode: follow systemd's messages about the watched units; every
/// chunk of output becomes one `UnitEvent`.
pub(crate) async fn start_unit_watcher<H: client::Handler>(
    h: &Handle<H>,
    command: String,
    secret: Option<SecretString>,
    generation: u64,
    msgs: UnboundedSender<CollectorMsg>,
) -> Result<Writer, String> {
    let ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
    ch.exec(false, command).await.map_err(|e| e.to_string())?;
    if let Some(s) = &secret {
        send_secret_line(&ch, s).await?;
    }
    let (mut read, write) = ch.split();
    tokio::spawn(async move {
        while let Some(msg) = read.wait().await {
            match msg {
                ChannelMsg::Data { .. } => {
                    let _ = msgs.send(CollectorMsg::UnitEvent);
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = msgs.send(CollectorMsg::WatcherEnded { generation });
    });
    Ok(write)
}

/// What a log channel carries and how its lines map to the host's source list.
pub(crate) enum LogBackend {
    /// unit name → source index
    Journal(std::collections::HashMap<String, u16>),
    /// (path, source index, preset) per tailed file
    Files(Vec<(String, u16, sw_core::logs::Preset)>),
}

/// Start one log channel (journal, files, or sudo files). Lines are parsed on
/// this thread and reach the UI in coalesced batches.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_log_channel<H: client::Handler>(
    h: &Handle<H>,
    command: String,
    secret: Option<SecretString>,
    input: Option<String>,
    backend: LogBackend,
    generation: u64,
    emit: impl Fn(Vec<EventKind>) + Send + 'static,
    msgs: UnboundedSender<CollectorMsg>,
) -> Result<Writer, String> {
    use sw_core::logs::{Level, LogLine, TailParser, detect_level, parse_journal_line};
    let ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
    ch.exec(false, command).await.map_err(|e| e.to_string())?;
    if let Some(s) = &secret {
        send_secret_line(&ch, s).await?;
    }
    // Windows log reader: the script, then its source list (protocol §18).
    if let Some(i) = &input {
        ch.data(i.as_bytes()).await.map_err(|e| e.to_string())?;
    }
    let (mut read, write) = ch.split();
    tokio::spawn(async move {
        let mut tail = match &backend {
            LogBackend::Files(f) => Some(TailParser::new(f.iter().map(|x| x.0.clone()).collect())),
            LogBackend::Journal(_) => None,
        };
        let mut partial = Vec::new();
        let mut stderr = String::new();
        let mut any = false;
        let mut open = true;
        while open {
            let mut msg = read.wait().await;
            let mut lines: Vec<LogLine> = Vec::new();
            // Parsed requests from access logs, for the Traffic tab (parsed here, not in the UI).
            let mut hits: Vec<(i64, u16, sw_core::logs::AccessHit)> = Vec::new();
            let mut cursor = None;
            loop {
                match msg {
                    None | Some(ChannelMsg::Close) => {
                        open = false;
                        break;
                    }
                    Some(ChannelMsg::Data { data }) => {
                        partial.extend_from_slice(&data);
                        // Only complete lines; a partial one waits for the next packet.
                        let upto = partial
                            .iter()
                            .rposition(|&b| b == b'\n')
                            .map_or(0, |i| i + 1);
                        let complete: Vec<u8> = partial.drain(..upto).collect();
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis() as i64);
                        for raw in String::from_utf8_lossy(&complete).lines() {
                            match &backend {
                                LogBackend::Journal(units) => {
                                    let Some(e) = parse_journal_line(raw) else {
                                        continue;
                                    };
                                    let src =
                                        units.get(&e.unit).or_else(|| units.get(&e.about_unit));
                                    let Some(&source) = src else { continue };
                                    if !e.cursor.is_empty() {
                                        cursor = Some(e.cursor.clone());
                                    }
                                    lines.push(LogLine {
                                        ts_ms: if e.ts_us > 0 {
                                            (e.ts_us / 1000) as i64
                                        } else {
                                            now_ms
                                        },
                                        source,
                                        level: Level::from_priority(e.priority),
                                        msg: e.message,
                                    });
                                }
                                LogBackend::Files(files) => {
                                    let Some((i, text)) = tail.as_mut().and_then(|t| t.line(raw))
                                    else {
                                        continue;
                                    };
                                    let (path, source, preset) = &files[i];
                                    if sw_core::logs::is_access_log(path)
                                        && let Some(h) = sw_core::logs::parse_access(text)
                                    {
                                        hits.push((now_ms, *source, h));
                                    }
                                    lines.push(LogLine {
                                        ts_ms: now_ms,
                                        source: *source,
                                        level: detect_level(*preset, text),
                                        msg: text.to_owned(),
                                    });
                                }
                            }
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) if stderr.len() < 2048 => {
                        stderr.push_str(&String::from_utf8_lossy(&data));
                    }
                    Some(_) => {}
                }
                match tokio::time::timeout(COALESCE, read.wait()).await {
                    Ok(next) => msg = next,
                    Err(_) => break,
                }
            }
            if let Some(c) = cursor {
                let _ = msgs.send(CollectorMsg::JournalCursor(c));
            }
            if !lines.is_empty() {
                any = true;
                let mut ev = vec![EventKind::Logs(lines)];
                if !hits.is_empty() {
                    ev.push(EventKind::Access(hits));
                }
                emit(ev);
            }
        }
        let reason = (!any && !stderr.trim().is_empty())
            .then(|| stderr.trim().lines().next().unwrap_or("").to_owned());
        let _ = msgs.send(CollectorMsg::LogEnded { generation, reason });
    });
    Ok(write)
}
