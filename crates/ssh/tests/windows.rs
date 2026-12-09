//! The real Windows scripts (`collector/windows/*.ps1`) under the real Windows PowerShell,
//! launched with the exact bootstrap command the client sends to a Windows server, and
//! read back through the client's own decoder, pipeline and parsers (protocol §18).
//! Windows only (CI's Windows runner and Windows dev machines).
#![cfg(windows)]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use sw_core::{Frame, FrameDecoder, Section};
use sw_ssh::api::EventKind;
use sw_ssh::collector::win;
use sw_ssh::pipeline::Pipeline;

/// Start `command` (as the server's shell would) with `input` on stdin; stdin stays open.
fn spawn(command: &str, input: &str) -> (Child, ChildStdin, Receiver<Vec<u8>>) {
    let mut args = command.split(' ');
    let exe = args.next().unwrap();
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("powershell.exe");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    stdin.flush().unwrap();
    let mut out = child.stdout.take().unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 65536];
        while let Ok(n) = out.read(&mut b) {
            if n == 0 || tx.send(b[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    (child, stdin, rx)
}

/// A one-shot script: everything it printed, once it exited.
fn one_shot(args: &str, script: &str) -> Vec<u8> {
    let (mut child, stdin, rx) = spawn(&win::bootstrap(args), &win::stdin(script));
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut out = Vec::new();
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(b) => out.extend(b),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(_) => {}
        }
    }
    let _ = child.kill();
    out
}

#[test]
fn probe_says_windows() {
    let out = one_shot("", win::PROBE);
    let p = sw_core::parse::parse_probe(&String::from_utf8_lossy(&out));
    assert!(p.windows && p.complete, "{p:?}");
    assert!(p.os.starts_with("windows:"));
    assert!(p.bash.is_none() && !p.sudo);
}

struct Collector {
    child: Child,
    stdin: ChildStdin,
    out: Receiver<Vec<u8>>,
    dec: FrameDecoder,
    pipe: Pipeline,
    events: Vec<EventKind>,
    errors: Vec<(Section, String)>,
}

impl Collector {
    fn start() -> Self {
        let cmd = win::launch_collector((1, 2, 3), false);
        let (child, stdin, out) = spawn(&cmd, &win::stdin(win::COLLECTOR));
        Self {
            child,
            stdin,
            out,
            dec: FrameDecoder::new(),
            pipe: Pipeline::new(),
            events: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn send(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Read for `secs`, decoding frames the way the client does.
    fn read(&mut self, secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut frames = Vec::new();
        while Instant::now() < deadline {
            if let Ok(b) = self.out.recv_timeout(Duration::from_millis(100)) {
                self.dec.push(&b, &mut frames);
                for f in frames.drain(..) {
                    if let Frame::Err { section, code, .. } = &f {
                        self.errors.push((*section, code.clone()));
                    }
                    self.pipe.on_frame(f, &mut self.events);
                }
            }
        }
    }

    fn has(&self, f: impl Fn(&EventKind) -> bool) -> bool {
        self.events.iter().any(f)
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

#[test]
fn collector_sections_parse() {
    let mut c = Collector::start();
    c.send("SVC Dnscache EventLog no_such_service");
    c.send("PING 42");
    // PowerShell starts in a second or two; the fast tier is 1 s here.
    c.read(14);
    let ev = |name: &str| {
        c.events
            .iter()
            .filter(|e| format!("{e:?}").starts_with(name))
            .count()
    };
    let st = c.events.iter().find_map(|e| match e {
        EventKind::Static(s) => Some(s.clone()),
        _ => None,
    });
    let st = st.expect("static");
    assert!(
        st.cpus > 0 && st.mem_total > 0 && st.os.contains("Windows"),
        "{st:?}"
    );
    // CPU needs two samples for a percentage.
    assert!(
        c.has(|e| matches!(e, EventKind::Cpu(s) if s.total >= 0.0 && s.total <= 100.0)),
        "cpu: {}",
        ev("Cpu")
    );
    assert!(c.has(|e| matches!(e, EventKind::Mem(m) if m.total > 0 && m.used <= m.total)));
    assert!(c.has(|e| matches!(e, EventKind::Net(_))), "net");
    assert!(c.has(|e| matches!(e, EventKind::DiskIo(_))), "dio");
    assert!(c.has(|e| matches!(e, EventKind::Mounts(m) if m.iter().any(|x| x.mount.ends_with(":\\") && x.size > 0))));
    assert!(c.has(
        |e| matches!(e, EventKind::Processes(p) if !p.is_empty() && p.iter().all(|x| x.pid > 0))
    ));
    assert!(c.has(|e| matches!(e, EventKind::Listeners(_))), "ports");
    assert!(c.has(|e| matches!(e, EventKind::Conns(_))), "conns");
    assert!(c.has(|e| matches!(e, EventKind::Scheduled(_))), "timers");
    // Watched services: a running one, an existing one, and one that doesn't exist.
    let svc = c
        .events
        .iter()
        .rev()
        .find_map(|e| match e {
            EventKind::Services(s) => Some(s.clone()),
            _ => None,
        })
        .expect("services");
    assert_eq!(svc.len(), 3, "{svc:?}");
    let dns = svc.iter().find(|s| s.id == "Dnscache").unwrap();
    assert_eq!(dns.active, sw_core::model::ActiveState::Active);
    assert!(dns.main_pid > 0);
    assert_eq!(
        svc.iter().find(|s| s.id == "no_such_service").unwrap().sub,
        "not-found"
    );
    // Not elevated here: the firewall and failed logons need an administrator; no fail2ban.
    let elevated =
        sw_core::parse::parse_probe(&String::from_utf8_lossy(&one_shot("", win::PROBE))).is_root();
    if !elevated {
        assert!(
            c.errors.contains(&(Section::Fw, "needs-sudo".into())),
            "{:?}",
            c.errors
        );
        assert!(c.errors.contains(&(Section::Auth, "needs-sudo".into())));
    }
    assert!(c.errors.contains(&(Section::F2b, "missing".into())));
    // Crons start OFF (as on Linux); on Windows they are "missing" once asked for.
    c.send("ON cron");
    c.send("NOW cron");
    c.read(3);
    assert!(
        c.errors.contains(&(Section::Cron, "missing".into())),
        "{:?}",
        c.errors
    );
    // Garbage and injection attempts are ignored; QUIT ends it.
    c.send("SVC a'b $(Stop-Computer) ;x");
    c.send("TIER fast abc");
    c.send("NOW ../../etc");
    c.send("QUIT");
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) {
        if c.child.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("QUIT did not end the collector");
}

#[test]
fn collector_ends_when_stdin_closes() {
    let cmd = win::launch_collector((1, 2, 3), false);
    let (mut child, stdin, _out) = spawn(&cmd, &win::stdin(win::COLLECTOR));
    std::thread::sleep(Duration::from_secs(4));
    drop(stdin);
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    panic!("the collector kept running after EOF");
}

#[test]
fn lists_and_listing() {
    let units =
        sw_core::windows::parse_units(&String::from_utf8_lossy(&one_shot("'units'", win::LIST)));
    assert!(
        units.iter().any(|u| u.name == "Dnscache"),
        "{} units",
        units.len()
    );
    let logs =
        sw_core::windows::parse_discovery(&String::from_utf8_lossy(&one_shot("'logs'", win::LIST)));
    assert!(
        logs.iter()
            .any(|l| l.kind == "eventlog" && l.target == "System"),
        "{logs:?}"
    );

    let drives = sw_core::files::parse_listing(&one_shot("'/'", win::LS)).unwrap();
    assert_eq!(drives.path, "/");
    assert!(drives.entries.iter().any(|e| e.name == "C:" && e.is_dir));
    let home = sw_core::files::parse_listing(&one_shot("''", win::LS)).unwrap();
    assert!(
        home.path.starts_with("/C:/") || home.path.len() > 3,
        "{}",
        home.path
    );
    assert!(sw_core::windows::win_path(&home.path).is_some());
    let missing = sw_core::files::parse_listing(&one_shot("'/C:/no/such/dir'", win::LS));
    assert_eq!(missing.unwrap_err(), "No such directory");
}

#[test]
fn log_reader_streams_files_and_event_logs() {
    let dir = std::env::temp_dir().join(format!("sw-winlogs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("app.log");
    std::fs::write(&file, "old 1\r\nold 2\n").unwrap();
    let path = file.to_string_lossy().replace('\\', "/");
    let sources =
        sw_core::windows::log_sources_input(&["System".into()], std::slice::from_ref(&path));
    let input = format!("{}{sources}", win::stdin(win::LOGS));
    let (mut child, _stdin, rx) = spawn(&win::bootstrap("5"), &input);
    let mut out = Vec::new();
    let read = |secs: u64, out: &mut Vec<u8>| {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if let Ok(b) = rx.recv_timeout(Duration::from_millis(100)) {
                out.extend(b);
            }
        }
    };
    read(8, &mut out);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(b"new line\n")
        .unwrap();
    read(5, &mut out);
    let _ = child.kill();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out);
    // Event log records: journal JSON the client's parser reads, at most the backlog.
    let events: Vec<_> = text
        .lines()
        .filter_map(sw_core::logs::parse_journal_line)
        .collect();
    // A busy machine (CI) logs new System events during the test, and those follow the
    // backlog of 5: so check order and no repeats, and that the backlog stayed bounded.
    assert!(
        !events.is_empty() && events.len() < 50,
        "{} events",
        events.len()
    );
    let ids: Vec<u64> = events
        .iter()
        .filter_map(|e| e.cursor.strip_prefix("System#")?.parse().ok())
        .collect();
    assert_eq!(
        ids.len(),
        events.len(),
        "every record has a System#<id> cursor"
    );
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
    assert!(events.iter().all(|e| e.unit == "System" && e.ts_us > 0));
    // The file: tail-style, CRLF trimmed, new lines followed.
    let mut tail = sw_core::logs::TailParser::new(vec![path.clone()]);
    let lines: Vec<&str> = text
        .lines()
        .filter_map(|l| tail.line(l).map(|x| x.1))
        .collect();
    let file_lines: Vec<&&str> = lines
        .iter()
        .filter(|l| l.starts_with("old") || l.starts_with("new"))
        .collect();
    assert_eq!(file_lines, [&"old 1", &"old 2", &"new line"], "{text}");
}

#[test]
fn actions_report_success_and_failure() {
    use sw_core::actions::Action;
    // A harmless action that fails (no such process) and one that succeeds.
    let fail = sw_core::windows::action_script(&Action::Kill {
        pid: 999_999,
        force: true,
    })
    .unwrap();
    let (mut c, stdin, rx) = spawn(&win::bootstrap(""), &win::stdin(&fail));
    drop(stdin);
    let status = c.wait().unwrap();
    let out: Vec<u8> = rx.try_iter().flatten().collect();
    assert_eq!(status.code(), Some(1), "{}", String::from_utf8_lossy(&out));
    assert!(!out.is_empty());

    let ok = sw_core::windows::action_script(&Action::WhoOnPort(1)).unwrap();
    let (mut c, stdin, _rx) = spawn(&win::bootstrap(""), &win::stdin(&ok));
    drop(stdin);
    assert_eq!(c.wait().unwrap().code(), Some(0));
}
