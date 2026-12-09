//! The embedded remote scripts and the control-line vocabulary (protocol §2.3).

use sw_core::Section;
use sw_core::shell::is_valid_unit;

use crate::api::Throttle;

/// Streamed on stdin of [`launch_command`]; its last line calls `main`, so every
/// line written after it is a control command.
pub const SCRIPT: &str = include_str!("../../../collector/collector.sh");

/// POSIX sh, streamed on stdin of [`PROBE_COMMAND`]; stdin is closed after it.
pub const PROBE: &str = include_str!("../../../collector/probe.sh");

pub const PROBE_COMMAND: &str = "exec sh -s";

/// Directory listing for the file browser (protocol §15), streamed on stdin of
/// [`sw_core::files::listing_command`].
pub const LS: &str = include_str!("../../../collector/ls.sh");

/// Verifies a sudo password read from stdin (protocol §9). `-k` ignores cached
/// credentials so a wrong password can't pass by accident.
pub const SUDO_VERIFY_COMMAND: &str = "sudo -S -k -p \"\" true";

/// The exec command for the collector channel. No secret and no script text in argv.
pub fn launch_command(t: Throttle, p: Priv) -> String {
    launch_with_tiers(t.tiers(), p)
}

/// With privilege the whole collector runs under ONE sudo for the session (D-029): one
/// auth-log entry instead of one per privileged section per tick, and no PAM cost per
/// tick. With `Priv::Password` the password is the first stdin line, read by `sudo -S`
/// (unbuffered in sudo and sudo-rs); the script follows on the same stdin, for bash.
pub fn launch_with_tiers((fast, medium, slow): (u64, u64, u64), p: Priv) -> String {
    let run = format!("bash -s securewire-collector {fast} {medium} {slow}");
    match p {
        Priv::None => format!("exec {run} none"),
        Priv::Root => format!("exec {run} root"),
        Priv::NoPasswd => format!("exec sudo -n -- {run} root"),
        Priv::Password => format!("exec sudo -S -p \"\" -- {run} root"),
    }
}

/// How the collector may run root-only commands (protocol §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priv {
    None,
    Root,
    NoPasswd,
    Password,
}

impl Priv {
    pub fn arg(self) -> &'static str {
        match self {
            Priv::None => "none",
            Priv::Root => "root",
            Priv::NoPasswd => "nopasswd",
            Priv::Password => "password",
        }
    }

    pub fn from_sudo(m: crate::api::SudoMode) -> Self {
        use crate::api::SudoMode;
        match m {
            SudoMode::Root => Priv::Root,
            SudoMode::NoPasswd => Priv::NoPasswd,
            SudoMode::Password => Priv::Password,
            SudoMode::None | SudoMode::Unknown => Priv::None,
        }
    }
}

/// `EVERY <section> <secs>`: per-section interval; 0 restores the tier.
pub fn every(s: Section, secs: u32) -> String {
    format!("EVERY {} {secs}", s.name())
}

/// Lists units for the "Watched services" picker.
pub const LIST_UNITS_COMMAND: &str =
    "systemctl list-units --type=service,timer --all --no-legend --plain --no-pager";

/// Follows systemd's own messages about the watched units (Live service mode,
/// protocol §3). Any line means "something changed" → `NOW svc`.
/// `sudo`: prefix for hosts where the journal needs privilege (`""`, `"sudo -n "`, `"sudo -S -p \"\" "`).
pub fn unit_watch_command(units: &[String], sudo: &str) -> Option<String> {
    let matches: Vec<String> = units
        .iter()
        .filter(|u| is_valid_unit(u))
        .map(|u| sw_core::shell::shell_quote(&format!("UNIT={u}")))
        .collect();
    (!matches.is_empty()).then(|| {
        format!(
            "exec {sudo}journalctl -f -n 0 -q -o cat _PID=1 {}",
            matches.join(" ")
        )
    })
}

/// Control lines to bring a fresh collector to the client's current state.
pub fn replay(sections: &[(Section, bool)], services: &[String], windows: bool) -> Vec<String> {
    let mut out: Vec<String> = sections.iter().map(|&(s, on)| on_off(s, on)).collect();
    if !services.is_empty() {
        out.push(svc(services, windows));
    }
    out
}

pub fn on_off(s: Section, on: bool) -> String {
    format!("{} {}", if on { "ON" } else { "OFF" }, s.name())
}

pub fn now(s: Section) -> String {
    format!("NOW {}", s.name())
}

pub fn tiers(t: Throttle) -> [String; 3] {
    let (fast, medium, slow) = t.tiers();
    [
        format!("TIER fast {fast}"),
        format!("TIER medium {medium}"),
        format!("TIER slow {slow}"),
    ]
}

/// `SVC` with only valid unit names (the script re-validates): systemd units, or Windows
/// service names on a Windows host.
pub fn svc(units: &[String], windows: bool) -> String {
    let valid = |u: &&String| {
        if windows {
            sw_core::windows::is_valid_service(u)
        } else {
            is_valid_unit(u)
        }
    };
    let mut s = String::from("SVC");
    for u in units.iter().filter(valid) {
        s.push(' ');
        s.push_str(u);
    }
    s
}

pub fn ping(n: u64) -> String {
    format!("PING {n}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_shape() {
        // bash -s executes the stream command by command: main must be the last
        // line, or the remainder of the script would be read as control input.
        assert!(SCRIPT.trim_end().ends_with("main \"$@\""));
        // A CRLF checkout would break bash on the server (`$'\r': command not found`).
        assert!(
            !SCRIPT.contains('\r') && !PROBE.contains('\r'),
            "collector scripts must be LF-only"
        );
        assert!(SCRIPT.ends_with('\n'));
        assert!(PROBE.trim_end().ends_with("echo \"probe=done\""));
    }

    #[test]
    fn lines() {
        assert_eq!(
            launch_command(Throttle::Normal, Priv::Password),
            r#"exec sudo -S -p "" -- bash -s securewire-collector 2 10 60 root"#
        );
        assert_eq!(
            launch_command(Throttle::Normal, Priv::None),
            "exec bash -s securewire-collector 2 10 60 none"
        );
        assert_eq!(on_off(Section::Df, false), "OFF df");
        assert_eq!(
            svc(
                &["nginx.service".into(), "x; rm -rf /".into(), "-bad".into()],
                false
            ),
            "SVC nginx.service"
        );
        // Each platform's own names: `$` is a Windows service name, never a systemd unit.
        let both: Vec<String> = vec!["sshd".into(), "MSSQL$SQLEXPRESS".into()];
        assert_eq!(svc(&both, false), "SVC sshd");
        assert_eq!(svc(&both, true), "SVC sshd MSSQL$SQLEXPRESS");
        assert_eq!(tiers(Throttle::Hidden)[2], "TIER slow 0");
    }
}

#[cfg(test)]
mod m3_tests {
    use super::*;

    #[test]
    fn watch_command_quotes_and_validates() {
        let c = unit_watch_command(&["nginx.service".into(), "bad;rm".into()], "").unwrap();
        assert_eq!(
            c,
            "exec journalctl -f -n 0 -q -o cat _PID=1 'UNIT=nginx.service'"
        );
        assert!(unit_watch_command(&["$(x)".into()], "").is_none());
        assert_eq!(every(Section::Svc, 30), "EVERY svc 30");
    }
}

// ───────────────────────── M4: logs (protocol §6) ─────────────────────────

/// Log discovery, streamed on stdin of [`discover_command`].
pub const DISCOVER: &str = include_str!("../../../collector/discover.sh");

pub fn discover_command(p: Priv) -> String {
    format!("exec bash -s securewire-discover {}", p.arg())
}

/// Prefix + optional stdin secret for running a log reader with privilege.
pub fn sudo_prefix(p: Priv) -> &'static str {
    match p {
        Priv::None | Priv::Root => "",
        Priv::NoPasswd => "sudo -n -- ",
        Priv::Password => "sudo -S -p \"\" -- ",
    }
}

/// The exact command line a server action runs as (protocol §7), shown verbatim in the
/// confirm dialog. `sh -c` makes the `2>&1` and any pipes apply to the whole command under
/// sudo; the sudo password (Password mode) goes on the channel's stdin, never in this line.
///
/// On a Windows host (`windows`) it is the PowerShell the action runs (`core::windows`); the
/// actor wraps it in [`sw_core::windows::action_script`] and runs it through [`win::bootstrap`].
pub fn action_line(
    action: &sw_core::actions::Action,
    sudo: crate::api::SudoMode,
    windows: bool,
) -> Result<String, String> {
    let p = if action.as_user() {
        Priv::None
    } else {
        Priv::from_sudo(sudo)
    };
    if windows {
        let cmd = sw_core::windows::action_command(action)?;
        if p == Priv::None && !action.works_unprivileged() {
            return Err("This action needs an administrator: connect as one (elevated)".into());
        }
        return Ok(cmd);
    }
    let cmd = action.command()?;
    if p == Priv::None && !action.works_unprivileged() {
        return Err("This action needs sudo — click \"no sudo\" in the status bar".into());
    }
    let quoted = sw_core::shell::shell_quote(&format!("{cmd} 2>&1"));
    Ok(format!("{}sh -c {quoted}", sudo_prefix(p)))
}

/// `journalctl -f -o json` for the given units. `resume_cursor` replaces the
/// backlog after a reconnect so nothing is lost or duplicated.
pub fn journal_command(
    units: &[String],
    backlog: u32,
    resume_cursor: Option<&str>,
    prefix: &str,
) -> Option<String> {
    let units: Vec<String> = units
        .iter()
        .filter(|u| is_valid_unit(u))
        .map(|u| format!("-u {}", sw_core::shell::shell_quote(u)))
        .collect();
    if units.is_empty() {
        return None;
    }
    let start = match resume_cursor {
        Some(c) => format!("--after-cursor={}", sw_core::shell::shell_quote(c)),
        None => format!("-n {backlog}"),
    };
    Some(format!(
        "exec {prefix}journalctl -f {start} -q -o json \
         --output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,UNIT,SYSLOG_IDENTIFIER,__REALTIME_TIMESTAMP {}",
        units.join(" ")
    ))
}

/// `tail -F` for files (absolute paths only, each quoted).
pub fn tail_command(paths: &[String], backlog: u32, prefix: &str) -> Option<String> {
    let files: Vec<String> = paths
        .iter()
        .filter(|p| sw_core::shell::is_valid_path(p))
        .map(|p| sw_core::shell::shell_quote(p))
        .collect();
    (!files.is_empty()).then(|| format!("exec {prefix}tail -n {backlog} -F -- {}", files.join(" ")))
}

#[cfg(test)]
mod m4_tests {
    use super::*;

    #[test]
    fn log_commands() {
        let j = journal_command(&["nginx.service".into(), "x;y".into()], 200, None, "").unwrap();
        assert!(j.starts_with("exec journalctl -f -n 200 -q -o json"));
        assert!(j.ends_with("-u 'nginx.service'"));
        let r = journal_command(
            &["nginx.service".into()],
            200,
            Some("s=1;i=2"),
            "sudo -n -- ",
        )
        .unwrap();
        assert!(r.contains("exec sudo -n -- journalctl -f --after-cursor='s=1;i=2'"));
        let t = tail_command(&["/var/log/a b.log".into(), "rel.log".into()], 50, "").unwrap();
        assert_eq!(t, "exec tail -n 50 -F -- '/var/log/a b.log'");
        assert!(tail_command(&["$(x)".into()], 1, "").is_none());
        assert!(DISCOVER.trim_end().ends_with("discover \"$@\""));
        assert!(!DISCOVER.contains('\r'));
    }
}

#[cfg(test)]
mod action_tests {
    use super::action_line;
    use crate::api::SudoMode;
    use sw_core::actions::Action;

    #[test]
    fn action_lines_per_privilege() {
        let a = Action::ServiceRestart("nginx.service".into());
        assert_eq!(
            action_line(&a, SudoMode::Root, false).unwrap(),
            r#"sh -c 'systemctl restart -- '"'"'nginx.service'"'"' 2>&1'"#
        );
        assert!(
            action_line(&a, SudoMode::Password, false)
                .unwrap()
                .starts_with(r#"sudo -S -p "" -- sh -c "#)
        );
        assert!(
            action_line(&a, SudoMode::NoPasswd, false)
                .unwrap()
                .starts_with("sudo -n -- sh -c ")
        );
        assert!(action_line(&a, SudoMode::None, false).is_err());
        // Read-only actions still run, unprivileged.
        assert!(
            action_line(&Action::WhoOnPort(22), SudoMode::None, false)
                .unwrap()
                .starts_with("sh -c ")
        );
    }
}

// ─────────────────────── Windows hosts (protocol §18) ───────────────────────

/// Windows: PowerShell scripts streamed on stdin of [`win::bootstrap`], like the bash ones.
pub mod win {
    /// Ends a script on stdin: every line after it is input for the script.
    pub const END: &str = "#SW-END";
    pub const PROBE: &str = include_str!("../../../collector/windows/probe.ps1");
    pub const COLLECTOR: &str = include_str!("../../../collector/windows/collector.ps1");
    pub const LOGS: &str = include_str!("../../../collector/windows/logs.ps1");
    pub const LIST: &str = include_str!("../../../collector/windows/list.ps1");
    pub const LS: &str = include_str!("../../../collector/windows/ls.ps1");

    /// The exec command for every Windows channel. Windows sshd runs it through cmd.exe
    /// (or PowerShell when that is its default shell), whose line limit (8191) no script fits:
    /// this small reader is passed base64-encoded (no quoting through either shell); it
    /// reads the script from stdin up to [`END`], then runs it with the same stdin reader and
    /// `args` (PowerShell literals, already quoted). Nothing is written to disk.
    pub fn bootstrap(args: &str) -> String {
        let boot = format!(
            "$ProgressPreference='SilentlyContinue';\
             $r=New-Object IO.StreamReader([Console]::OpenStandardInput(),(New-Object Text.UTF8Encoding $false));\
             $b=New-Object Text.StringBuilder;\
             while($true){{$l=$r.ReadLine();if($null -eq $l -or $l -eq '{END}'){{break}};[void]$b.AppendLine($l)}};\
             & ([scriptblock]::Create($b.ToString())) $r {args}"
        );
        let utf16: Vec<u8> = boot.encode_utf16().flat_map(u16::to_le_bytes).collect();
        format!(
            "powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
            base64(&utf16)
        )
    }

    /// `script` + the end marker, ready for stdin.
    pub fn stdin(script: &str) -> String {
        format!("{}\n{END}\n", script.trim_end())
    }

    pub fn launch_collector((fast, medium, slow): (u64, u64, u64), admin: bool) -> String {
        bootstrap(&format!(
            "{fast} {medium} {slow} {}",
            if admin { "'root'" } else { "'none'" }
        ))
    }

    fn base64(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
        for c in b.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    }

    #[cfg(test)]
    mod tests;
}
