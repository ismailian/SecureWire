//! Windows hosts (protocol §18): everything that differs from Linux lives here, so the two
//! can't be mixed up. Commands are PowerShell scripts built from fixed templates with
//! validated values quoted by [`ps_quote`]; they run through the stdin bootstrap in
//! `sw_ssh::collector`, never through `sh`.
//!
//! Paths use the client's form `/C:/Users/x` (as SFTP does), so the Files tab's path rules
//! (`core::files`) hold unchanged; [`win_path`] turns them into `C:/Users/x` for the server.

use crate::actions::Action;
use crate::files::{FsOp, Pair, is_plain_path};
use crate::firewall::{
    Endpoint, FwOp, Log, Ufw, UfwEntry, UfwRule, Verdict, is_valid_comment, is_valid_ports,
    normalize_net,
};
use crate::model::{FwRule, UnitInfo};

/// PowerShell single-quoted string. Inside one, only quote characters are special, and
/// PowerShell takes the typographic ones (‘ ’ ‚ ‛) as quotes too: each is doubled.
pub fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// Windows service name as the collector accepts it: like a systemd unit plus `$` (SQL
/// Server instances: `MSSQL$SQLEXPRESS`). No spaces: `SVC` splits on them.
pub fn is_valid_service(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._:$-".contains(&b))
}

/// Event log name (`System`, `Windows PowerShell`, `Microsoft-Windows-OpenSSH/Operational`):
/// letters, digits, space, `- _ . /`, not starting with a space.
pub fn is_valid_eventlog(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && !s.starts_with(' ')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " -_./".contains(c))
}

/// Characters Windows refuses in file names (besides `/` and `\`).
const BAD_NAME: &[char] = &['<', '>', ':', '"', '|', '?', '*', '\\'];

/// The client's `/C:/a/b` (also `C:/a/b` or `C:\a\b`) → `C:/a/b`; `/C:` → `C:/`.
/// `None` unless it is a drive path whose parts are all valid Windows names.
pub fn win_path(p: &str) -> Option<String> {
    let p = p.replace('\\', "/");
    let p = p.trim_end_matches('/');
    let slashed = if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("/{p}")
    };
    if !is_plain_path(&slashed) {
        return None;
    }
    let mut parts = slashed[1..].split('/');
    let drive = parts.next()?;
    let d = drive.as_bytes();
    if d.len() != 2 || !d[0].is_ascii_alphabetic() || d[1] != b':' {
        return None;
    }
    let rest: Vec<&str> = parts.collect();
    if rest
        .iter()
        .any(|n| n.contains(BAD_NAME) || n.chars().any(char::is_control))
    {
        return None;
    }
    Some(if rest.is_empty() {
        format!("{drive}/")
    } else {
        format!("{drive}/{}", rest.join("/"))
    })
}

fn path_q(p: &str) -> Result<String, String> {
    win_path(p)
        .map(|w| ps_quote(&w))
        .ok_or_else(|| format!("Not a safe Windows path: {p:?}"))
}

/// The service list for the picker (`list.ps1 units`): `svc<TAB>name<TAB>state<TAB>start<TAB>display`.
pub fn parse_units(payload: &str) -> Vec<UnitInfo> {
    payload
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let ["svc", name, state, start, display] = f.as_slice() else {
                return None;
            };
            is_valid_service(name).then(|| UnitInfo {
                name: (*name).to_owned(),
                active: match *state {
                    "Running" => "active",
                    _ => "inactive",
                }
                .to_owned(),
                sub: format!("{} · {}", state.to_lowercase(), start.to_lowercase()),
                description: crate::logs::sanitize(display),
            })
        })
        .collect()
}

/// Log sources offered on a Windows host (`list.ps1 logs`): event logs (kind `eventlog`)
/// and `*.log` files (kind `file`, or `sudo-file` when only an administrator can read them).
pub fn parse_discovery(out: &str) -> Vec<crate::logs::LogCandidate> {
    use crate::logs::{LogCandidate, Preset};
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            match f.as_slice() {
                ["eventlog", name, records] if is_valid_eventlog(name) => Some(LogCandidate {
                    kind: "eventlog".into(),
                    target: (*name).to_owned(),
                    // "Microsoft-Windows-AAD/Operational" → "AAD/Operational": the channel
                    // alone ("Operational", "Admin") repeats across dozens of logs.
                    id: name.trim_start_matches("Microsoft-Windows-").to_owned(),
                    preset: Preset::Generic,
                    description: format!("Event log · {records} records"),
                }),
                ["file", path, access] if win_path(path).is_some() => Some(LogCandidate {
                    kind: if *access == "r" { "file" } else { "sudo-file" }.into(),
                    target: (*path).to_owned(),
                    id: crate::files::file_name(path)
                        .trim_end_matches(".log")
                        .to_owned(),
                    preset: Preset::Generic,
                    description: String::new(),
                }),
                _ => None,
            }
        })
        .collect()
}

/// What the Windows log reader (`logs.ps1`) reads first on stdin: one `E <log>` or
/// `F <path>` line per source, then `GO`. Invalid names are left out.
pub fn log_sources_input(eventlogs: &[String], files: &[String]) -> String {
    let mut s = String::new();
    for e in eventlogs.iter().filter(|e| is_valid_eventlog(e)) {
        s.push_str(&format!("E {e}\n"));
    }
    for f in files.iter().filter_map(|f| win_path(f)) {
        s.push_str(&format!("F {f}\n"));
    }
    s.push_str("GO\n");
    s
}

// ───────────────────────────── firewall ─────────────────────────────

/// Windows `RemoteAddresses` → one address or network ufw-style, or `None` (any).
/// `Err` for lists, ranges and keywords (`LocalSubnet`): such a rule stays read-only.
fn remote_net(s: &str) -> Result<Option<String>, ()> {
    if s == "*" || s.is_empty() {
        return Ok(None);
    }
    if s.contains(',') || s.contains('-') {
        return Err(());
    }
    let (a, m) = s.split_once('/').unwrap_or((s, ""));
    let net = if m.is_empty() {
        a.to_owned()
    } else if let Ok(std::net::IpAddr::V4(mask)) = m.parse() {
        let bits = u32::from(mask);
        let len = bits.count_ones();
        // Only contiguous masks are networks.
        if bits.checked_shl(len).unwrap_or(0) != 0 {
            return Err(());
        }
        if len == 32 {
            a.to_owned()
        } else {
            format!("{a}/{len}")
        }
    } else {
        format!("{a}/{m}")
    };
    normalize_net(&net).map(Some).ok_or(())
}

/// One `rule` row of the `fw` section (collector.ps1) → an editable rule, when every part
/// maps onto [`UfwRule`]: allow/block, tcp/udp/any, local ports, one remote address, no
/// program, a name ufw-comment rules allow. The name becomes the rule's comment (Windows
/// rules are deleted by name).
fn rule_from_row(f: &[&str]) -> Option<UfwRule> {
    let [_group, act, proto, ports, addrs, prog, name] = f else {
        return None;
    };
    if *prog != "-" || !is_valid_comment(name) {
        return None;
    }
    let mut r = UfwRule::new(match *act {
        "allow" => Verdict::Allow,
        "block" => Verdict::Deny,
        _ => return None,
    });
    r.proto = match *proto {
        "tcp" | "udp" => Some((*proto).to_owned()),
        "any" => None,
        _ => return None,
    };
    if *ports != "*" {
        let p = ports.replace('-', ":");
        if !is_valid_ports(&p) || r.proto.is_none() {
            return None;
        }
        r.to.port = Some(p);
    }
    r.from.addr = remote_net(addrs).ok()?;
    r.comment = Some((*name).to_owned());
    Some(r)
}

/// The `windows` backend of the `fw` section: `Status:` / `Default:` like ufw, then
/// `@@rules` and one tab-separated row per enabled inbound rule (block rules first).
pub fn parse_firewall(body: &[&str]) -> crate::model::Firewall {
    let mut fw = crate::model::Firewall {
        backend: "windows".into(),
        outgoing: "allow".into(),
        routed: "disabled".into(),
        ..Default::default()
    };
    let mut ufw = Ufw {
        listed: true,
        ..Default::default()
    };
    for l in body {
        if let Some(s) = l.strip_prefix("Status:") {
            fw.active = s.trim() == "active";
        } else if let Some(d) = l.strip_prefix("Default:") {
            for part in d.split(',') {
                let mut it = part.split_whitespace();
                if let (Some(p), Some(dir)) = (it.next(), it.next()) {
                    match dir {
                        "(incoming)" => fw.incoming = p.into(),
                        "(outgoing)" => fw.outgoing = p.into(),
                        _ => {}
                    }
                }
            }
        } else if let Some(row) = l.strip_prefix("rule\t") {
            let f: Vec<&str> = row.split('\t').collect();
            match rule_from_row(&f) {
                Some(r) => ufw.rules.push(UfwEntry {
                    to: r.to_text(),
                    action: r.action_text(),
                    from: r.from_text(),
                    text: crate::logs::sanitize(f.last().unwrap_or(&"")),
                    rule: Some(r),
                }),
                None if f.len() == 7 => {
                    let ports = if f[3] == "*" { "any port" } else { f[3] };
                    fw.rules.push(FwRule {
                        to: crate::logs::sanitize(&format!("{ports}/{} · {}", f[2], f[6])),
                        action: format!("{} IN", f[1].to_ascii_uppercase()),
                        from: crate::logs::sanitize(if f[4] == "*" { "Anywhere" } else { f[4] }),
                    });
                }
                None => {}
            }
        }
    }
    ufw.active = fw.active;
    ufw.incoming = fw.incoming.clone();
    fw.ufw = Some(ufw);
    fw
}

/// A firewall change as PowerShell. Windows Firewall has allow and block only (block wins
/// whatever the order), inbound rules here, and finds rules by name.
pub fn fw_command(op: &FwOp) -> Result<String, String> {
    let all = "Set-NetFirewallProfile -Profile Domain,Private,Public";
    Ok(match op {
        FwOp::Add { rule, .. } => format!("{}; 'Rule added'", new_rule(rule)?),
        FwOp::Delete(rule) => {
            let name = rule
                .comment
                .as_deref()
                .filter(|c| is_valid_comment(c))
                .ok_or("Windows Firewall rules are deleted by name; this one has none")?;
            let action = if rule.verdict.admits() {
                "Allow"
            } else {
                "Block"
            };
            format!(
                "$r = @(Get-NetFirewallRule | Where-Object {{ $_.DisplayName -ceq {} -and $_.Direction -eq 'Inbound' -and $_.Action -eq '{action}' }}); \
                 if (-not $r.Count) {{ 'Could not delete non-existent rule'; exit 1 }}; $r | Remove-NetFirewallRule; 'Rule deleted'",
                ps_quote(name)
            )
        }
        FwOp::Enable { allow_ssh: None } => format!("{all} -Enabled True; 'Firewall enabled'"),
        FwOp::Enable { allow_ssh: Some(0) } => return Err("Port must be 1–65535".into()),
        FwOp::Enable { allow_ssh: Some(p) } => {
            let mut r = UfwRule::new(Verdict::Allow);
            r.to.port = Some(p.to_string());
            r.proto = Some("tcp".into());
            r.comment = Some(format!("SecureWire SSH {p}/tcp"));
            format!("{}; {all} -Enabled True; 'Firewall enabled'", new_rule(&r)?)
        }
        FwOp::Disable => format!("{all} -Enabled False; 'Firewall disabled'"),
        FwOp::DefaultIncoming(Verdict::Allow) => {
            format!("{all} -DefaultInboundAction Allow; 'Default incoming: allow'")
        }
        FwOp::DefaultIncoming(Verdict::Deny) => {
            format!("{all} -DefaultInboundAction Block; 'Default incoming: block'")
        }
        FwOp::DefaultIncoming(_) => {
            return Err("Windows Firewall's default is allow or block".into());
        }
    })
}

fn new_rule(r: &UfwRule) -> Result<String, String> {
    r.validate()?;
    if r.route || r.out || r.iface_in.is_some() || r.iface_out.is_some() || r.log != Log::Off {
        return Err(
            "Windows Firewall rules here are inbound, without interfaces or logging".into(),
        );
    }
    if r.to.app.is_some() || r.from.app.is_some() {
        return Err("Windows Firewall has no application profiles".into());
    }
    let action = match r.verdict {
        Verdict::Allow => "Allow",
        Verdict::Deny => "Block",
        Verdict::Reject | Verdict::Limit => {
            return Err("Windows Firewall rules allow or block (no reject or limit)".into());
        }
    };
    let ports = |e: &Endpoint| -> Option<String> {
        e.port.as_ref().map(|p| {
            p.split(',')
                .map(|x| ps_quote(&x.replace(':', "-")))
                .collect::<Vec<_>>()
                .join(",")
        })
    };
    let name = match &r.comment {
        Some(c) => c.clone(),
        None => format!("SecureWire {}", r.summary()),
    };
    if !is_valid_comment(&name) {
        return Err("Rule names can't contain ' or control characters (128 bytes max)".into());
    }
    let mut s = format!(
        "New-NetFirewallRule -DisplayName {} -Direction Inbound -Action {action}",
        ps_quote(&name)
    );
    match r.proto.as_deref() {
        Some("tcp") => s.push_str(" -Protocol TCP"),
        Some("udp") => s.push_str(" -Protocol UDP"),
        None if r.to.port.is_some() || r.from.port.is_some() => {
            return Err("Ports need tcp or udp on Windows".into());
        }
        None => {}
        Some(p) => {
            return Err(format!(
                "Windows Firewall rules here are tcp or udp, not {p}"
            ));
        }
    }
    if let Some(p) = ports(&r.to) {
        s.push_str(&format!(" -LocalPort {p}"));
    }
    if let Some(p) = ports(&r.from) {
        s.push_str(&format!(" -RemotePort {p}"));
    }
    if let Some(a) = &r.from.addr {
        s.push_str(&format!(" -RemoteAddress {}", ps_quote(a)));
    }
    if let Some(a) = &r.to.addr {
        s.push_str(&format!(" -LocalAddress {}", ps_quote(a)));
    }
    s.push_str(" | Out-Null");
    Ok(s)
}

// ───────────────────────────── files ─────────────────────────────

/// A file operation as PowerShell, on the same checked paths as on Linux.
pub fn fs_command(op: &FsOp) -> Result<String, String> {
    let absent =
        |d: &str| format!("if (Test-Path -LiteralPath {d}) {{ throw ('Already exists: ' + {d}) }}");
    let pairs = |v: &[Pair], verb: &str| -> Result<String, String> {
        if v.is_empty() {
            return Err("Nothing to do".into());
        }
        let mut parts = Vec::new();
        for p in v {
            let (s, d) = (path_q(&p.src)?, path_q(&p.dst)?);
            let (ws, wd) = (win_path(&p.src), win_path(&p.dst));
            if ws.as_ref().map(|x| x.to_lowercase()) == wd.as_ref().map(|x| x.to_lowercase())
                || wd.zip(ws).is_some_and(|(d, s)| {
                    d.to_lowercase()
                        .starts_with(&format!("{}/", s.to_lowercase().trim_end_matches('/')))
                })
            {
                return Err(format!("Cannot {verb} {:?} into itself", p.src));
            }
            let cmd = if verb == "copy" {
                format!("Copy-Item -LiteralPath {s} -Destination {d} -Recurse -Force")
            } else {
                format!("Move-Item -LiteralPath {s} -Destination {d} -Force")
            };
            parts.push(if p.replace {
                format!(
                    "if (Test-Path -LiteralPath {d}) {{ Remove-Item -LiteralPath {d} -Recurse -Force }}; {cmd}"
                )
            } else {
                format!("{}; {cmd}", absent(&d))
            });
        }
        Ok(parts.join("; "))
    };
    Ok(match op {
        FsOp::Mkdir(p) => {
            let q = path_q(p)?;
            format!("{}; [void][IO.Directory]::CreateDirectory({q})", absent(&q))
        }
        FsOp::Delete(v) if v.is_empty() => return Err("Nothing to delete".into()),
        FsOp::Delete(v) => {
            let v: Result<Vec<_>, _> = v.iter().map(|p| path_q(p)).collect();
            format!("Remove-Item -LiteralPath {} -Recurse -Force", v?.join(","))
        }
        FsOp::Rename { from, to } => {
            let (f, t) = (path_q(from)?, path_q(to)?);
            format!(
                "{}; Move-Item -LiteralPath {f} -Destination {t}",
                absent(&t)
            )
        }
        FsOp::Copy(v) => pairs(v, "copy")?,
        FsOp::Move(v) => pairs(v, "move")?,
    })
}

/// Arguments of SCP commands go through the server's default shell (cmd.exe, or PowerShell
/// when so configured), double-quoted: refuse what either would still expand.
pub fn scp_path(p: &str) -> Result<String, String> {
    let w = win_path(p).ok_or_else(|| format!("Not a safe Windows path: {p:?}"))?;
    if w.contains(['%', '$', '`', '"', '^', '!']) {
        return Err(format!(
            "SCP can't name {p:?} on Windows (% $ ` ^ ! in the path)"
        ));
    }
    Ok(format!("\"{w}\""))
}

/// Upload channel (SCP sink) into a directory.
pub fn scp_sink_command(dir: &str) -> Result<String, String> {
    Ok(format!("scp -r -t -- {}", scp_path(dir)?))
}

/// Download channel (SCP source).
pub fn scp_source_command(path: &str) -> Result<String, String> {
    Ok(format!("scp -r -f -- {}", scp_path(path)?))
}

/// Total size in KiB of each path, one number per line (like `du -sk`), for download progress.
pub fn sizes_command(paths: &[String]) -> Result<String, String> {
    let v: Result<Vec<_>, _> = paths.iter().map(|p| path_q(p)).collect();
    Ok(format!(
        "foreach ($p in @({})) {{ $i = Get-Item -LiteralPath $p -Force; $s = if ($i.PSIsContainer) {{ (Get-ChildItem -LiteralPath $p -Recurse -File -Force | Measure-Object Length -Sum).Sum }} else {{ $i.Length }}; '{{0}} x' -f [long](([long]$s + 1023) / 1024) }}",
        v?.join(",")
    ))
}

// ───────────────────────────── actions ─────────────────────────────

/// The PowerShell for a server action on a Windows host, or why it can't run there.
pub fn action_command(a: &Action) -> Result<String, String> {
    let svc = |u: &str| {
        if is_valid_service(u) {
            Ok(ps_quote(u))
        } else {
            Err(format!("Not a valid service name: {u:?}"))
        }
    };
    Ok(match a {
        Action::ServiceStart(u) => format!("Start-Service -Name {}", svc(u)?),
        Action::ServiceStop(u) => format!("Stop-Service -Name {} -Force", svc(u)?),
        Action::ServiceRestart(u) => format!("Restart-Service -Name {} -Force", svc(u)?),
        Action::ServiceReload(_) => {
            return Err("Windows services can't reload; restart it instead".into());
        }
        Action::Ban { .. } | Action::Unban { .. } => {
            return Err("fail2ban doesn't run on Windows".into());
        }
        Action::Kill { pid, force } => {
            // 0 = System Idle Process, 4 = System.
            if *pid <= 4 {
                return Err("Refusing to stop a system process".into());
            }
            if *force {
                format!("Stop-Process -Id {pid} -Force")
            } else {
                // Asks the program to close (WM_CLOSE), like TERM.
                format!("taskkill.exe /PID {pid}")
            }
        }
        Action::WhoOnPort(0) => return Err("Port must be 1–65535".into()),
        Action::WhoOnPort(port) => format!(
            "Get-NetTCPConnection | Where-Object {{ $_.LocalPort -eq {port} -or $_.RemotePort -eq {port} }} | \
             Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,@{{n='Process';e={{(Get-Process -Id $_.OwningProcess).ProcessName}}}} | \
             Format-Table -AutoSize | Out-String -Width 200"
        ),
        Action::LargestDirs(p) => format!(
            "Get-ChildItem -LiteralPath {} -Directory -Force | ForEach-Object {{ $s = (Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force | Measure-Object Length -Sum).Sum; [pscustomobject]@{{ S = [long]$s; P = $_.FullName }} }} | \
             Sort-Object S -Descending | Select-Object -First 25 | ForEach-Object {{ '{{0,9:N1}} MiB  {{1}}' -f ($_.S / 1MB), $_.P }}",
            path_q(p)?
        ),
        Action::Files(op) => fs_command(op)?,
        Action::Firewall(op) => fw_command(op)?,
        Action::Crontab(_) | Action::Startup(_) => {
            return Err("Crontabs and autostart entries exist on Linux only".into());
        }
    })
}

/// What a Windows action script runs: errors stop it with their message and exit code 1, and
/// output is plain text (the client shows it).
pub fn action_script(a: &Action) -> Result<String, String> {
    let body = action_command(a)?;
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\ntry {{ {body} | Out-String -Width 200 }} catch {{ $_.Exception.Message; exit 1 }}\n\
         if ($LASTEXITCODE) {{ exit $LASTEXITCODE }}\n"
    ))
}

#[cfg(test)]
mod tests;
