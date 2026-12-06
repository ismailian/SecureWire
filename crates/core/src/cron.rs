//! Crontabs and startup entries (protocol §17): the `cron` section payload → [`Cron`],
//! and the commands that change them ([`CronEdit`], [`StartupOp`]).
//!
//! A crontab is changed by writing it back whole with `crontab -`, guarded by a compare
//! with the text it was read as, so an edit made meanwhile on the server is never lost.

use crate::shell::{is_valid_path, shell_quote};

/// Prefix of a job switched off from SecureWire (a comment cron ignores).
pub const DISABLED: &str = "# disabled: ";

const AUTOSTART_SYSTEM: &str = "/etc/xdg/autostart/";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cron {
    /// The login user's crontab first, then root's when the session has sudo.
    pub tabs: Vec<CronTab>,
    /// The login user's home (for per-user autostart overrides).
    pub home: String,
    /// Desktop autostart entries, one per file name (a user file overrides the system one).
    pub autostart: Vec<Autostart>,
    /// `/etc/rc.local` when it exists.
    pub rc_local: Option<RcLocal>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CronTab {
    pub user: String,
    /// Changed through sudo (root's crontab seen from a non-root login).
    pub as_root: bool,
    /// Exactly as `crontab -l` printed it (trailing newlines trimmed).
    pub raw: String,
    pub jobs: Vec<CronJob>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronJob {
    /// Line index in `raw`.
    pub line: usize,
    /// `*/5 * * * *` or `@reboot`.
    pub schedule: String,
    pub command: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Autostart {
    /// File name, e.g. `nm-applet.desktop`.
    pub file: String,
    pub name: String,
    pub exec: String,
    pub enabled: bool,
    pub system_path: Option<String>,
    pub system_enabled: bool,
    pub user_path: Option<String>,
    /// The user file only hides/shows the system entry (no `Exec=` of its own).
    pub user_stub: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RcLocal {
    pub executable: bool,
    /// Its commands (comments, blank lines and `exit 0` left out).
    pub lines: Vec<String>,
}

const SPECIAL: [&str; 8] = [
    "@reboot",
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
];

/// A cron job line → (schedule, command). Environment lines, comments and anything
/// with control characters are not jobs.
pub fn parse_job(line: &str) -> Option<(String, String)> {
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let line = line.trim();
    let fields = if line.starts_with('@') { 1 } else { 5 };
    let mut rest = line;
    let mut sched = Vec::new();
    for _ in 0..fields {
        let end = rest.find([' ', '\t'])?;
        sched.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    let ok = if fields == 1 {
        SPECIAL.contains(&sched[0])
    } else {
        sched.iter().all(|f| {
            f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"*/,-".contains(&b))
        })
    };
    (ok && !rest.is_empty()).then(|| (sched.join(" "), rest.to_owned()))
}

impl CronTab {
    fn new(user: String, as_root: bool, raw: String) -> Self {
        let jobs = raw
            .lines()
            .enumerate()
            .filter_map(|(i, l)| {
                let (body, enabled) = match l.strip_prefix(DISABLED) {
                    Some(b) => (b, false),
                    None => (l, true),
                };
                let (schedule, command) = parse_job(body)?;
                Some(CronJob {
                    line: i,
                    schedule,
                    command,
                    enabled,
                })
            })
            .collect();
        Self {
            user,
            as_root,
            raw,
            jobs,
        }
    }

    fn rewrite(&self, line: Option<usize>, with: Option<String>, verb: String) -> CronEdit {
        let mut lines: Vec<String> = self.raw.lines().map(str::to_owned).collect();
        match (line, with) {
            (Some(i), Some(w)) if i < lines.len() => lines[i] = w,
            (Some(i), None) if i < lines.len() => {
                lines.remove(i);
            }
            (None, Some(w)) => lines.push(w),
            _ => {}
        }
        CronEdit {
            as_root: self.as_root,
            old: self.raw.clone(),
            new: lines.join("\n"),
            verb,
        }
    }

    /// Add `schedule command` (validated) at the end.
    pub fn add(&self, schedule: &str, command: &str) -> Result<CronEdit, String> {
        let l = job_line(schedule, command)?;
        Ok(self.rewrite(None, Some(l), format!("Add cron job ({})", self.user)))
    }

    /// Replace a job, keeping it disabled if it was.
    pub fn replace(
        &self,
        job: &CronJob,
        schedule: &str,
        command: &str,
    ) -> Result<CronEdit, String> {
        let mut l = job_line(schedule, command)?;
        if !job.enabled {
            l.insert_str(0, DISABLED);
        }
        Ok(self.rewrite(
            Some(job.line),
            Some(l),
            format!("Edit cron job ({})", self.user),
        ))
    }

    pub fn delete(&self, job: &CronJob) -> CronEdit {
        self.rewrite(
            Some(job.line),
            None,
            format!("Delete cron job ({})", self.user),
        )
    }

    pub fn set_enabled(&self, job: &CronJob, on: bool) -> CronEdit {
        let l = format!("{} {}", job.schedule, job.command);
        let (l, v) = if on {
            (l, "Enable")
        } else {
            (format!("{DISABLED}{l}"), "Disable")
        };
        self.rewrite(
            Some(job.line),
            Some(l),
            format!("{v} cron job ({})", self.user),
        )
    }
}

fn job_line(schedule: &str, command: &str) -> Result<String, String> {
    let l = format!("{} {}", schedule.trim(), command.trim());
    match parse_job(&l) {
        Some((s, c)) => Ok(format!("{s} {c}")),
        None => Err(
            "Schedule: five fields (minute hour day month weekday) or @reboot, @daily …; \
             command: one line"
                .into(),
        ),
    }
}

/// Write a crontab back (protocol §17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronEdit {
    pub as_root: bool,
    pub old: String,
    pub new: String,
    pub verb: String,
}

impl CronEdit {
    pub fn command(&self) -> Result<String, String> {
        if self
            .new
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err("A cron line may not contain control characters".into());
        }
        // `$(…)` drops trailing newlines, as the collector's read did.
        Ok(format!(
            "cur=$(crontab -l 2>/dev/null); if [ \"$cur\" != {} ]; then \
             echo 'The crontab changed on the server since it was read; try again.'; exit 1; fi; \
             printf '%s\\n' {} | crontab -",
            shell_quote(self.old.trim_end_matches('\n')),
            shell_quote(&self.new)
        ))
    }
}

/// Startup entry changes (protocol §17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupOp {
    /// Hide an autostart entry for the login user.
    AutostartOff {
        entry: Autostart,
        home: String,
    },
    AutostartOn {
        entry: Autostart,
        home: String,
    },
    /// Remove an autostart file (the system one needs sudo).
    AutostartDelete {
        path: String,
    },
    RcLocal {
        enable: bool,
    },
}

fn desktop_file_ok(f: &str) -> bool {
    f.ends_with(".desktop")
        && !f.starts_with(['-', '.'])
        && !f.contains('/')
        && !f.chars().any(char::is_control)
}

impl StartupOp {
    /// Needs root (system files); otherwise runs as the login user.
    pub fn as_root(&self) -> bool {
        match self {
            StartupOp::AutostartDelete { path } => path.starts_with(AUTOSTART_SYSTEM),
            StartupOp::RcLocal { .. } => true,
            _ => false,
        }
    }

    pub fn verb(&self) -> String {
        match self {
            StartupOp::AutostartOff { entry, .. } => format!("Disable autostart {}", entry.name),
            StartupOp::AutostartOn { entry, .. } => format!("Enable autostart {}", entry.name),
            StartupOp::AutostartDelete { path } => {
                format!("Delete {}", path.rsplit('/').next().unwrap_or(path))
            }
            StartupOp::RcLocal { enable: true } => "Enable /etc/rc.local".into(),
            StartupOp::RcLocal { enable: false } => "Disable /etc/rc.local".into(),
        }
    }

    pub fn command(&self) -> Result<String, String> {
        const STRIP: &str = "sed -i -e '/^Hidden=/d' -e '/^X-GNOME-Autostart-enabled=/d'";
        let path = |p: &str| {
            if is_valid_path(p) && desktop_file_ok(p.rsplit('/').next().unwrap_or("")) {
                Ok(shell_quote(p))
            } else {
                Err(format!("Not an autostart file: {p:?}"))
            }
        };
        let user_dir = |e: &Autostart, home: &str| {
            if !desktop_file_ok(&e.file) || !is_valid_path(home) || home.len() < 2 {
                return Err(format!("Not an autostart entry: {:?}", e.file));
            }
            let dir = format!("{}/.config/autostart", home.trim_end_matches('/'));
            Ok((shell_quote(&dir), shell_quote(&format!("{dir}/{}", e.file))))
        };
        Ok(match self {
            StartupOp::AutostartOff { entry: e, home } => match &e.user_path {
                Some(p) => format!(
                    "{STRIP} -e '/^\\[Desktop Entry\\]/a Hidden=true' -- {}",
                    path(p)?
                ),
                None => {
                    let (dir, dst) = user_dir(e, home)?;
                    format!(
                        "mkdir -p -- {dir} && printf '[Desktop Entry]\\nHidden=true\\n' > {dst}"
                    )
                }
            },
            StartupOp::AutostartOn { entry: e, home } => match (&e.user_path, &e.system_path) {
                (Some(p), _) if !e.user_stub => format!("{STRIP} -- {}", path(p)?),
                (Some(p), Some(_)) if e.system_enabled => format!("rm -f -- {}", path(p)?),
                (_, Some(s)) => {
                    let (dir, dst) = user_dir(e, home)?;
                    format!(
                        "mkdir -p -- {dir} && cp -f -- {} {dst} && {STRIP} -- {dst}",
                        path(s)?
                    )
                }
                _ => return Err("Nothing to enable".into()),
            },
            StartupOp::AutostartDelete { path: p } => format!("rm -f -- {}", path(p)?),
            StartupOp::RcLocal { enable } => {
                format!(
                    "chmod {}x -- /etc/rc.local",
                    if *enable { '+' } else { '-' }
                )
            }
        })
    }
}

/// The `cron` frame payload (protocol §17):
/// `home <dir>`, then blocks `@@crontab <user> <user|root>`, `@@rclocal <x|->`,
/// `@@desktop <path>` (only `Name=`, `Exec=`, `Hidden=`, `X-GNOME-Autostart-enabled=` of
/// the `[Desktop Entry]` group).
pub fn parse_cron(payload: &str) -> Cron {
    enum Block {
        None,
        Tab(String, bool, Vec<String>),
        Rc,
        Desktop(String, Vec<(String, String)>),
    }
    let mut out = Cron::default();
    let mut desktops: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut cur = Block::None;
    let mut finish = |b: Block, out: &mut Cron| match b {
        Block::Tab(user, root, lines) => out.tabs.push(CronTab::new(user, root, lines.join("\n"))),
        Block::Desktop(p, kv) => desktops.push((p, kv)),
        Block::None | Block::Rc => {}
    };
    for line in payload.lines() {
        if let Some(rest) = line.strip_prefix("@@crontab ") {
            finish(std::mem::replace(&mut cur, Block::None), &mut out);
            let (user, who) = rest.split_once(' ').unwrap_or((rest, "user"));
            cur = Block::Tab(user.to_owned(), who == "root", Vec::new());
        } else if let Some(rest) = line.strip_prefix("@@rclocal ") {
            finish(std::mem::replace(&mut cur, Block::Rc), &mut out);
            out.rc_local = Some(RcLocal {
                executable: rest == "x",
                lines: Vec::new(),
            });
        } else if let Some(p) = line.strip_prefix("@@desktop ") {
            finish(std::mem::replace(&mut cur, Block::None), &mut out);
            if is_valid_path(p) && desktop_file_ok(p.rsplit('/').next().unwrap_or("")) {
                cur = Block::Desktop(p.to_owned(), Vec::new());
            }
        } else {
            match &mut cur {
                Block::Tab(_, _, lines) => lines.push(line.to_owned()),
                Block::Rc => {
                    let t = line.trim();
                    if let Some(rc) = &mut out.rc_local
                        && !t.is_empty()
                        && !t.starts_with('#')
                        && t != "exit 0"
                        && rc.lines.len() < 20
                    {
                        rc.lines.push(t.to_owned());
                    }
                }
                Block::Desktop(_, kv) => {
                    if let Some((k, v)) = line.split_once('=') {
                        kv.push((k.to_owned(), v.trim().to_owned()));
                    }
                }
                Block::None => {
                    if let Some(h) = line.strip_prefix("home ") {
                        out.home = h.to_owned();
                    }
                }
            }
        }
    }
    finish(cur, &mut out);
    for (path, kv) in desktops {
        let get = |k: &str| kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str());
        let on = get("Hidden") != Some("true") && get("X-GNOME-Autostart-enabled") != Some("false");
        let file = path.rsplit('/').next().unwrap_or_default().to_owned();
        let i = match out.autostart.iter().position(|a| a.file == file) {
            Some(i) => i,
            None => {
                out.autostart.push(Autostart {
                    file: file.clone(),
                    ..Default::default()
                });
                out.autostart.len() - 1
            }
        };
        let a = &mut out.autostart[i];
        // The collector lists system files first; a user file's Name wins.
        if let Some(n) = get("Name") {
            a.name = n.to_owned();
        }
        if path.starts_with(AUTOSTART_SYSTEM) {
            a.system_path = Some(path);
            a.system_enabled = on;
            if a.user_path.is_none() || a.user_stub {
                a.exec = get("Exec").unwrap_or_default().to_owned();
            }
            if a.user_path.is_none() {
                a.enabled = on;
            }
        } else {
            a.user_stub = get("Exec").is_none();
            if !a.user_stub {
                a.exec = get("Exec").unwrap_or_default().to_owned();
            }
            a.user_path = Some(path);
            a.enabled = on;
        }
    }
    for a in &mut out.autostart {
        if a.name.is_empty() {
            a.name = a.file.trim_end_matches(".desktop").to_owned();
        }
    }
    // A stub with nothing under it shows nothing.
    out.autostart
        .retain(|a| !(a.user_stub && a.system_path.is_none()));
    out.autostart.sort_by_key(|a| a.name.to_lowercase());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: &str = "home /home/liteos
@@crontab liteos user
# m h  dom mon dow   command
# 0 5 * * 1 tar -zcf /var/backups/home.tgz /home/
MAILTO=ops@example.com
*/5 * * * * /usr/local/bin/backup.sh
# disabled: @reboot /home/liteos/start.sh
@@crontab root root
0 * * * * cd /home/liteos/ && ./call > call.log
@@rclocal x
#!/bin/sh -e
# comment
/usr/local/bin/firstboot

exit 0
@@desktop /etc/xdg/autostart/nm-applet.desktop
Name=Network
Exec=nm-applet
@@desktop /etc/xdg/autostart/blueman.desktop
Name=Blueman Applet
Exec=blueman-applet
@@desktop /home/liteos/.config/autostart/blueman.desktop
Hidden=true
@@desktop /home/liteos/.config/autostart/sync.desktop
Name=Sync
Exec=/opt/sync/run --quiet
X-GNOME-Autostart-enabled=false
@@desktop /home/liteos/.config/autostart/orphan.desktop
Hidden=true";

    #[test]
    fn parses_crontabs_rc_local_and_autostart() {
        let c = parse_cron(PAYLOAD);
        assert_eq!(c.home, "/home/liteos");
        assert_eq!(c.tabs.len(), 2);
        let u = &c.tabs[0];
        assert!(!u.as_root && u.user == "liteos");
        // The commented example and MAILTO are not jobs; the SecureWire-disabled line is.
        assert_eq!(u.jobs.len(), 2);
        assert_eq!(u.jobs[0].schedule, "*/5 * * * *");
        assert_eq!(u.jobs[0].line, 3);
        assert_eq!(
            (u.jobs[1].schedule.as_str(), u.jobs[1].enabled),
            ("@reboot", false)
        );
        assert!(c.tabs[1].as_root && c.tabs[1].jobs[0].command.starts_with("cd /home"));
        let rc = c.rc_local.as_ref().unwrap();
        assert!(rc.executable);
        assert_eq!(rc.lines, ["/usr/local/bin/firstboot"]);
        let names: Vec<_> = c.autostart.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["Blueman Applet", "Network", "Sync"]);
        let b = &c.autostart[0];
        assert!(!b.enabled && b.user_stub && b.system_enabled && b.exec == "blueman-applet");
        let s = &c.autostart[2];
        assert!(!s.enabled && !s.user_stub && s.system_path.is_none());
    }

    #[test]
    fn job_lines() {
        assert!(parse_job("@daily /x").is_some());
        assert!(parse_job("0 5 * * mon-fri /x a").is_some());
        for bad in [
            "@boot /x",
            "MAILTO=a",
            "* * * * *",
            "* * * $(x) * /y",
            "* * * * * a\nb",
        ] {
            assert!(parse_job(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn edits_rewrite_the_whole_crontab_guarded() {
        let c = parse_cron(PAYLOAD);
        let t = &c.tabs[0];
        let e = t.delete(&t.jobs[0]);
        assert!(!e.new.contains("backup.sh") && e.new.contains("MAILTO"));
        let e = t.set_enabled(&t.jobs[1], true);
        assert!(e.new.ends_with("\n@reboot /home/liteos/start.sh"));
        let e = t.add("0 3 * * 0", "certbot renew; echo '$(x)'").unwrap();
        let cmd = e.command().unwrap();
        assert!(cmd.starts_with("cur=$(crontab -l 2>/dev/null); if [ \"$cur\" != '# m h"));
        assert!(cmd.contains("certbot renew; echo '\"'\"'$(x)'\"'\"''"));
        assert!(cmd.ends_with("| crontab -"));
        assert!(t.add("* * * * *", "a\nb").is_err());
        assert!(t.add("x", "/y").is_err());
        let e = t.replace(&t.jobs[1], "@daily", "/new").unwrap();
        assert!(e.new.contains("# disabled: @daily /new"));
    }

    #[test]
    fn startup_ops() {
        let c = parse_cron(PAYLOAD);
        let home = c.home.clone();
        let op = |entry: &Autostart, on: bool| {
            let (e, h) = (entry.clone(), home.clone());
            if on {
                StartupOp::AutostartOn { entry: e, home: h }
            } else {
                StartupOp::AutostartOff { entry: e, home: h }
            }
            .command()
            .unwrap()
        };
        // Blueman: hidden by a user stub over an enabled system file → remove the stub.
        assert_eq!(
            op(&c.autostart[0], true),
            "rm -f -- '/home/liteos/.config/autostart/blueman.desktop'"
        );
        // Network: system only → a per-user override.
        assert_eq!(
            op(&c.autostart[1], false),
            "mkdir -p -- '/home/liteos/.config/autostart' && printf '[Desktop Entry]\\nHidden=true\\n' > '/home/liteos/.config/autostart/nm-applet.desktop'"
        );
        // Sync: the user's own file → edited in place.
        assert!(op(&c.autostart[2], true).starts_with("sed -i -e '/^Hidden=/d'"));
        assert!(op(&c.autostart[2], false).contains("a Hidden=true' -- '/home/liteos/"));
        let del = StartupOp::AutostartDelete {
            path: "/etc/xdg/autostart/nm-applet.desktop".into(),
        };
        assert!(del.as_root());
        let bad = StartupOp::AutostartDelete {
            path: "/etc/passwd".into(),
        };
        assert!(bad.command().is_err());
        let mut e = c.autostart[1].clone();
        e.file = "../x.desktop".into();
        assert!(
            StartupOp::AutostartOff { entry: e, home }
                .command()
                .is_err()
        );
        assert_eq!(
            StartupOp::RcLocal { enable: false }.command().unwrap(),
            "chmod -x -- /etc/rc.local"
        );
    }
}
