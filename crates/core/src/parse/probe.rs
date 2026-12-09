//! Output of `collector/probe.sh`: `key=value` lines (protocol §4).

use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probe {
    pub uid: Option<u32>,
    pub user: String,
    /// `BASH_VERSION`, `None` when bash is not installed.
    pub bash: Option<String>,
    pub sudo: bool,
    /// `sudo -n true` succeeded (NOPASSWD or cached).
    pub sudo_n: bool,
    pub systemd: bool,
    pub journal_read: bool,
    /// ufw, nft, iptables, fail2ban-client, ss, docker → installed?
    pub tools: BTreeMap<String, bool>,
    /// `ID:VERSION_ID` from os-release, e.g. `ubuntu:24.04`.
    pub os: String,
    /// `$SSH_CONNECTION` as the server saw this connection: client address, server address
    /// and sshd's port (behind NAT or a jump host they differ from what we dialled).
    pub ssh_client: Option<std::net::IpAddr>,
    pub ssh_server: Option<std::net::IpAddr>,
    pub ssh_port: Option<u16>,
    /// The probe ran to the end (`probe=done`).
    pub complete: bool,
    /// A Windows host (`collector/windows/probe.ps1`, protocol §18): PowerShell collector,
    /// elevation instead of sudo. Only that probe prints `os_family=windows`.
    pub windows: bool,
    /// probe.sh ran in a POSIX shell on Windows (`uname -s` MINGW*/MSYS*/CYGWIN*): not a
    /// Linux host, whatever else it printed.
    pub posix_on_windows: bool,
}

impl Probe {
    pub fn is_root(&self) -> bool {
        self.uid == Some(0)
    }

    pub fn has(&self, tool: &str) -> bool {
        self.tools.get(tool).copied().unwrap_or(false)
    }

    /// The connection for the firewall's lockout check; `dialled` is the port we connected to,
    /// used when the server didn't say.
    pub fn ssh_link(&self, dialled: u16) -> crate::firewall::SshLink {
        crate::firewall::SshLink {
            port: self.ssh_port.unwrap_or(dialled),
            client: self.ssh_client,
            server: self.ssh_server,
        }
    }
}

pub fn parse_probe(out: &str) -> Probe {
    let mut p = Probe::default();
    for line in out.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let flag = v == "1";
        match k {
            "uid" => p.uid = v.parse().ok(),
            "user" => p.user = v.to_owned(),
            "bash" => p.bash = (!v.is_empty()).then(|| v.to_owned()),
            "sudo" => p.sudo = flag,
            "sudo_n" => p.sudo_n = flag,
            "systemd" => p.systemd = flag,
            "journal_read" => p.journal_read = flag,
            "os" => p.os = v.to_owned(),
            // "198.51.100.24 50412 203.0.113.10 22"
            "ssh" => {
                let f: Vec<&str> = v.split_whitespace().collect();
                if let [client, _, server, port] = f.as_slice() {
                    p.ssh_client = client.parse().ok();
                    p.ssh_server = server.parse().ok();
                    p.ssh_port = port.parse().ok().filter(|&n: &u16| n > 0);
                }
            }
            "probe" => p.complete = v == "done",
            "os_family" => p.windows = v == "windows",
            "uname" => {
                p.posix_on_windows = ["MINGW", "MSYS", "CYGWIN"].iter().any(|w| v.starts_with(w));
            }
            "ufw" | "nft" | "iptables" | "fail2ban-client" | "ss" | "docker" => {
                p.tools.insert(k.to_owned(), flag);
            }
            _ => {}
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe() {
        let p = parse_probe(
            "uid=1000\nuser=deploy\nbash=5.2.21(1)-release\nsudo=1\nsudo_n=0\nsystemd=1\njournal_read=0\n\
             ufw=1\nnft=0\niptables=1\nfail2ban-client=1\nss=1\ndocker=0\nos=ubuntu:24.04\nprobe=done\n",
        );
        assert_eq!(p.uid, Some(1000));
        assert!(!p.is_root());
        assert_eq!(p.bash.as_deref(), Some("5.2.21(1)-release"));
        assert!(p.sudo && !p.sudo_n && p.systemd && !p.journal_read);
        assert!(p.has("ufw") && !p.has("docker") && !p.has("unknown"));
        assert_eq!(p.os, "ubuntu:24.04");
        assert!(p.complete);
        assert_eq!(p.ssh_link(2222).port, 2222);
        let s = parse_probe("ssh=198.51.100.24 50412 203.0.113.10 22\n");
        assert_eq!(s.ssh_port, Some(22));
        assert_eq!(s.ssh_client, "198.51.100.24".parse().ok());
        assert_eq!(s.ssh_link(2222).port, 22);
        let bad = parse_probe("ssh=$(x) 1 y 99999\n");
        assert_eq!((bad.ssh_client, bad.ssh_port), (None, None));
    }

    #[test]
    fn missing_bash_and_truncated() {
        let p = parse_probe("uid=0\nbash=\n");
        assert!(p.is_root());
        assert_eq!(p.bash, None);
        assert!(!p.complete);
    }
}
