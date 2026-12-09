use super::*;
use crate::firewall::{SshLink, UfwRule, Verdict};

#[test]
fn quoting() {
    assert_eq!(ps_quote("nginx"), "'nginx'");
    assert_eq!(ps_quote("it's"), "'it''s'");
    // PowerShell ends a single-quoted string at typographic quotes too.
    assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    assert_eq!(ps_quote("$(Stop-Computer); `x`"), "'$(Stop-Computer); `x`'");
    assert_eq!(ps_quote(""), "''");
}

#[test]
fn services() {
    for ok in [
        "W32Time",
        "MSSQL$SQLEXPRESS",
        "sshd",
        "Dnscache",
        "a_b.c-d@e",
    ] {
        assert!(is_valid_service(ok), "{ok}");
    }
    for bad in ["", "-x", "a b", "a;b", "a'b", "$(x)", "a\nb", "a/b", "a\\b"] {
        assert!(!is_valid_service(bad), "{bad:?}");
    }
    assert!(is_valid_eventlog("Microsoft-Windows-OpenSSH/Operational"));
    assert!(is_valid_eventlog("Windows PowerShell"));
    assert!(!is_valid_eventlog("a\nb") && !is_valid_eventlog(""));
}

#[test]
fn paths() {
    assert_eq!(win_path("/C:/Users/x").as_deref(), Some("C:/Users/x"));
    assert_eq!(win_path("/C:").as_deref(), Some("C:/"));
    assert_eq!(win_path("C:\\").as_deref(), Some("C:/"));
    assert_eq!(win_path("D:\\data\\a b").as_deref(), Some("D:/data/a b"));
    for bad in [
        "/",
        "",
        "/C:/../x",
        "/C:/a/./b",
        "/CC:/x",
        "/1:/x",
        "/C:/a*b",
        "/C:/a:b",
        "/C:/a\nb",
        "relative",
        "/C:/a|b",
        "/var/log",
    ] {
        assert!(win_path(bad).is_none(), "{bad:?}");
    }
    assert_eq!(
        scp_sink_command("/C:/Users/x y").unwrap(),
        "scp -r -t -- \"C:/Users/x y\""
    );
    for bad in ["/C:/a%PATH%", "/C:/$env:x", "/C:/a`b", "/C:/a^b"] {
        assert!(scp_source_command(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn units() {
    let v = parse_units(
        "svc\tsshd\tRunning\tAuto\tOpenSSH SSH Server\n\
         svc\tMSSQL$SQLEXPRESS\tStopped\tManual\tSQL Server (SQLEXPRESS)\n\
         svc\tbad name\tRunning\tAuto\tx\n\
         garbage\n",
    );
    assert_eq!(v.len(), 2);
    assert_eq!(
        (v[0].name.as_str(), v[0].active.as_str()),
        ("sshd", "active")
    );
    assert_eq!(v[1].active, "inactive");
}

/// The `fw` section as collector.ps1 prints it (enabled inbound rules, block rules first).
const FW: &str = "backend windows
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
@@rules
rule\t\tblock\tany\t*\t203.0.113.5/255.255.255.255\t-\tBlock 203.0.113.5
rule\t\tallow\ttcp\t22\t*\t-\tOpenSSH Server (sshd)
rule\t\tallow\ttcp\t80,443,8000-8080\t10.0.0.0/255.255.255.0\t-\tWeb
rule\t@FirewallAPI.dll,-28502\tallow\ttcp\t445\tLocalSubnet\t-\tFile and Printer Sharing (SMB-In)
rule\t\tallow\ttcp\t*\t*\tprogram\tSome App
rule\t\tallow\t1\t*\t*\t-\tICMP echo
rule\t\tallow\ttcp\t3389\t*\t-\tIt's mine";

#[test]
fn firewall_rows() {
    let fw = crate::parse::parse_firewall(FW);
    assert_eq!(fw.backend, "windows");
    assert!(fw.active);
    assert_eq!(fw.incoming, "deny");
    let u = fw.ufw.as_ref().unwrap();
    assert!(u.active && u.listed);
    let rules: Vec<&UfwRule> = u.parsed().collect();
    assert_eq!(rules.len(), 3, "{rules:?}");
    assert_eq!(rules[0].verdict, Verdict::Deny);
    assert_eq!(rules[0].from.addr.as_deref(), Some("203.0.113.5"));
    assert!(rules[0].blocks_address("203.0.113.5"));
    assert_eq!(rules[1].to.port.as_deref(), Some("22"));
    assert_eq!(rules[2].to.port.as_deref(), Some("80,443,8000:8080"));
    assert_eq!(rules[2].from.addr.as_deref(), Some("10.0.0.0/24"));
    // The rest is shown read-only.
    assert_eq!(fw.rules.len(), 4, "{:?}", fw.rules);
    // SSH from anywhere is let in by the sshd rule; not from the blocked address.
    let link = |c: &str| SshLink {
        port: 22,
        client: c.parse().ok(),
        server: None,
    };
    assert!(u.admits_ssh(&link("198.51.100.1")));
    assert!(!u.admits_ssh(&link("203.0.113.5")));
    // Deleting the sshd rule would cut SSH.
    assert!(u.cuts_ssh(&FwOp::Delete(rules[1].clone()), &link("198.51.100.1")));
}

#[test]
fn firewall_commands() {
    let mut r = UfwRule::new(Verdict::Allow);
    r.to.port = Some("80,6000:6007".into());
    r.proto = Some("tcp".into());
    r.from.addr = Some("10.0.0.0/24".into());
    let add = fw_command(&FwOp::Add {
        rule: r.clone(),
        first: false,
    })
    .unwrap();
    assert_eq!(
        add,
        "New-NetFirewallRule -DisplayName 'SecureWire allow 80,6000:6007/tcp from 10.0.0.0/24' \
         -Direction Inbound -Action Allow -Protocol TCP -LocalPort '80','6000-6007' \
         -RemoteAddress '10.0.0.0/24' | Out-Null; 'Rule added'"
    );
    let mut block = UfwRule::new(Verdict::Deny);
    block.from.addr = Some("203.0.113.5".into());
    assert!(
        fw_command(&FwOp::Add {
            rule: block.clone(),
            first: true
        })
        .unwrap()
        .contains("-Action Block -RemoteAddress '203.0.113.5'")
    );
    // Deleted by name; unnamed rules can't be.
    assert!(fw_command(&FwOp::Delete(block.clone())).is_err());
    block.comment = Some("Block 203.0.113.5".into());
    let del = fw_command(&FwOp::Delete(block)).unwrap();
    assert!(del.contains("$_.DisplayName -ceq 'Block 203.0.113.5'"));
    assert!(del.contains("$_.Action -eq 'Block'"));
    // What Windows can't do is refused, not approximated.
    for v in [Verdict::Limit, Verdict::Reject] {
        let mut x = UfwRule::new(v);
        x.to.port = Some("22".into());
        x.proto = Some("tcp".into());
        assert!(
            fw_command(&FwOp::Add {
                rule: x,
                first: false
            })
            .is_err()
        );
    }
    let mut no_proto = UfwRule::new(Verdict::Allow);
    no_proto.to.port = Some("22".into());
    assert!(
        fw_command(&FwOp::Add {
            rule: no_proto,
            first: false
        })
        .is_err()
    );
    assert!(fw_command(&FwOp::DefaultIncoming(Verdict::Reject)).is_err());
    assert!(
        fw_command(&FwOp::Enable {
            allow_ssh: Some(2222)
        })
        .unwrap()
        .contains("-LocalPort '2222' | Out-Null; Set-NetFirewallProfile")
    );
    // A hostile name stays inside its quotes.
    let mut h = UfwRule::new(Verdict::Allow);
    h.comment = Some("x\u{2019}; Remove-Item C:/ -Recurse; \u{2019}".into());
    let c = fw_command(&FwOp::Add {
        rule: h,
        first: false,
    })
    .unwrap();
    assert!(c.contains("'x\u{2019}\u{2019}; Remove-Item C:/ -Recurse; \u{2019}\u{2019}'"));
}

#[test]
fn file_ops() {
    assert_eq!(
        fs_command(&FsOp::Delete(vec!["/C:/a b".into(), "/D:/x's".into()])).unwrap(),
        "Remove-Item -LiteralPath 'C:/a b','D:/x''s' -Recurse -Force"
    );
    assert!(
        fs_command(&FsOp::Mkdir("/C:/new".into()))
            .unwrap()
            .ends_with("[void][IO.Directory]::CreateDirectory('C:/new')")
    );
    let pair = |s: &str, d: &str| Pair {
        src: s.into(),
        dst: d.into(),
        replace: false,
    };
    assert!(fs_command(&FsOp::Copy(vec![pair("/C:/a", "/C:/A/b")])).is_err());
    assert!(fs_command(&FsOp::Move(vec![pair("/C:/a", "/C:/a")])).is_err());
    assert!(fs_command(&FsOp::Copy(vec![pair("/C:/a", "/C:/ab")])).is_ok());
    for bad in ["/C:/../Windows", "/var/x", "/C:/a*"] {
        assert!(
            fs_command(&FsOp::Delete(vec![bad.into()])).is_err(),
            "{bad}"
        );
    }
    assert!(sizes_command(&["/C:/a".into()]).unwrap().contains("'C:/a'"));
}

#[test]
fn actions_use_powershell_only() {
    let cases = [
        Action::ServiceRestart("sshd".into()),
        Action::ServiceStop("MSSQL$SQLEXPRESS".into()),
        Action::Kill {
            pid: 4242,
            force: true,
        },
        Action::Kill {
            pid: 4242,
            force: false,
        },
        Action::WhoOnPort(22),
        Action::LargestDirs("C:\\".into()),
        Action::Files(FsOp::Mkdir("/C:/x".into())),
    ];
    for a in &cases {
        let c = action_command(a).unwrap();
        for linux in [
            "systemctl",
            "kill -TERM",
            "kill -KILL",
            "ss -tunap",
            "du -xh",
            "mkdir --",
            "sudo ",
            "sh -c",
        ] {
            assert!(!c.contains(linux), "{a:?} → {c}");
        }
        assert!(
            action_script(a)
                .unwrap()
                .starts_with("$ErrorActionPreference = 'Stop'")
        );
    }
    assert_eq!(
        action_command(&Action::ServiceRestart("sshd".into())).unwrap(),
        "Restart-Service -Name 'sshd' -Force"
    );
    for refused in [
        Action::ServiceReload("sshd".into()),
        Action::Ban {
            jail: "sshd".into(),
            ip: "1.2.3.4".into(),
        },
        Action::Kill {
            pid: 4,
            force: true,
        },
        Action::ServiceStart("a;b".into()),
        Action::WhoOnPort(0),
        Action::LargestDirs("/etc".into()),
    ] {
        assert!(action_command(&refused).is_err(), "{refused:?}");
    }
}

#[test]
fn probe_tells_the_platforms_apart() {
    // probe.sh never prints os_family; only probe.ps1 on Windows does.
    let linux = crate::parse::parse_probe("uid=0\nbash=5.2\nos=ubuntu:24.04\nprobe=done\n");
    assert!(!linux.windows && linux.complete);
    let win = crate::parse::parse_probe(
        "os_family=windows\nuid=0\nbash=\nos=windows:10.0.22631\nssh=192.168.1.5 50000 192.168.1.6 22\nprobe=done\n",
    );
    assert!(win.windows && win.complete && win.is_root());
    assert_eq!(win.ssh_port, Some(22));
    assert!(!crate::parse::parse_probe("os_family=linux\n").windows);
    // probe.sh under Git Bash on a Windows server: complete, but not a Linux host.
    let git_bash =
        crate::parse::parse_probe("uid=1000\nbash=5.2\nuname=MINGW64_NT-10.0-22631\nprobe=done\n");
    assert!(git_bash.posix_on_windows && !git_bash.windows);
    let real = crate::parse::parse_probe("uname=Linux\nprobe=done\n");
    assert!(!real.posix_on_windows);
}

#[test]
fn discovery_names_tell_event_logs_apart() {
    let out = [
        "eventlog\tSystem\t1200",
        "eventlog\tMicrosoft-Windows-AAD/Operational\t5",
        "eventlog\tMicrosoft-Windows-Windows Firewall With Advanced Security/Firewall\t9",
        "eventlog\tbad;name\t1",
        "file\tC:/ProgramData/ssh/logs/sshd.log\tsudo",
        "file\t/etc/passwd\tr",
    ]
    .join("\n");
    let c = parse_discovery(&out);
    let ids: Vec<&str> = c.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "System",
            "AAD/Operational",
            "Windows Firewall With Advanced Security/Firewall",
            "sshd"
        ]
    );
    assert_eq!(c[1].target, "Microsoft-Windows-AAD/Operational");
    assert!(c[..3].iter().all(|c| c.kind == "eventlog"));
    assert_eq!(c[3].kind, "sudo-file");
    // What logs.ps1 reads: spaces in a channel name survive, invalid names are dropped.
    let input = log_sources_input(
        &[c[2].target.clone(), "x\nGO".into()],
        &[r"C:\a\b.log".into()],
    );
    assert_eq!(
        input,
        "E Microsoft-Windows-Windows Firewall With Advanced Security/Firewall\nF C:/a/b.log\nGO\n"
    );
}
