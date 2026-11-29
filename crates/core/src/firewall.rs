//! Firewall management through ufw (protocol §16, D-038).
//!
//! The collector reads ufw's user rules with `ufw show added`, one command line per rule
//! (`ufw allow from 10.0.0.0/24 to any port 3306 proto tcp`). Each line is parsed into a
//! [`UfwRule`] made of validated parts. Every command the app runs (add, delete, enable,
//! disable, default policy) is built again from those parts with [`shell_quote`]. Text the
//! server printed is never echoed into a command, and a line that doesn't parse cleanly
//! can't be edited from the app (it is shown, read-only).

use std::net::IpAddr;

use crate::shell::shell_quote;

/// What a rule does with a matching connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    Allow,
    Deny,
    Reject,
    /// Allow, but refuse an address that opens 6+ connections in 30 s.
    Limit,
}

impl Verdict {
    pub const ALL: [Verdict; 4] = [
        Verdict::Allow,
        Verdict::Deny,
        Verdict::Reject,
        Verdict::Limit,
    ];

    /// The ufw keyword.
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
            Verdict::Reject => "reject",
            Verdict::Limit => "limit",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Allow => "Allow",
            Verdict::Deny => "Deny",
            Verdict::Reject => "Reject",
            Verdict::Limit => "Limit",
        }
    }

    /// Lets the connection in (limit does, up to its rate).
    pub fn admits(self) -> bool {
        matches!(self, Verdict::Allow | Verdict::Limit)
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "allow" => Verdict::Allow,
            "deny" => Verdict::Deny,
            "reject" => Verdict::Reject,
            "limit" => Verdict::Limit,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Log {
    #[default]
    Off,
    /// `log`: new connections.
    New,
    /// `log-all`: every packet.
    All,
}

/// One side of a rule. All `None` = any address, any port.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Endpoint {
    /// Address or network (`203.0.113.5`, `10.0.0.0/24`, `2001:db8::/32`).
    pub addr: Option<String>,
    /// Port, list or range (`22`, `80,443`, `6000:6007`).
    pub port: Option<String>,
    /// Application profile (`OpenSSH`, `Nginx Full`).
    pub app: Option<String>,
}

impl Endpoint {
    fn is_any(&self) -> bool {
        self.addr.is_none() && self.port.is_none() && self.app.is_none()
    }
}

/// A ufw user rule, as `ufw show added` prints it and as the app creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwRule {
    pub verdict: Verdict,
    /// `ufw route …` (forwarded traffic).
    pub route: bool,
    /// Outgoing rule (`ufw allow out …`).
    pub out: bool,
    pub log: Log,
    pub iface_in: Option<String>,
    pub iface_out: Option<String>,
    /// `None` = any protocol.
    pub proto: Option<String>,
    pub from: Endpoint,
    pub to: Endpoint,
    pub comment: Option<String>,
}

// ───────────────────────────── validation ─────────────────────────────

/// `addr` or `addr/len` (v4 or v6). Returns the address as std prints it, with the length.
pub fn normalize_net(s: &str) -> Option<String> {
    let (a, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (s, None),
    };
    let addr: IpAddr = a.parse().ok()?;
    match len {
        None => Some(addr.to_string()),
        Some(l) => {
            if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u8 = l.parse().ok()?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            (n <= max).then(|| format!("{addr}/{n}"))
        }
    }
}

/// Does `net` (`addr` or `addr/len`) contain `ip`? v4-mapped v6 addresses count as v4.
pub fn net_contains(net: &str, ip: IpAddr) -> bool {
    let unmap = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    let ip = unmap(ip);
    let (a, len) = net.split_once('/').unwrap_or((net, ""));
    let Ok(base) = a.parse::<IpAddr>().map(unmap) else {
        return false;
    };
    match (base, ip) {
        (IpAddr::V4(b), IpAddr::V4(i)) => {
            let n: u32 = len.parse().unwrap_or(32).min(32);
            let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
            u32::from(b) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(b), IpAddr::V6(i)) => {
            let n: u32 = len.parse().unwrap_or(128).min(128);
            let mask = if n == 0 { 0 } else { u128::MAX << (128 - n) };
            u128::from(b) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// `22`, `80,443`, `6000:6007`, `80,443,8000:8080` (ufw allows up to 15 entries).
pub fn is_valid_ports(s: &str) -> bool {
    let port = |p: &str| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n > 0)
    };
    let parts: Vec<&str> = s.split(',').collect();
    (1..=15).contains(&parts.len())
        && parts.iter().all(|item| match item.split_once(':') {
            Some((a, b)) => port(a) && port(b) && a.parse::<u16>().ok() < b.parse::<u16>().ok(),
            None => port(item),
        })
}

/// Protocols ufw accepts.
pub fn is_valid_proto(s: &str) -> bool {
    matches!(
        s,
        "tcp" | "udp" | "ah" | "esp" | "gre" | "ipv6" | "igmp" | "vrrp"
    )
}

/// Network interface name (Linux allows 15 bytes; ufw refuses aliases like `eth0:1`).
pub fn is_valid_iface(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
}

/// ufw's own rule for profile names: a letter first, then letters, digits, ` _-.+`.
pub fn is_valid_app(s: &str) -> bool {
    let mut b = s.bytes();
    s.len() <= 64
        && s != "all"
        && b.next().is_some_and(|c| c.is_ascii_alphabetic())
        && b.all(|c| c.is_ascii_alphanumeric() || b" _-.+".contains(&c))
}

/// Rule comments: printable, no `'` (ufw refuses it), at most 128 bytes.
pub fn is_valid_comment(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.contains('\'') && !s.chars().any(char::is_control)
}

// ───────────────────────────── reading back ─────────────────────────────

/// Split on spaces, keeping `'quoted text'` as one token (ufw quotes app names with spaces
/// and comments). Returns `(token, was_quoted)`.
fn tokenize(s: &str) -> Option<Vec<(String, bool)>> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('\'') {
            let end = r.find('\'')?;
            out.push((r[..end].to_owned(), true));
            rest = r[end + 1..].trim_start();
        } else {
            let end = rest.find([' ', '\t']).unwrap_or(rest.len());
            let tok = &rest[..end];
            if tok.contains('\'') {
                return None;
            }
            out.push((tok.to_owned(), false));
            rest = rest[end..].trim_start();
        }
    }
    Some(out)
}

impl UfwRule {
    pub fn new(verdict: Verdict) -> Self {
        Self {
            verdict,
            route: false,
            out: false,
            log: Log::Off,
            iface_in: None,
            iface_out: None,
            proto: None,
            from: Endpoint::default(),
            to: Endpoint::default(),
            comment: None,
        }
    }

    /// Parse one rule of `ufw show added` (with or without the leading `ufw`). `None` when
    /// anything in it is unexpected: such a rule is shown but can't be edited here.
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        let line = line.strip_prefix("ufw ").unwrap_or(line);
        let toks = tokenize(line)?;
        let kw = |i: usize| toks.get(i).filter(|(_, q)| !q).map(|(t, _)| t.as_str());
        let val = |i: usize| toks.get(i).map(|(t, _)| t.as_str());
        let mut i = 0;
        let route = kw(0) == Some("route");
        if route {
            i += 1;
        }
        let mut r = Self::new(Verdict::parse(kw(i)?)?);
        r.route = route;
        i += 1;
        let mut target = false; // short syntax: one bare port/app
        let mut full = false;
        while i < toks.len() {
            match kw(i) {
                Some("in") if kw(i + 1) == Some("on") => {
                    let v = val(i + 2).filter(|v| is_valid_iface(v))?;
                    r.iface_in = Some(v.to_owned());
                    full = true;
                    i += 3;
                }
                Some("out") if kw(i + 1) == Some("on") => {
                    let v = val(i + 2).filter(|v| is_valid_iface(v))?;
                    r.iface_out = Some(v.to_owned());
                    full = true;
                    i += 3;
                }
                Some("in") => i += 1,
                Some("out") => {
                    r.out = true;
                    i += 1;
                }
                Some("log") => {
                    r.log = Log::New;
                    i += 1;
                }
                Some("log-all") => {
                    r.log = Log::All;
                    i += 1;
                }
                Some(dir @ ("from" | "to")) => {
                    if target {
                        return None;
                    }
                    full = true;
                    let mut ep = Endpoint::default();
                    match kw(i + 1)? {
                        "any" => {}
                        a => ep.addr = Some(normalize_net(a)?),
                    }
                    i += 2;
                    match kw(i) {
                        Some("port") => {
                            ep.port = Some(val(i + 1).filter(|p| is_valid_ports(p))?.to_owned());
                            i += 2;
                        }
                        Some("app") => {
                            ep.app = Some(val(i + 1).filter(|a| is_valid_app(a))?.to_owned());
                            i += 2;
                        }
                        _ => {}
                    }
                    if dir == "from" {
                        r.from = ep;
                    } else {
                        r.to = ep;
                    }
                }
                Some("proto") => {
                    r.proto = Some(kw(i + 1).filter(|p| is_valid_proto(p))?.to_owned());
                    i += 2;
                }
                Some("comment") => {
                    let c = toks.get(i + 1).filter(|(_, q)| *q)?;
                    if !is_valid_comment(&c.0) || i + 2 != toks.len() {
                        return None;
                    }
                    r.comment = Some(c.0.clone());
                    i += 2;
                }
                _ => {
                    // Short syntax target: `22/tcp`, `80,443/tcp`, `25`, `OpenSSH`, `'Nginx Full'`.
                    let (t, quoted) = toks.get(i)?;
                    if target || full {
                        return None;
                    }
                    target = true;
                    if !quoted && t.starts_with(|c: char| c.is_ascii_digit()) {
                        let (ports, proto) = match t.split_once('/') {
                            Some((p, pr)) => (p, Some(pr)),
                            None => (t.as_str(), None),
                        };
                        if !is_valid_ports(ports) || proto.is_some_and(|p| !is_valid_proto(p)) {
                            return None;
                        }
                        r.to.port = Some(ports.to_owned());
                        r.proto = proto.map(str::to_owned);
                    } else if is_valid_app(t) {
                        r.to.app = Some(t.clone());
                    } else {
                        return None;
                    }
                    i += 1;
                }
            }
        }
        // A rule needs something to match on besides its verdict (ufw always prints one).
        if !target && !full && r.proto.is_none() {
            return None;
        }
        Some(r)
    }

    // ───────────────────────────── writing ─────────────────────────────

    /// The rule's words in ufw's own order (mirrors ufw's `get_command`). Keywords are bare.
    /// For a command every value is shell-quoted; in ufw's style (`ufw_line`) only app names
    /// with spaces and comments are.
    fn words(&self, comment: bool, shell: bool) -> Vec<String> {
        let k = |s: &str| s.to_owned();
        let q = |s: &str| {
            if shell {
                shell_quote(s)
            } else if s.contains(' ') {
                format!("'{s}'")
            } else {
                s.to_owned()
            }
        };
        let mut w = vec![k(self.verdict.word())];
        let short = self.from.is_any()
            && self.to.addr.is_none()
            && self.iface_in.is_none()
            && self.iface_out.is_none()
            && (self.to.port.is_some() || self.to.app.is_some());
        let log = match self.log {
            Log::Off => None,
            Log::New => Some("log"),
            Log::All => Some("log-all"),
        };
        if short {
            if self.out {
                w.push(k("out"));
            }
            w.extend(log.map(k));
            match (&self.to.app, &self.to.port) {
                (Some(app), _) => w.push(q(app)),
                (None, Some(port)) => match &self.proto {
                    Some(p) => w.push(q(&format!("{port}/{p}"))),
                    None => w.push(q(port)),
                },
                (None, None) => {}
            }
        } else {
            if let Some(i) = &self.iface_in {
                w.extend([k("in"), k("on"), q(i)]);
            }
            if let Some(i) = &self.iface_out {
                w.extend([k("out"), k("on"), q(i)]);
            } else if self.out {
                w.push(k("out"));
            }
            w.extend(log.map(k));
            let mut sides = false;
            for (dir, ep) in [("from", &self.from), ("to", &self.to)] {
                if ep.is_any() {
                    continue;
                }
                sides = true;
                w.push(k(dir));
                w.push(ep.addr.as_deref().map_or_else(|| k("any"), q));
                if let Some(app) = &ep.app {
                    w.extend([k("app"), q(app)]);
                } else if let Some(port) = &ep.port {
                    w.extend([k("port"), q(port)]);
                }
            }
            if !sides && self.iface_in.is_none() && self.iface_out.is_none() {
                w.extend([k("to"), k("any")]);
            }
            if let Some(p) = &self.proto
                && self.to.app.is_none()
                && self.from.app.is_none()
            {
                w.extend([k("proto"), q(p)]);
            }
        }
        if comment && let Some(c) = &self.comment {
            let c = if shell {
                shell_quote(c)
            } else {
                format!("'{c}'")
            };
            w.extend([k("comment"), c]);
        }
        w
    }

    /// The rule as `ufw show added` prints it (`ufw allow from 10.0.0.0/24 to any port 3306`).
    /// For display and the demo host only; commands come from [`Self::add_command`].
    pub fn ufw_line(&self) -> String {
        format!(
            "ufw {}{}",
            if self.route { "route " } else { "" },
            self.words(true, false).join(" ")
        )
    }

    /// Check every part again (rules built in the UI, or parsed and then changed).
    pub fn validate(&self) -> Result<(), String> {
        for ep in [&self.from, &self.to] {
            if let Some(a) = &ep.addr
                && normalize_net(a).is_none()
            {
                return Err(format!("Not an address or network: {a:?}"));
            }
            if let Some(p) = &ep.port
                && !is_valid_ports(p)
            {
                return Err(format!("Not a port, list or range: {p:?}"));
            }
            if let Some(a) = &ep.app
                && !is_valid_app(a)
            {
                return Err(format!("Not an application profile name: {a:?}"));
            }
        }
        if let Some(p) = &self.proto
            && !is_valid_proto(p)
        {
            return Err(format!("Not a protocol ufw knows: {p:?}"));
        }
        for i in [&self.iface_in, &self.iface_out].into_iter().flatten() {
            if !is_valid_iface(i) {
                return Err(format!("Not an interface name: {i:?}"));
            }
        }
        if let Some(c) = &self.comment
            && !is_valid_comment(c)
        {
            return Err("Comments can't contain ' or control characters (128 bytes max)".into());
        }
        let multi = |p: &Option<String>| p.as_deref().is_some_and(|p| p.contains([',', ':']));
        if (multi(&self.to.port) || multi(&self.from.port))
            && !matches!(self.proto.as_deref(), Some("tcp" | "udp"))
        {
            return Err("Port lists and ranges need tcp or udp".into());
        }
        Ok(())
    }

    /// `ufw [prepend] allow …` — adds the rule (at the top with `first`).
    pub fn add_command(&self, first: bool) -> Result<String, String> {
        self.validate()?;
        let mut w = vec!["ufw".to_owned()];
        if self.route {
            w.push("route".into());
        }
        if first {
            w.push("prepend".into());
        }
        w.extend(self.words(true, true));
        Ok(w.join(" "))
    }

    /// `ufw delete allow …` — ufw matches a rule without its comment.
    pub fn delete_command(&self) -> Result<String, String> {
        self.validate()?;
        let mut w = vec!["ufw".to_owned()];
        if self.route {
            w.push("route".into());
        }
        w.push("delete".into());
        w.extend(self.words(false, true));
        Ok(w.join(" "))
    }

    // ───────────────────────────── display ─────────────────────────────

    fn port_text(port: &str, proto: Option<&str>) -> String {
        match proto {
            Some(p) => format!("{port}/{p}"),
            None => port.to_owned(),
        }
    }

    /// Like `ufw status`'s "To" column: `22/tcp`, `10.1.0.5 5432/tcp`, `8080 on eth0`, `OpenSSH`.
    pub fn to_text(&self) -> String {
        let proto = self.proto.as_deref();
        let mut s = match (&self.to.app, &self.to.addr, &self.to.port) {
            (Some(app), _, _) => app.clone(),
            (None, Some(a), Some(p)) => format!("{a} {}", Self::port_text(p, proto)),
            (None, Some(a), None) => a.clone(),
            (None, None, Some(p)) => Self::port_text(p, proto),
            (None, None, None) => match proto {
                Some(p) => format!("Anywhere/{p}"),
                None => "Anywhere".into(),
            },
        };
        let iface = if self.route || self.out {
            &self.iface_out
        } else {
            &self.iface_in
        };
        if let Some(i) = iface {
            s.push_str(" on ");
            s.push_str(i);
        }
        s
    }

    /// `ALLOW IN`, `DENY OUT`, `LIMIT IN`, `ALLOW FWD`.
    pub fn action_text(&self) -> String {
        let dir = if self.route {
            "FWD"
        } else if self.out {
            "OUT"
        } else {
            "IN"
        };
        format!("{} {dir}", self.verdict.word().to_ascii_uppercase())
    }

    /// Like `ufw status`'s "From" column: `Anywhere`, `10.0.0.0/24`, `203.0.113.5 port 53`.
    pub fn from_text(&self) -> String {
        let mut s = match (&self.from.app, &self.from.addr, &self.from.port) {
            (Some(app), Some(a), _) => format!("{a} ({app})"),
            (Some(app), None, _) => app.clone(),
            (None, Some(a), Some(p)) => format!("{a} port {p}"),
            (None, Some(a), None) => a.clone(),
            (None, None, Some(p)) => format!("Anywhere port {p}"),
            (None, None, None) => "Anywhere".into(),
        };
        if self.route
            && let Some(i) = &self.iface_in
        {
            s.push_str(" on ");
            s.push_str(i);
        }
        s
    }

    /// Short human text for titles: `allow 22/tcp`, `deny from 203.0.113.5`,
    /// `allow 3306/tcp from 10.0.0.0/24`.
    pub fn summary(&self) -> String {
        let mut s = self.verdict.word().to_owned();
        if self.out {
            s.push_str(" out");
        }
        if !self.to.is_any() || self.iface_in.is_some() || self.iface_out.is_some() {
            s.push(' ');
            s.push_str(&self.to_text());
        } else if let Some(p) = &self.proto {
            // `deny tcp from 203.0.113.5`
            s.push(' ');
            s.push_str(p);
        }
        let from = self.from_text();
        if from != "Anywhere" {
            s.push_str(" from ");
            s.push_str(&from);
        }
        s
    }

    /// A source address alone (`deny from 203.0.113.5`): what "block this IP" creates.
    pub fn blocks_address(&self, ip: &str) -> bool {
        !self.verdict.admits()
            && !self.route
            && !self.out
            && self.from.addr.as_deref() == Some(ip)
            && self.from.port.is_none()
            && self.from.app.is_none()
            && self.to.is_any()
            && self.proto.is_none()
            && self.iface_in.is_none()
    }

    // ───────────────────────────── lockout check ─────────────────────────────

    /// Does this rule match a new SSH connection? `Some(true)` surely, `Some(false)` surely
    /// not, `None` can't tell (interfaces, unknown application ports, …).
    fn matches_ssh(&self, ssh: &SshLink) -> Option<bool> {
        if self.route || self.out {
            return Some(false);
        }
        let mut sure = true;
        if self.proto.as_deref().is_some_and(|p| p != "tcp") {
            return Some(false);
        }
        match (&self.to.app, &self.to.port) {
            (Some(app), _) => {
                if app == "OpenSSH" {
                    if ssh.port != 22 {
                        return Some(false);
                    }
                } else {
                    sure = false;
                }
            }
            (None, Some(p)) => {
                if !ports_contain(p, ssh.port) {
                    return Some(false);
                }
            }
            (None, None) => {}
        }
        if let Some(a) = &self.to.addr {
            match ssh.server {
                Some(ip) if net_contains(a, ip) => {}
                Some(_) => return Some(false),
                None => sure = false,
            }
        }
        if let Some(a) = &self.from.addr {
            match ssh.client {
                Some(ip) if net_contains(a, ip) => {}
                Some(_) => return Some(false),
                None => sure = false,
            }
        }
        if self.from.port.is_some() || self.from.app.is_some() || self.iface_in.is_some() {
            sure = false;
        }
        sure.then_some(true)
    }
}

/// Is `port` in a ufw port spec (`22`, `80,443`, `6000:6007`)?
pub fn ports_contain(spec: &str, port: u16) -> bool {
    spec.split(',').any(|item| match item.split_once(':') {
        Some((a, b)) => match (a.parse::<u16>(), b.parse::<u16>()) {
            (Ok(a), Ok(b)) => (a..=b).contains(&port),
            _ => false,
        },
        None => item.parse::<u16>() == Ok(port),
    })
}

/// The SSH connection SecureWire is using, as the server sees it (`$SSH_CONNECTION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshLink {
    pub port: u16,
    pub client: Option<IpAddr>,
    pub server: Option<IpAddr>,
}

/// Would ufw surely let a new SSH connection in (this app's next reconnect)? The first rule
/// that matches decides; a deny rule that *might* match counts as a block, an allow rule
/// that might match doesn't count. With no match, the default incoming policy decides.
pub fn ssh_admitted<'a>(
    rules: impl IntoIterator<Item = &'a UfwRule>,
    default_incoming: &str,
    ssh: &SshLink,
) -> bool {
    for r in rules {
        match r.matches_ssh(ssh) {
            Some(true) => return r.verdict.admits(),
            None if !r.verdict.admits() => return false,
            _ => {}
        }
    }
    default_incoming == "allow"
}

// ───────────────────────────── state from the collector ─────────────────────────────

/// One line of `ufw show added`, ready to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwEntry {
    /// Parsed into checked parts: it can be deleted from the app.
    pub rule: Option<UfwRule>,
    /// The line as ufw printed it, control characters stripped (hover text; the row itself
    /// when `rule` is `None`).
    pub text: String,
    /// `ufw status` columns (empty when `rule` is `None`).
    pub to: String,
    pub action: String,
    pub from: String,
}

impl UfwEntry {
    pub fn new(line: &str) -> Self {
        let rule = UfwRule::parse(line);
        let col = |f: fn(&UfwRule) -> String| {
            rule.as_ref()
                .map(|r| crate::logs::sanitize(&f(r)))
                .unwrap_or_default()
        };
        Self {
            to: col(UfwRule::to_text),
            action: col(UfwRule::action_text),
            from: col(UfwRule::from_text),
            text: crate::logs::sanitize(line.trim()),
            rule,
        }
    }
}

/// ufw as installed on the host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ufw {
    pub active: bool,
    /// The default incoming policy ufw applies: `deny`, `reject` or `allow` ("" unknown).
    pub incoming: String,
    /// User rules in the order ufw checks them (IPv4/IPv6 twins are one entry).
    pub rules: Vec<UfwEntry>,
    /// `ufw show added` was read (otherwise the rules can't be edited).
    pub listed: bool,
}

impl Ufw {
    pub fn parsed(&self) -> impl Iterator<Item = &UfwRule> {
        self.rules.iter().filter_map(|e| e.rule.as_ref())
    }

    /// Every line of `ufw show added` parsed: the lockout check sees all of them.
    pub fn fully_parsed(&self) -> bool {
        self.rules.iter().all(|e| e.rule.is_some())
    }

    /// The rule that blocks this source address, if any (for "Unblock").
    pub fn block_for(&self, ip: &str) -> Option<&UfwRule> {
        self.parsed().find(|r| r.blocks_address(ip))
    }

    /// Whether a new SSH connection would surely get in with these rules and policy, once
    /// ufw is active. Unparsed lines make it unsure (→ `false`).
    pub fn admits_ssh(&self, ssh: &SshLink) -> bool {
        self.fully_parsed() && ssh_admitted(self.parsed(), &self.incoming, ssh)
    }

    /// The same check after `op` ran.
    pub fn admits_ssh_after(&self, op: &FwOp, ssh: &SshLink) -> bool {
        let (rules, incoming) = self.after(op);
        self.fully_parsed() && ssh_admitted(&rules, &incoming, ssh)
    }

    /// `op` turns "the rules we can read let SSH in" into "they don't". Unparsed lines are
    /// ignored here, so a host with one odd rule still gets the lockout warning.
    pub fn cuts_ssh(&self, op: &FwOp, ssh: &SshLink) -> bool {
        let (rules, incoming) = self.after(op);
        ssh_admitted(self.parsed(), &self.incoming, ssh) && !ssh_admitted(&rules, &incoming, ssh)
    }

    /// The parsed rules and default incoming policy once `op` ran.
    fn after(&self, op: &FwOp) -> (Vec<UfwRule>, String) {
        let mut rules: Vec<UfwRule> = self.parsed().cloned().collect();
        let mut incoming = self.incoming.clone();
        match op {
            FwOp::Add { rule, first: true } => rules.insert(0, rule.clone()),
            FwOp::Add { rule, first: false } => rules.push(rule.clone()),
            FwOp::Delete(rule) => {
                let bare = |r: &UfwRule| UfwRule {
                    comment: None,
                    ..r.clone()
                };
                if let Some(i) = rules.iter().position(|r| bare(r) == bare(rule)) {
                    rules.remove(i);
                }
            }
            FwOp::DefaultIncoming(v) => incoming = v.word().to_owned(),
            FwOp::Enable { allow_ssh: Some(p) } => {
                let mut r = UfwRule::new(Verdict::Allow);
                r.to.port = Some(p.to_string());
                r.proto = Some("tcp".into());
                rules.push(r);
            }
            FwOp::Enable { allow_ssh: None } | FwOp::Disable => {}
        }
        (rules, incoming)
    }

    /// Parse the collector's ufw block: `ufw status verbose`, then `@@defaults` (the
    /// policy lines of `/etc/default/ufw`), then `@@added` (`ufw show added`).
    pub fn parse_block<'a>(lines: impl IntoIterator<Item = &'a str>) -> Ufw {
        #[derive(PartialEq)]
        enum Part {
            Status,
            Defaults,
            Added,
        }
        let mut u = Ufw::default();
        let mut part = Part::Status;
        let mut status_incoming = None;
        for l in lines {
            match l.trim_end() {
                "@@defaults" => part = Part::Defaults,
                "@@added" => {
                    part = Part::Added;
                    u.listed = true;
                }
                l => match part {
                    Part::Status => {
                        if let Some(s) = l.strip_prefix("Status:") {
                            u.active = s.trim() == "active";
                        } else if let Some(d) = l.strip_prefix("Default:") {
                            status_incoming = d
                                .split(',')
                                .find(|p| p.contains("(incoming)"))
                                .and_then(|p| p.split_whitespace().next())
                                .map(str::to_owned);
                        }
                    }
                    Part::Defaults => {
                        if let Some(v) = l.strip_prefix("DEFAULT_INPUT_POLICY=") {
                            u.incoming = match v.trim().trim_matches('"') {
                                "DROP" => "deny",
                                "ACCEPT" => "allow",
                                "REJECT" => "reject",
                                _ => "",
                            }
                            .to_owned();
                        }
                    }
                    Part::Added => {
                        let l = l.trim();
                        if l.starts_with("ufw ") {
                            u.rules.push(UfwEntry::new(l));
                        }
                    }
                },
            }
        }
        if let Some(i) = status_incoming {
            u.incoming = i;
        }
        u
    }
}

// ───────────────────────────── actions ─────────────────────────────

/// A change to the firewall (always through ufw, always as root, always confirmed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FwOp {
    /// Add a rule; `first` puts it above the others (`ufw prepend`), which is what makes a
    /// deny for one address beat an earlier allow.
    Add {
        rule: UfwRule,
        first: bool,
    },
    Delete(UfwRule),
    /// `allow_ssh`: no rule lets SSH in yet, so allow this port first.
    Enable {
        allow_ssh: Option<u16>,
    },
    Disable,
    /// Default policy for incoming connections (allow, deny or reject).
    DefaultIncoming(Verdict),
}

impl FwOp {
    pub fn command(&self) -> Result<String, String> {
        Ok(match self {
            FwOp::Add { rule, first } => rule.add_command(*first)?,
            FwOp::Delete(rule) => rule.delete_command()?,
            FwOp::Enable { allow_ssh: None } => "ufw --force enable".into(),
            FwOp::Enable { allow_ssh: Some(0) } => return Err("Port must be 1–65535".into()),
            FwOp::Enable { allow_ssh: Some(p) } => format!(
                "ufw allow {} && ufw --force enable",
                shell_quote(&format!("{p}/tcp"))
            ),
            FwOp::Disable => "ufw disable".into(),
            FwOp::DefaultIncoming(Verdict::Limit) => {
                return Err("The default policy is allow, deny or reject".into());
            }
            FwOp::DefaultIncoming(v) => format!("ufw default {} incoming", v.word()),
        })
    }

    pub fn verb(&self) -> String {
        match self {
            FwOp::Add { rule, .. } => {
                let mut s = rule.summary();
                if let Some(c) = s.get(..1) {
                    s.replace_range(..1, &c.to_ascii_uppercase());
                }
                s
            }
            FwOp::Delete(rule) => format!("Delete rule {}", rule.summary()),
            FwOp::Enable { allow_ssh: None } => "Enable ufw".into(),
            FwOp::Enable { allow_ssh: Some(p) } => format!("Allow SSH ({p}/tcp) and enable ufw"),
            FwOp::Disable => "Disable ufw".into(),
            FwOp::DefaultIncoming(v) => format!("{} incoming by default", v.label()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ufw show added` from ufw 0.36.2 (Ubuntu 24.04), every rule shape it prints. The
    /// commands built from these lines were run through that ufw: each added its rule and
    /// each delete removed it.
    const SHOW_ADDED: &str = "Added user rules (see 'ufw status' for running firewall):
ufw deny from 198.51.100.7
ufw allow 22/tcp
ufw allow 80,443/tcp
ufw allow from 10.0.0.0/24 to any port 3306 proto tcp comment 'mysql lan'
ufw limit 2222/tcp
ufw deny from 203.0.113.5
ufw reject 25
ufw allow in on eth0 to any port 8080
ufw allow out 53/udp
ufw allow 6000:6007/tcp
ufw allow from 10.1.0.0/16 to 10.1.0.5 port 5432 proto tcp
ufw route allow in on eth0 out on eth1
ufw allow 'Nginx Full'
ufw allow OpenSSH
ufw allow from 10.0.0.9 to any app OpenSSH
ufw allow log 7000/tcp
ufw allow 7001/udp comment 'game server'
ufw allow from 2001:db8::/32 to any port 22 proto tcp
ufw allow from 10.2.0.0/16 port 53 proto udp
ufw deny out on eth1 to 192.0.2.0/24
ufw allow from 10.3.0.1 proto gre";

    fn rules() -> Vec<UfwRule> {
        SHOW_ADDED
            .lines()
            .skip(1)
            .map(|l| UfwRule::parse(l).unwrap_or_else(|| panic!("{l}")))
            .collect()
    }

    #[test]
    fn every_shape_round_trips() {
        // Re-serialized, every rule prints exactly as ufw printed it; the command is the
        // same words with every value quoted.
        for (line, r) in SHOW_ADDED.lines().skip(1).zip(rules()) {
            assert_eq!(r.ufw_line(), line);
            let ours = r.add_command(false).unwrap().replace('\'', "");
            assert_eq!(ours, line.replace('\'', ""), "{line}");
        }
    }

    #[test]
    fn columns_like_ufw_status() {
        let r = rules();
        let cols: Vec<(String, String, String)> = r
            .iter()
            .map(|r| (r.to_text(), r.action_text(), r.from_text()))
            .collect();
        let c = |i: usize| (cols[i].0.as_str(), cols[i].1.as_str(), cols[i].2.as_str());
        assert_eq!(c(0), ("Anywhere", "DENY IN", "198.51.100.7"));
        assert_eq!(c(1), ("22/tcp", "ALLOW IN", "Anywhere"));
        assert_eq!(c(3), ("3306/tcp", "ALLOW IN", "10.0.0.0/24"));
        assert_eq!(c(4), ("2222/tcp", "LIMIT IN", "Anywhere"));
        assert_eq!(c(6), ("25", "REJECT IN", "Anywhere"));
        assert_eq!(c(7), ("8080 on eth0", "ALLOW IN", "Anywhere"));
        assert_eq!(c(8), ("53/udp", "ALLOW OUT", "Anywhere"));
        assert_eq!(c(10), ("10.1.0.5 5432/tcp", "ALLOW IN", "10.1.0.0/16"));
        assert_eq!(c(11), ("Anywhere on eth1", "ALLOW FWD", "Anywhere on eth0"));
        assert_eq!(c(12), ("Nginx Full", "ALLOW IN", "Anywhere"));
        assert_eq!(c(14), ("OpenSSH", "ALLOW IN", "10.0.0.9"));
        assert_eq!(r[3].comment.as_deref(), Some("mysql lan"));
        assert_eq!(r[15].log, Log::New);
    }

    #[test]
    fn commands() {
        let r = rules();
        assert_eq!(
            r[3].add_command(false).unwrap(),
            "ufw allow from '10.0.0.0/24' to any port '3306' proto 'tcp' comment 'mysql lan'"
        );
        // ufw finds a commented rule without its comment.
        assert_eq!(
            r[3].delete_command().unwrap(),
            "ufw delete allow from '10.0.0.0/24' to any port '3306' proto 'tcp'"
        );
        assert_eq!(r[1].delete_command().unwrap(), "ufw delete allow '22/tcp'");
        assert_eq!(
            r[11].delete_command().unwrap(),
            "ufw route delete allow in on 'eth0' out on 'eth1'"
        );
        assert_eq!(
            r[12].delete_command().unwrap(),
            "ufw delete allow 'Nginx Full'"
        );
        assert_eq!(
            r[0].add_command(true).unwrap(),
            "ufw prepend deny from '198.51.100.7'"
        );
        assert_eq!(
            FwOp::Enable {
                allow_ssh: Some(22)
            }
            .command()
            .unwrap(),
            "ufw allow '22/tcp' && ufw --force enable"
        );
        assert_eq!(
            FwOp::DefaultIncoming(Verdict::Deny).command().unwrap(),
            "ufw default deny incoming"
        );
        assert!(FwOp::DefaultIncoming(Verdict::Limit).command().is_err());
        assert_eq!(
            FwOp::Delete(r[1].clone()).verb(),
            "Delete rule allow 22/tcp"
        );
        assert_eq!(
            FwOp::Add {
                rule: r[3].clone(),
                first: false
            }
            .verb(),
            "Allow 3306/tcp from 10.0.0.0/24"
        );
        assert!(r[0].blocks_address("198.51.100.7") && !r[1].blocks_address("198.51.100.7"));
        assert_eq!(r[0].summary(), "deny from 198.51.100.7");
        assert_eq!(r[20].summary(), "allow gre from 10.3.0.1");
        assert_eq!(r[3].summary(), "allow 3306/tcp from 10.0.0.0/24");
    }

    #[test]
    fn hostile_or_odd_lines_are_read_only() {
        for bad in [
            "ufw allow 22/tcp; reboot",
            "ufw allow $(reboot)",
            "ufw allow from 1.2.3.4; id to any",
            "ufw allow from `id`",
            "ufw allow 22/tcp comment 'unterminated",
            "ufw allow 22/tcp comment 'x' extra",
            "ufw allow in on eth0;id to any port 22",
            "ufw allow 99999",
            "ufw allow 0",
            "ufw allow 10:5/tcp",
            "ufw allow from 300.1.1.1",
            "ufw allow from 10.0.0.0/33",
            "ufw allow proto icmpx from 1.2.3.4",
            "ufw allow 'all'",
            "ufw allow 22/tcp 80/tcp",
            "ufw permit 22",
            "ufw allow",
            "ufw allow in",
            "ufw allow 22 to any port 23",
            "ufw allow 'x'y'",
        ] {
            assert_eq!(UfwRule::parse(bad), None, "{bad}");
        }
        // Values are always quoted, so even a valid odd app name stays one word.
        let r = UfwRule::parse("ufw allow 'My App+1'").unwrap();
        assert_eq!(r.delete_command().unwrap(), "ufw delete allow 'My App+1'");
    }

    #[test]
    fn validation_of_built_rules() {
        let mut r = UfwRule::new(Verdict::Allow);
        r.to.port = Some("80,443".into());
        assert!(r.add_command(false).is_err(), "list without tcp/udp");
        r.proto = Some("tcp".into());
        assert_eq!(r.add_command(false).unwrap(), "ufw allow '80,443/tcp'");
        r.comment = Some("it's".into());
        assert!(r.add_command(false).is_err());
        r.comment = Some("web $(id) \"x\"".into());
        assert_eq!(
            r.add_command(false).unwrap(),
            "ufw allow '80,443/tcp' comment 'web $(id) \"x\"'"
        );
        r.comment = Some("a\nb".into());
        assert!(r.add_command(false).is_err());
        r.comment = None;
        r.from.addr = Some("1.2.3.4; reboot".into());
        assert!(r.add_command(false).is_err());
        r.from.addr = Some("10.0.0.0/8".into());
        assert_eq!(
            r.add_command(true).unwrap(),
            "ufw prepend allow from '10.0.0.0/8' to any port '80,443' proto 'tcp'"
        );
        r.iface_in = Some("eth0 x".into());
        assert!(r.add_command(false).is_err());
    }

    #[test]
    fn networks() {
        assert_eq!(normalize_net("10.0.0.0/24").as_deref(), Some("10.0.0.0/24"));
        assert_eq!(normalize_net("2001:DB8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(normalize_net("10.0.0.0/"), None);
        assert_eq!(normalize_net("10.0.0.0/+8"), None);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(net_contains("10.0.0.0/24", ip("10.0.0.77")));
        assert!(!net_contains("10.0.0.0/24", ip("10.0.1.1")));
        assert!(net_contains("0.0.0.0/0", ip("8.8.8.8")));
        assert!(net_contains("203.0.113.5", ip("::ffff:203.0.113.5")));
        assert!(net_contains("2001:db8::/32", ip("2001:db8:1::5")));
        assert!(!net_contains("2001:db8::/32", ip("10.0.0.1")));
        assert!(ports_contain("80,443,8000:8080", 8022) && !ports_contain("80,443", 22));
    }

    #[test]
    fn ssh_lockout_check() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let ssh = SshLink {
            port: 22,
            client: ip("198.51.100.24"),
            server: ip("203.0.113.10"),
        };
        let p = |l: &str| UfwRule::parse(l).unwrap();
        let allow22 = p("allow 22/tcp");
        assert!(ssh_admitted([&allow22], "deny", &ssh));
        assert!(!ssh_admitted([], "deny", &ssh));
        assert!(ssh_admitted([], "allow", &ssh));
        // First match wins: a prepended block of our own address beats the allow.
        let block_me = p("deny from 198.51.100.24");
        assert!(!ssh_admitted([&block_me, &allow22], "deny", &ssh));
        assert!(ssh_admitted([&allow22, &block_me], "deny", &ssh));
        // Someone else's address doesn't matter.
        let block_other = p("deny from 192.0.2.1");
        assert!(ssh_admitted([&block_other, &allow22], "deny", &ssh));
        // Allowed only from another network: not admitted.
        assert!(!ssh_admitted(
            [&p("allow from 10.0.0.0/8 to any port 22 proto tcp")],
            "deny",
            &ssh
        ));
        assert!(ssh_admitted(
            [&p("allow from 198.51.100.0/24 to any port 22 proto tcp")],
            "deny",
            &ssh
        ));
        // OpenSSH profile, limit, ranges.
        assert!(ssh_admitted([&p("allow OpenSSH")], "deny", &ssh));
        assert!(ssh_admitted([&p("limit 22/tcp")], "deny", &ssh));
        assert!(ssh_admitted([&p("allow 20:30/tcp")], "deny", &ssh));
        assert!(!ssh_admitted([&p("allow 22/udp")], "deny", &ssh));
        // Can't tell (interface): an allow doesn't count, a deny counts as a block.
        assert!(!ssh_admitted(
            [&p("allow in on eth0 to any port 22")],
            "deny",
            &ssh
        ));
        assert!(!ssh_admitted(
            [&p("deny in on eth0 to any port 22"), &allow22],
            "deny",
            &ssh
        ));
        // Unknown client address: a source-restricted allow doesn't count.
        let blind = SshLink {
            client: None,
            ..ssh
        };
        assert!(!ssh_admitted(
            [&p("allow from 198.51.100.0/24 to any port 22 proto tcp")],
            "deny",
            &blind
        ));
        // Ops: enable with and without the SSH rule, delete, default policy.
        let u = Ufw::parse_block(
            "Status: inactive\n@@defaults\nDEFAULT_INPUT_POLICY=\"DROP\"\n@@added\nAdded user rules (see 'ufw status' for running firewall):\nufw allow 80/tcp"
                .lines(),
        );
        assert!(!u.active && u.listed && u.incoming == "deny");
        assert!(!u.admits_ssh(&ssh));
        assert!(u.admits_ssh_after(
            &FwOp::Enable {
                allow_ssh: Some(22)
            },
            &ssh
        ));
        let u2 = Ufw::parse_block(
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n@@added\nufw allow 22/tcp comment 'ssh'"
                .lines(),
        );
        assert!(u2.active && u2.admits_ssh(&ssh));
        assert!(!u2.admits_ssh_after(&FwOp::Delete(allow22.clone()), &ssh));
        assert!(u2.admits_ssh_after(&FwOp::DefaultIncoming(Verdict::Reject), &ssh));
        assert!(!u2.admits_ssh_after(
            &FwOp::Add {
                rule: block_me.clone(),
                first: true
            },
            &ssh
        ));
        assert!(u2.admits_ssh_after(
            &FwOp::Add {
                rule: block_me,
                first: false
            },
            &ssh
        ));
        // An unparsed line makes the check unsure.
        let u3 =
            Ufw::parse_block("Status: active\n@@added\nufw allow 22/tcp\nufw weird thing".lines());
        assert_eq!(u3.rules.len(), 2);
        assert!(u3.rules[1].rule.is_none() && !u3.admits_ssh(&ssh));
        // …but deleting the SSH rule there still counts as cutting SSH off.
        assert!(u3.cuts_ssh(&FwOp::Delete(allow22.clone()), &ssh));
        assert!(!u3.cuts_ssh(&FwOp::DefaultIncoming(Verdict::Reject), &ssh));
    }

    #[test]
    fn block_parsing() {
        let u = Ufw::parse_block(
            "Status: active\nLogging: on (low)\nDefault: reject (incoming), allow (outgoing), disabled (routed)\n\n\
             To  Action  From\n--  ------  ----\n22/tcp  ALLOW IN  Anywhere\n@@defaults\nDEFAULT_INPUT_POLICY=\"DROP\"\n@@added\n\
             Added user rules (see 'ufw status' for running firewall):\n(None)"
                .lines(),
        );
        // The live status wins over the file; "(None)" means no rules.
        assert_eq!(u.incoming, "reject");
        assert!(u.active && u.listed && u.rules.is_empty());
        let old = Ufw::parse_block("Status: inactive".lines());
        assert!(!old.listed && old.incoming.is_empty());
        let ctl = Ufw::parse_block("@@added\nufw allow 22/tcp comment 'a\u{1b}[31mb'".lines());
        assert!(ctl.rules[0].rule.is_none() && !ctl.rules[0].text.contains('\u{1b}'));
    }
}
