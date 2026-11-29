//! Right panel — WATCH (ui-spec §3.5): services, firewall, security, scheduled.

use egui::{Align, Layout, RichText, ScrollArea, Sense, Ui, vec2};
use egui_phosphor::regular as ph;
use sw_core::Section;
use sw_core::config::ServiceMode;
use sw_core::format;
use sw_core::metrics::RingBuffer;
use sw_core::model::{ActiveState, ServiceInfo};

use sw_core::actions::Action as SrvAction;
use sw_core::shell::shell_quote;

use crate::state::{HostUi, HostView, Request};
use crate::theme::tok::*;
use crate::widgets::{self as w, right, section};

pub enum Action {
    None,
    RefreshServices,
    OpenPicker,
    SetLive(bool),
}

pub fn show(
    ui: &mut Ui,
    v: &HostView,
    hu: &mut HostUi,
    mode: ServiceMode,
    poll_secs: u32,
) -> Action {
    let mut action = Action::None;
    super::panel_header(ui, "WATCH", |ui| {
        if w::icon_button(ui, ph::ARROWS_CLOCKWISE, "Refresh services now (F5)", false).clicked() {
            action = Action::RefreshServices;
        }
    });
    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        services(ui, v, hu, mode, poll_secs, &mut action);
        firewall(ui, v, hu);
        security(ui, v, hu);
        scheduled(ui, v, hu);
    });
    action
}

fn open(hu: &mut HostUi, key: &'static str) -> bool {
    hu.is_open(key)
}

fn needs(ui: &mut Ui, v: &HostView, s: Section) -> bool {
    match v.section_errors.get(&s).map(String::as_str) {
        Some("needs-sudo") => {
            ui.label(w::faint(
                "Needs sudo — click \"no sudo\" in the status bar to enter the password.",
            ));
            true
        }
        Some("unavailable") => {
            ui.label(w::faint(
                "Not available: the tool is missing or sudo refused.",
            ));
            true
        }
        Some("missing") => {
            ui.label(w::faint("Not installed on this host."));
            true
        }
        _ => false,
    }
}

fn services(
    ui: &mut Ui,
    v: &HostView,
    hu: &mut HostUi,
    mode: ServiceMode,
    poll_secs: u32,
    action: &mut Action,
) {
    let mut is_open = open(hu, "services");
    let mut live = mode == ServiceMode::Live;
    let was_live = live;
    let failed = v
        .services
        .iter()
        .filter(|s| s.active == ActiveState::Failed)
        .count();
    // Both closures below can request these; resolved after `section` returns.
    let (pick, refresh) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
    section(
        ui,
        &mut is_open,
        ph::GEAR_FINE,
        "Services",
        |ui| {
            if w::icon_button(ui, ph::PLUS, "Choose services…", false).clicked() {
                pick.set(true);
            }
            w::switch(ui, &mut live, if was_live { "Live" } else { "Off" })
                .on_hover_text("Live: systemd pushes state changes over the same connection");
            if failed > 0 {
                w::badge(ui, &format!("{failed} failed"), ERR, ERR_DIM);
            }
        },
        |ui| {
            if v.services.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(w::faint("No services watched ·"));
                    if ui
                        .link(RichText::new("choose services").size(11.0))
                        .clicked()
                    {
                        pick.set(true);
                    }
                });
            }
            for s in &v.services {
                service_row(ui, s, &v.listeners, &mut hu.requests);
            }
            ui.add_space(6.0);
            if v.services.is_empty() {
                return; // nothing watched → no mode footer
            }
            ui.horizontal(|ui| match mode {
                ServiceMode::Live if v.live_watching => {
                    w::dot(ui, OK);
                    ui.label(w::faint(
                        "Live · state changes pushed by systemd · resources every 30s",
                    ));
                }
                ServiceMode::Live => {
                    w::dot(ui, WARN);
                    ui.label(w::faint(
                        "Live · polling every 5s (journal not readable without sudo)",
                    ));
                }
                ServiceMode::Poll => {
                    ui.label(RichText::new(ph::CLOCK_COUNTDOWN).color(TX3));
                    ui.label(w::faint(format!("Polling every {poll_secs}s")));
                }
                ServiceMode::Manual => {
                    ui.label(RichText::new(ph::CLOCK_COUNTDOWN).color(TX3));
                    let age = v
                        .age_s(Section::Svc)
                        .map_or("never".into(), |a| format!("{a:.0}s ago"));
                    ui.label(w::faint(format!("Checked {age}")));
                    if ui.link(RichText::new("refresh").size(11.0)).clicked() {
                        refresh.set(true);
                    }
                }
            });
        },
    );
    hu.open.insert("services", is_open);
    if live != was_live {
        *action = Action::SetLive(live);
    } else if pick.get() {
        *action = Action::OpenPicker;
    } else if refresh.get() {
        *action = Action::RefreshServices;
    }
}

fn service_row(
    ui: &mut Ui,
    s: &ServiceInfo,
    listeners: &[sw_core::model::Listener],
    reqs: &mut Vec<Request>,
) {
    let failed = s.active == ActiveState::Failed;
    let (color, state) = match s.active {
        _ if s.sub == "not-found" => (WARN, "unit not found on this host".to_owned()),
        ActiveState::Active | ActiveState::Reloading if s.sub == "running" => {
            (OK, "running".to_owned())
        }
        ActiveState::Active => (TX3, s.sub.clone()),
        ActiveState::Failed => (ERR, format!("failed · {}", s.result)),
        ActiveState::Activating | ActiveState::Deactivating => (WARN, s.sub.clone()),
        _ => (TX3, s.sub.clone()),
    };
    let age = s.state_age_s.map(format::duration).unwrap_or_default();
    let sub = match (failed, age.is_empty()) {
        (_, true) => state,
        (true, false) => format!("{state} · {age} ago"),
        (false, false) => format!("{state} · {age}"),
    };
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 38.0), Sense::click());
    service_menu(&resp, s, listeners, reqs);
    let bg = match (failed, resp.hovered()) {
        (true, _) => Some(ERR_DIM),
        (false, true) => Some(BG2),
        _ => None,
    };
    if let Some(bg) = bg {
        ui.painter()
            .rect_filled(rect.expand2(vec2(6.0, 0.0)), 3, bg);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    w::dot(&mut child, color);
    child.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.add_space(3.0);
        ui.label(w::mono(s.short_name(), TX0));
        ui.label(
            RichText::new(sub)
                .size(11.0)
                .color(if failed { ERR } else { TX2 }),
        );
    });
    child.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.add_space(3.0);
            ui.with_layout(Layout::top_down(Align::Max), |ui| {
                ui.label(w::meta(s.memory.map(format::bytes).unwrap_or_default()));
                let pid = if s.main_pid > 0 {
                    format!("pid {}", s.main_pid)
                } else if s.id.ends_with(".timer") {
                    "timer".into()
                } else {
                    String::new()
                };
                ui.label(w::meta(pid));
            });
        });
    });
}

fn policy_color(p: &str) -> egui::Color32 {
    match p {
        "deny" | "drop" | "reject" => ERR,
        "allow" | "accept" => OK,
        _ => TX2,
    }
}

fn verdict_color(action: &str) -> egui::Color32 {
    let head = action.get(..5).unwrap_or(action);
    if head.eq_ignore_ascii_case("allow")
        || head.eq_ignore_ascii_case("limit")
        || action.eq_ignore_ascii_case("accept")
    {
        OK
    } else {
        ERR
    }
}

fn firewall(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let mut is_open = open(hu, "firewall");
    let reqs = std::cell::RefCell::new(Vec::new());
    let ufw = v.ufw();
    section(
        ui,
        &mut is_open,
        ph::WALL,
        "Firewall",
        |ui| {
            if ufw.is_some()
                && w::icon_button(ui, ph::PLUS, "Add a firewall rule…", false).clicked()
            {
                reqs.borrow_mut()
                    .push(Request::FwRule(crate::dialogs::FwDraft::default()));
            }
            match (&v.firewall, v.section_errors.get(&Section::Fw)) {
                (Some(f), _) if f.active && f.accepts_all() => {
                    w::badge(ui, &format!("{} · accepts all", f.backend), WARN, WARN_DIM)
                        .on_hover_text(
                            "Active, but the default incoming policy accepts everything",
                        );
                }
                (Some(f), _) if f.active => {
                    w::badge(ui, &format!("{} active", f.backend), OK, OK_DIM);
                }
                (Some(f), _) => {
                    w::badge(ui, &format!("{} inactive", f.backend), WARN, WARN_DIM);
                }
                (None, Some(c)) if c == "needs-sudo" => {
                    w::badge(ui, "needs sudo", WARN, WARN_DIM);
                }
                _ => {
                    ui.label(w::meta("—"));
                }
            }
        },
        |ui| {
            if needs(ui, v, Section::Fw) && v.firewall.is_none() {
                return;
            }
            let Some(f) = &v.firewall else {
                ui.label(w::faint("Waiting for the first read…"));
                return;
            };
            ui.spacing_mut().item_spacing.y = 3.0;
            let ufw_active = ufw.is_some_and(|u| u.active);
            for (k, val) in [
                ("Incoming", &f.incoming),
                ("Outgoing", &f.outgoing),
                ("Routed", &f.routed),
            ] {
                if val.is_empty() {
                    continue;
                }
                ui.horizontal(|ui| {
                    ui.label(w::dim(k));
                    right(ui, |ui| {
                        let text = RichText::new(val.as_str()).color(policy_color(val));
                        if k == "Incoming" && ufw_active {
                            let r = ui
                                .add(egui::Label::new(text).sense(Sense::click()))
                                .on_hover_text("Change ufw's default for incoming connections");
                            policy_menu(&r, val, &mut reqs.borrow_mut());
                        } else {
                            ui.label(text);
                        }
                    })
                });
            }
            ui.add_space(4.0);
            match ufw {
                Some(u) => ufw_rules(ui, v, f, u, &mut reqs.borrow_mut()),
                None => {
                    kernel_rules(ui, f);
                    ui.add_space(2.0);
                    let why = if f.backend == "ufw" {
                        "Read-only: this ufw can't list its rules for editing (ufw show added)."
                    } else {
                        "Read-only: SecureWire changes rules through ufw, which isn't installed here."
                    };
                    ui.add(egui::Label::new(w::faint(why)).wrap());
                }
            }
            ui.add_space(4.0);
            let age = v
                .age_s(Section::Fw)
                .map_or(String::new(), |a| format!(" · read {a:.0}s ago"));
            let how = if ufw.is_some() {
                "ufw via sudo · re-read when its rules change"
            } else {
                "Read via sudo · every 60s"
            };
            ui.label(w::faint(format!("{how}{age}")));
        },
    );
    hu.open.insert("firewall", is_open);
    hu.requests.extend(reqs.into_inner());
}

/// Rules the kernel enforces (nftables / iptables, or ufw's table when it can't be edited).
fn kernel_rules(ui: &mut Ui, f: &sw_core::model::Firewall) {
    if f.rules.is_empty() {
        ui.label(w::faint("No rules."));
        return;
    }
    egui::Grid::new("fw-rules")
        .num_columns(3)
        .spacing(vec2(10.0, 2.0))
        .show(ui, |ui| {
            for h in ["To", "Action", "From"] {
                ui.label(w::faint(h));
            }
            ui.end_row();
            for r in f.rules.iter().take(40) {
                ui.label(w::mono(&r.to, TX1));
                ui.label(w::mono(&r.action, verdict_color(&r.action)));
                ui.label(w::mono(&r.from, TX2));
                ui.end_row();
            }
        });
    if f.rules.len() > 40 {
        ui.label(w::faint(format!("… {} more rules", f.rules.len() - 40)));
    }
}

/// ufw's own rules, in the order it checks them, each with a delete button; enable/disable.
fn ufw_rules(
    ui: &mut Ui,
    v: &HostView,
    f: &sw_core::model::Firewall,
    u: &sw_core::firewall::Ufw,
    reqs: &mut Vec<Request>,
) {
    use sw_core::firewall::FwOp;
    if !u.active {
        ui.horizontal_wrapped(|ui| {
            w::dot(ui, WARN);
            let now = if f.backend == "ufw" {
                "Nothing filters incoming connections now.".to_owned()
            } else {
                format!("The kernel runs {} rules now.", f.backend)
            };
            ui.label(w::dim(format!("ufw is installed but off. {now}")));
        });
        if f.backend != "ufw" && !f.rules.is_empty() {
            kernel_rules(ui, f);
            ui.add_space(4.0);
        }
    }
    let header = if u.active {
        "RULES · first match wins"
    } else {
        "UFW RULES · applied once enabled"
    };
    ui.label(w::faint(header));
    if u.rules.is_empty() {
        ui.label(w::faint("No rules yet."));
    }
    let rules_w = ui.available_width();
    for e in u.rules.iter().take(60) {
        let (rect, resp) = ui.allocate_exact_size(vec2(rules_w, 20.0), Sense::hover());
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect.expand2(vec2(4.0, 0.0)), 3, BG2);
        }
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect)
                .layout(Layout::left_to_right(Align::Center)),
        );
        let ui = &mut child;
        match &e.rule {
            Some(r) => {
                let to_w = (rules_w * 0.32).max(72.0);
                let act_w = 74.0;
                w::cell(ui, to_w, egui::Label::new(w::mono(&e.to, TX1)).truncate());
                w::cell(
                    ui,
                    act_w,
                    egui::Label::new(w::mono(&e.action, verdict_color(&e.action))),
                );
                right(ui, |ui| {
                    if w::icon_button(ui, ph::TRASH, "Delete this rule…", false).clicked() {
                        reqs.push(Request::Run(SrvAction::firewall(FwOp::Delete(r.clone()))));
                    }
                    ui.add(egui::Label::new(w::mono(&e.from, TX2)).truncate());
                });
                // The rule as ufw prints it, comment included.
                resp.on_hover_text(&e.text);
            }
            None => {
                ui.add(egui::Label::new(w::mono(&e.text, TX3)).truncate());
                if resp.hovered() {
                    resp.on_hover_text(format!(
                        "{}\n\nSecureWire can't read this rule back safely, so it can only be \
                         changed in a terminal (sudo ufw status numbered).",
                        e.text
                    ));
                }
            }
        }
    }
    if u.rules.len() > 60 {
        ui.label(w::faint(format!("… {} more rules", u.rules.len() - 60)));
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui
            .link(RichText::new(format!("{} Add rule…", ph::PLUS)).size(11.5))
            .clicked()
        {
            reqs.push(Request::FwRule(crate::dialogs::FwDraft::default()));
        }
        right(ui, |ui| {
            if u.active {
                if ui
                    .link(RichText::new("Disable ufw…").size(11.5).color(ERR))
                    .on_hover_text("ufw disable")
                    .clicked()
                {
                    reqs.push(Request::Run(SrvAction::firewall(FwOp::Disable)));
                }
            } else if ui
                .link(RichText::new(format!("{} Enable ufw…", ph::POWER)).size(11.5))
                .on_hover_text("Shows the exact command first; allows SSH if no rule does")
                .clicked()
            {
                reqs.push(Request::Run(SrvAction::firewall(v.fw_enable_op())));
            }
        });
    });
}

/// Click on the incoming policy: pick ufw's default for incoming connections.
fn policy_menu(resp: &egui::Response, current: &str, reqs: &mut Vec<Request>) {
    use sw_core::firewall::{FwOp, Verdict};
    w::row_menu(resp, |ui| {
        for (vd, text) in [
            (Verdict::Deny, "Deny incoming by default (drop)"),
            (Verdict::Reject, "Reject incoming by default (refuse)"),
            (Verdict::Allow, "Allow incoming by default"),
        ] {
            let on = current == vd.word();
            let label = if vd == Verdict::Allow {
                RichText::new(text).color(ERR)
            } else {
                RichText::new(text)
            };
            if ui.add_enabled(!on, egui::Button::new(label)).clicked() {
                reqs.push(Request::Run(SrvAction::firewall(FwOp::DefaultIncoming(vd))));
                ui.close();
            }
        }
    });
}

fn security(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let mut reqs = Vec::new();
    let mut is_open = open(hu, "security");
    let banned: u32 = v.jails.iter().map(|j| j.currently_banned).sum();
    section(
        ui,
        &mut is_open,
        ph::SHIELD_WARNING,
        "Security",
        |ui| {
            if !v.jails.is_empty() {
                w::badge(ui, &format!("{banned} banned"), TX1, BG4);
            }
        },
        |ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            if v.jails.is_empty() && !needs(ui, v, Section::F2b) {
                ui.label(w::faint("fail2ban: no jails reported yet."));
            }
            for j in &v.jails {
                ui.horizontal(|ui| {
                    ui.label(w::mono(&j.name, TX0));
                    ui.label(w::dim("jail"));
                    right(ui, |ui| {
                        ui.label(
                            RichText::new(format!("{} banned", j.currently_banned)).color(TX1),
                        );
                        if j.currently_failed > 0 {
                            ui.label(w::faint(format!("{} failing ·", j.currently_failed)));
                        }
                    });
                });
            }
            ui.add_space(6.0);
            ui.label(w::faint("FAILED SSH LOGINS · 24H"));
            match &v.auth {
                None => {
                    ui.label(w::faint("Waiting for the journal read (every 5 min)…"));
                }
                Some(a) => {
                    let mut rb = RingBuffer::new(48);
                    a.buckets.iter().for_each(|&b| rb.push(b as f32));
                    w::sparkline(ui, 34.0, 48, &[(&rb, WARN, true)], None);
                    ui.label(w::meta(format!("{} in 24 h", a.total())));
                    for (ip, n) in a.top.iter().take(6) {
                        let jail = v
                            .jails
                            .iter()
                            .find(|j| j.banned_ips.iter().any(|b| b == ip));
                        ui.horizontal(|ui| {
                            ui.label(w::mono(ip, TX1));
                            right(ui, |ui| {
                                if let Some(j) = jail {
                                    if ui
                                        .small_button("Unban")
                                        .on_hover_text(format!("fail2ban jail {}", j.name))
                                        .clicked()
                                    {
                                        reqs.push(Request::Run(SrvAction::Unban {
                                            jail: j.name.clone(),
                                            ip: ip.clone(),
                                        }));
                                    }
                                    w::badge(ui, "banned", ERR, ERR_DIM);
                                } else if let Some(j) = v.default_jail()
                                    && ui
                                        .small_button(RichText::new("Ban").color(ERR))
                                        .on_hover_text(format!("Ban in fail2ban jail {j}"))
                                        .clicked()
                                {
                                    reqs.push(Request::Run(SrvAction::Ban {
                                        jail: j.to_owned(),
                                        ip: ip.clone(),
                                    }));
                                }
                                ui.label(w::meta(n.to_string()));
                            });
                        });
                    }
                }
            }
        },
    );
    hu.open.insert("security", is_open);
    hu.requests.extend(reqs);
}

fn scheduled(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let mut is_open = open(hu, "scheduled");
    let summary = v
        .scheduled
        .as_ref()
        .map(|s| format!("{} timers · {} cron", s.timers.len(), s.cron_jobs.len()))
        .unwrap_or_default();
    section(
        ui,
        &mut is_open,
        ph::CLOCK_COUNTDOWN,
        "Scheduled",
        |ui| {
            ui.label(w::meta(summary));
        },
        |ui| {
            let Some(s) = &v.scheduled else {
                ui.label(w::faint("Collected only while this section is open."));
                return;
            };
            ui.spacing_mut().item_spacing.y = 3.0;
            for t in s.timers.iter().take(30) {
                ui.horizontal(|ui| {
                    ui.label(w::mono(t.unit.trim_end_matches(".timer"), TX0));
                    right(ui, |ui| {
                        let next = t
                            .next_in_s
                            .map_or("—".into(), |n| format!("in {}", format::duration(n)));
                        ui.label(w::meta(next));
                    });
                });
            }
            if !s.cron_jobs.is_empty() {
                ui.add_space(4.0);
                ui.label(w::faint("CRONTAB"));
                for c in s.cron_jobs.iter().take(10) {
                    let short: String = c.chars().take(48).collect();
                    ui.label(w::mono(short, TX2)).on_hover_text(c);
                }
            }
        },
    );
    hu.open.insert("scheduled", is_open);
}

/// Right-click (or click) a service row: actions with confirmation, or a terminal command.
/// TCP ports this service listens on: by MainPID when `ss -p` shows pids (root), else by
/// process name ("mysqld" ~ "mysql.service"). One entry per port.
fn service_ports<'a>(
    s: &ServiceInfo,
    listeners: &'a [sw_core::model::Listener],
) -> Vec<&'a sw_core::model::Listener> {
    let short = s.short_name();
    let mut out: Vec<&sw_core::model::Listener> = Vec::new();
    for l in listeners.iter().filter(|l| l.proto == "tcp") {
        let by_pid = s.main_pid > 0 && l.pids.contains(&s.main_pid);
        let by_name = l.pids.is_empty()
            && !l.process.is_empty()
            && (short.starts_with(l.process.as_str()) || l.process.starts_with(short));
        if (by_pid || by_name) && !out.iter().any(|o| o.port == l.port) {
            out.push(l);
        }
    }
    out
}

fn service_menu(
    resp: &egui::Response,
    s: &ServiceInfo,
    listeners: &[sw_core::model::Listener],
    reqs: &mut Vec<Request>,
) {
    let resp = resp.clone().on_hover_text("Click for actions");
    let show = |ui: &mut Ui| {
        let id = s.id.clone();
        let mut picked = None;
        let mut pick = |r: Request| picked = Some(r);
        if ui
            .button(format!("{}  Restart", ph::ARROWS_CLOCKWISE))
            .clicked()
        {
            pick(Request::Run(SrvAction::ServiceRestart(id.clone())));
        }
        if ui
            .button(format!("{}  Reload", ph::ARROW_CLOCKWISE))
            .clicked()
        {
            pick(Request::Run(SrvAction::ServiceReload(id.clone())));
        }
        if s.active == ActiveState::Active {
            if ui
                .button(RichText::new(format!("{}  Stop", ph::STOP)).color(ERR))
                .clicked()
            {
                pick(Request::Run(SrvAction::ServiceStop(id.clone())));
            }
        } else if ui.button(format!("{}  Start", ph::PLAY)).clicked() {
            pick(Request::Run(SrvAction::ServiceStart(id.clone())));
        }
        ui.separator();
        if ui
            .button(format!("{}  Status in terminal", ph::TERMINAL))
            .clicked()
        {
            pick(Request::Type(format!(
                "systemctl status --no-pager -- {}",
                shell_quote(&id)
            )));
        }
        if ui
            .button(format!("{}  Follow logs in a new tab", ph::SCROLL))
            .clicked()
        {
            pick(Request::NewTerminal(format!(
                "journalctl -f -n 100 -u {}",
                shell_quote(&id)
            )));
        }
        let ports = service_ports(s, listeners);
        if !ports.is_empty() {
            ui.separator();
        }
        for l in ports {
            if ui
                .button(format!(
                    "{}  Tunnel port {} to this computer",
                    ph::ARROWS_LEFT_RIGHT,
                    l.port
                ))
                .on_hover_text(format!(
                    "127.0.0.1 here → {}:{} on the server, over this SSH connection",
                    l.reach_addr(),
                    l.port
                ))
                .clicked()
            {
                pick(Request::Tunnel {
                    host: l.reach_addr(),
                    port: l.port,
                    label: s.short_name().to_owned(),
                });
            }
        }
        ui.separator();
        if ui.button(format!("{}  Copy name", ph::COPY)).clicked() {
            ui.ctx().copy_text(id.clone());
            ui.close();
        }
        if let Some(r) = picked {
            reqs.push(r);
            ui.close();
        }
    };
    w::row_menu(&resp, show);
}
