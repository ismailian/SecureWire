//! Left panel — SYSTEM (ui-spec §3.2).

use egui::{Align, Layout, RichText, ScrollArea, Ui, vec2};
use egui_phosphor::regular as ph;
use sw_core::Section;
use sw_core::format;
use sw_core::model::Mount;
use sw_ssh::api::SudoMode;

use crate::state::{HostUi, HostView, Request};
use crate::theme::tok::*;
use crate::widgets::{self as w, right, section};

const SPARK_POINTS: usize = 60;

pub fn show(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    super::panel_header(ui, "SYSTEM", |ui| {
        let age = v
            .age_s(Section::Cpu)
            .map_or("—".into(), |a| format!("{a:.0}s"));
        ui.label(w::faint(age));
    });
    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        host(ui, v, hu);
        cpu(ui, v, hu);
        memory(ui, v, hu);
        disk(ui, v, hu);
        network(ui, v, hu);
        sessions(ui, v, hu);
    });
}

fn open<'a>(hu: &'a mut HostUi, key: &'static str) -> &'a mut bool {
    hu.open.entry(key).or_insert(true)
}

fn kv(ui: &mut Ui, k: &str, val: impl Into<RichText>) {
    ui.horizontal(|ui| {
        ui.label(w::dim(k));
        right(ui, |ui| ui.label(val.into()));
    });
}

fn host(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let up = v
        .cpu
        .as_ref()
        .map(|c| format!("up {}", format::duration(c.uptime_s as u64)));
    section(
        ui,
        open(hu, "host"),
        ph::HARD_DRIVES,
        "Host",
        |ui| {
            ui.label(w::meta(up.unwrap_or_default()));
        },
        |ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            let s = &v.stat;
            kv(ui, "OS", s.os.as_str());
            kv(ui, "Kernel", w::mono(&s.kernel, TX1));
            kv(
                ui,
                "Hardware",
                format!(
                    "{} vCPU · {} GiB · {}",
                    s.cpus,
                    format::gib(s.mem_total),
                    s.virt.to_uppercase()
                ),
            );
            if let Some(i) = &v.info {
                kv(ui, "Address", w::mono(&i.address, TX1));
                if let Some(ip) = v.public_ip {
                    kv(ui, "Public IP", w::mono(ip.to_string(), TX1));
                }
                ui.horizontal(|ui| {
                    ui.label(w::dim("Privileges"));
                    right(ui, |ui| match i.sudo {
                        SudoMode::Root if v.is_windows() => {
                            w::badge(ui, "administrator", OK, OK_DIM)
                        }
                        SudoMode::None if v.is_windows() => {
                            w::badge(ui, "not admin", WARN, WARN_DIM)
                        }
                        SudoMode::Root => w::badge(ui, "root", OK, OK_DIM),
                        SudoMode::NoPasswd => w::badge(ui, "sudo nopasswd", OK, OK_DIM),
                        SudoMode::Password => w::badge(ui, "sudo ok", OK, OK_DIM),
                        SudoMode::None => w::badge(ui, "no sudo", WARN, WARN_DIM),
                        SudoMode::Unknown => w::badge(ui, "not probed", TX2, BG3),
                    });
                });
            }
        },
    );
}

fn cpu(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let is_open = *open(hu, "cpu");
    let sum = v.cpu.as_ref().map(|c| {
        if is_open {
            format!("load {:.2} {:.2} {:.2}", c.load[0], c.load[1], c.load[2])
        } else {
            format!("{:.0}% · load {:.2}", c.total, c.load[0])
        }
    });
    section(
        ui,
        open(hu, "cpu"),
        ph::CPU,
        "CPU",
        |ui| {
            ui.label(w::meta(sum.unwrap_or_default()));
        },
        |ui| {
            let Some(c) = &v.cpu else {
                ui.label(w::faint("waiting for second sample…"));
                return;
            };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{:.0}%", c.total))
                        .size(22.0)
                        .color(TX0),
                );
                ui.label(w::meta(format!(
                    "user {:.0} · sys {:.0} · iowait {:.0} · steal {:.0}",
                    c.user, c.system, c.iowait, c.steal
                )));
            });
            ui.add_space(4.0);
            w::sparkline(
                ui,
                38.0,
                SPARK_POINTS,
                &[(&v.cpu_hist, ACC, true)],
                Some(100.0),
            );
            ui.add_space(6.0);
            // Per-core bars, 4 columns.
            let cols = 4;
            let gap = 6.0;
            let cw = (ui.available_width() - gap * (cols - 1) as f32) / cols as f32;
            for (ri, row) in c.cores.chunks(cols).enumerate() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for (i, &u) in row.iter().enumerate() {
                        ui.allocate_ui(vec2(cw, 22.0), |ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                let idx = ri * cols + i;
                                ui.label(w::faint(format!("cpu{idx} {u:.0}%")));
                                let col = if u > 85.0 {
                                    ERR
                                } else if u > 65.0 {
                                    WARN
                                } else {
                                    ACC
                                };
                                w::bar(ui, cw, 4.0, &[(u / 100.0, col)]);
                            });
                        });
                    }
                });
            }
        },
    );
}

fn memory(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let sum = v
        .mem
        .map(|m| format!("{} / {} GiB", format::gib(m.used), format::gib(m.total)));
    section(
        ui,
        open(hu, "mem"),
        ph::MEMORY,
        "Memory",
        |ui| {
            ui.label(w::meta(sum.unwrap_or_default()));
        },
        |ui| {
            let Some(m) = v.mem else { return };
            ui.spacing_mut().item_spacing.y = 4.0;
            let row = |ui: &mut Ui, label: &str, segs: &[(f32, egui::Color32)], pct: f32| {
                ui.horizontal(|ui| {
                    ui.add_sized(vec2(36.0, 16.0), egui::Label::new(w::dim(label)));
                    let bw = ui.available_width() - 42.0;
                    w::bar(ui, bw, 6.0, segs);
                    right(ui, |ui| {
                        ui.label(RichText::new(format!("{pct:.0}%")).color(TX1))
                    });
                });
            };
            row(
                ui,
                "RAM",
                &[(m.used_frac(), ACC), (m.cache_frac(), ACC_MID)],
                (m.used_frac() + m.cache_frac()) * 100.0,
            );
            row(ui, "Swap", &[(m.swap_frac(), ACC)], m.swap_frac() * 100.0);
            ui.horizontal(|ui| {
                legend(ui, ACC, &format!("used {}", format::gib(m.used)));
                legend(ui, ACC_MID, &format!("cache {}", format::gib(m.cache)));
                legend(
                    ui,
                    BG3,
                    &format!("free {} GiB", format::gib(m.total - m.used - m.cache)),
                );
            });
        },
    );
}

fn legend(ui: &mut Ui, c: egui::Color32, t: &str) {
    let (r, _) = ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
    ui.painter().rect_filled(r, 2, c);
    ui.label(w::faint(t));
}

/// The mount the Disk header reports: the fullest one once any passes 80 %, else the root.
fn header_mount(mounts: &[Mount]) -> Option<&Mount> {
    mounts
        .iter()
        .filter(|m| m.frac() >= 0.8)
        .max_by(|a, b| a.frac().total_cmp(&b.frac()))
        .or_else(|| mounts.iter().find(|m| m.mount == "/"))
        .or_else(|| mounts.first())
}

fn disk(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let over = v.mounts.iter().filter(|m| m.frac() >= 0.8).count();
    let mut reqs = Vec::new();
    section(
        ui,
        open(hu, "disk"),
        ph::HARD_DRIVE,
        "Disk",
        |ui| {
            let Some(m) = header_mount(&v.mounts) else {
                return;
            };
            let pct = m.frac() * 100.0;
            if over > 0 {
                w::badge(ui, &format!("{over} > 80%"), WARN, WARN_DIM);
                let col = if pct >= 90.0 { ERR } else { WARN };
                ui.label(w::meta(format!("{pct:.0}%")).color(col));
                ui.add(egui::Label::new(w::meta(&m.mount)).truncate());
            } else {
                ui.label(w::meta(format!(
                    "{} / {} GiB · {pct:.0}%",
                    format::gib(m.used),
                    format::gib(m.size)
                )))
                .on_hover_text(&m.mount);
            }
        },
        |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for m in &v.mounts {
                let f = m.frac();
                let col = if f >= 0.9 {
                    ERR
                } else if f >= 0.8 {
                    WARN
                } else {
                    ACC
                };
                ui.horizontal(|ui| {
                    let r = ui
                        .add(egui::Label::new(w::mono(&m.mount, TX1)).sense(egui::Sense::click()))
                        .on_hover_text(format!(
                            "{} · click: largest directories under {}",
                            m.fs, m.mount
                        ));
                    if r.clicked() {
                        reqs.push(Request::Run(sw_core::actions::Action::LargestDirs(
                            m.mount.clone(),
                        )));
                    }
                    right(ui, |ui| {
                        ui.label(w::meta(format!(
                            "{} / {}",
                            format::bytes(m.used),
                            format::bytes(m.size)
                        )))
                    });
                });
                ui.horizontal(|ui| {
                    let bw = ui.available_width() - 42.0;
                    w::bar(ui, bw, 6.0, &[(f, col)]);
                    right(ui, |ui| {
                        ui.label(
                            RichText::new(format!("{:.0}%", f * 100.0)).color(if f >= 0.8 {
                                col
                            } else {
                                TX1
                            }),
                        )
                    });
                });
                ui.add_space(4.0);
            }
            if let Some(d) = v.dio {
                ui.horizontal(|ui| {
                    ui.label(w::dim("I/O"));
                    ui.label(format!(
                        "read {} · write {}",
                        format::rate(d.read_bps),
                        format::rate(d.write_bps)
                    ));
                });
            }
        },
    );
    hu.requests.extend(reqs);
}

fn network(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let mut net_reqs = Vec::new();
    let reqs = &mut net_reqs;
    let is_open = *open(hu, "net");
    section(
        ui,
        open(hu, "net"),
        ph::NETWORK,
        "Network",
        |ui| {
            let Some(n) = &v.net else { return };
            if is_open {
                ui.label(w::mono(&n.iface, TX2));
                return;
            }
            // Right to left: upload is added first so download reads first.
            for (icon, bps, col) in [
                (ph::ARROW_UP, n.tx_bps, ACC),
                (ph::ARROW_DOWN, n.rx_bps, INFO),
            ] {
                ui.label(w::meta(format!("{icon} {}", format::rate(bps))).color(col))
                    .on_hover_text(&n.iface);
            }
        },
        |ui| {
            let Some(n) = &v.net else { return };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{} {}", ph::ARROW_DOWN, format::rate(n.rx_bps)))
                        .color(INFO),
                );
                ui.label(
                    RichText::new(format!("{} {}", ph::ARROW_UP, format::rate(n.tx_bps)))
                        .color(ACC),
                );
            });
            ui.add_space(4.0);
            w::sparkline(
                ui,
                38.0,
                SPARK_POINTS,
                &[(&v.rx_hist, INFO, true), (&v.tx_hist, ACC, false)],
                None,
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(w::faint("LISTENING"));
                right(ui, |ui| {
                    if !v.listeners.is_empty()
                        && ui
                            .link(
                                RichText::new(format!("All {} sockets…", v.listeners.len()))
                                    .size(11.0),
                            )
                            .clicked()
                    {
                        reqs.push(Request::OpenPorts);
                    }
                });
            });
            if v.port_groups.is_empty() {
                ui.label(w::faint("—"));
            }
            let fw = v
                .firewall
                .as_ref()
                .filter(|f| f.active && matches!(f.incoming.as_str(), "deny" | "drop" | "reject"));
            // One chip per port (not per address); local-only ports dimmed. The full
            // table with processes and actions is one click away.
            const MAX_CHIPS: usize = 12;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
                for g in v.port_groups.iter().take(MAX_CHIPS) {
                    let name = g.processes.split(", ").next().unwrap_or_default();
                    let text = if name.is_empty() {
                        g.port.to_string()
                    } else {
                        format!("{} {name}", g.port)
                    };
                    let color = if !g.public {
                        TX3
                    } else if fw.is_some_and(|f| !f.allows_port(g.port)) {
                        WARN
                    } else {
                        TX1
                    };
                    let tip = format!(
                        "{} {} · {}{}",
                        g.protos,
                        g.port,
                        if g.public { "public" } else { "local only" },
                        if g.processes.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", g.processes)
                        }
                    );
                    if w::chip(ui, &text, color).on_hover_text(tip).clicked() {
                        reqs.push(Request::OpenPorts);
                    }
                }
                if v.port_groups.len() > MAX_CHIPS {
                    let more = format!("+{}", v.port_groups.len() - MAX_CHIPS);
                    if w::chip(ui, &more, TX2).clicked() {
                        reqs.push(Request::OpenPorts);
                    }
                }
            });
            if !v.tunnels.is_empty() {
                ui.add_space(6.0);
                ui.label(w::faint("TUNNELS"));
                for t in &v.tunnels {
                    tunnel_row(ui, t, reqs);
                }
            }
        },
    );
    hu.requests.extend(std::mem::take(&mut net_reqs));
}

fn tunnel_row(ui: &mut Ui, t: &crate::state::TunnelView, reqs: &mut Vec<Request>) {
    use sw_ssh::api::TunnelState;
    ui.horizontal(|ui| match &t.state {
        TunnelState::Listening { local_port: 0 } => {
            w::dot(ui, TX3);
            ui.label(w::faint(format!("{} {} · opening…", t.port, t.label)));
        }
        TunnelState::Listening { local_port } => {
            w::dot(ui, OK);
            let local = format!("127.0.0.1:{local_port}");
            ui.label(w::mono(&local, TX0)).on_hover_text(format!(
                "{local} → {}:{} on the server ({})",
                t.host, t.port, t.label
            ));
            ui.label(w::faint(format!("→ {} {}", t.port, t.label)));
            right(ui, |ui| {
                if w::icon_button(ui, ph::X, "Close tunnel", false).clicked() {
                    reqs.push(Request::CloseTunnel(t.id));
                }
                if w::icon_button(ui, ph::COPY, "Copy address", false).clicked() {
                    ui.ctx().copy_text(local.clone());
                }
                if t.is_http()
                    && w::icon_button(ui, ph::ARROW_SQUARE_OUT, "Open in browser", false).clicked()
                {
                    let scheme = if matches!(t.port, 443 | 8443 | 9443) {
                        "https"
                    } else {
                        "http"
                    };
                    ui.ctx()
                        .open_url(egui::OpenUrl::new_tab(format!("{scheme}://{local}/")));
                }
            });
        }
        TunnelState::Failed(e) => {
            w::dot(ui, ERR);
            ui.label(w::faint(format!("{} {}: {e}", t.port, t.label)))
                .on_hover_text(e);
            right(ui, |ui| {
                if w::icon_button(ui, ph::X, "Dismiss", false).clicked() {
                    reqs.push(Request::CloseTunnel(t.id));
                }
            });
        }
        TunnelState::Closed => {}
    });
}

fn sessions(ui: &mut Ui, v: &HostView, hu: &mut HostUi) {
    let n = v
        .sessions
        .iter()
        .map(|s| s.user.as_str())
        .collect::<std::collections::HashSet<_>>()
        .len();
    section(
        ui,
        open(hu, "who"),
        ph::USERS,
        "Sessions",
        |ui| {
            ui.label(w::meta(format!(
                "{n} user{}",
                if n == 1 { "" } else { "s" }
            )));
        },
        |ui| {
            let me = v.info.as_ref().map(|i| i.user.as_str());
            let mut you_marked = false;
            for s in &v.sessions {
                ui.horizontal(|ui| {
                    let is_me = !you_marked && Some(s.user.as_str()) == me && s.idle == ".";
                    ui.label(RichText::new(ph::USER).color(if is_me { ACC } else { TX2 }));
                    ui.label(w::mono(&s.user, TX0));
                    ui.label(w::mono(&s.tty, TX2));
                    ui.label(w::mono(&s.from, TX2));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_me {
                            you_marked = true;
                            w::badge(ui, "you", INFO, INFO_DIM);
                        } else if s.idle != "." {
                            ui.label(w::faint(format!("idle {}", s.idle)));
                        }
                    });
                });
            }
        },
    );
}

#[cfg(test)]
#[path = "../../../../tests/app/panels/system.rs"]
mod tests;
