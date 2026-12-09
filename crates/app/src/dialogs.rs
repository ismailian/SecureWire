//! Modal windows (ui-spec §4): Connect, Host key, Authentication.

use egui::{Align, Align2, Color32, Layout, RichText, TextEdit, Ui, vec2};
use egui_phosphor::regular as ph;
use secrecy::SecretString;
use sw_core::config::{AuthMethod, HostConfig, HostsFile};
use sw_ssh::api::{AuthSpec, HostKeyStatus, KeyDecision};

use crate::store;
use crate::theme::tok::*;
use crate::widgets as w;

/// Shared look: dimmed backdrop + centered window.
pub(crate) fn modal<R>(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    icon: &str,
    width: f32,
    body: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let screen = ctx.content_rect();
    // Dim everything behind the dialog (panels live on the background layer).
    ctx.layer_painter(egui::LayerId::new(
        egui::Order::Middle,
        egui::Id::new((id, "scrim")),
    ))
    .rect_filled(screen, 0, Color32::from_black_alpha(150));
    egui::Window::new(format!("{icon}  {title}"))
        .id(egui::Id::new(id))
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, vec2(0.0, -40.0))
        // Width fixed, height follows content (lists fill in after the first frame).
        .min_width(width)
        .max_width(width)
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            body(ui)
        })
        .and_then(|r| r.inner)
}

fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.add_sized(vec2(110.0, 24.0), egui::Label::new(w::dim(label)));
        add(ui);
    });
}

fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for &(v, label) in options {
            let on = *value == v;
            let text = RichText::new(label).color(if on { ACC } else { TX2 });
            let b = egui::Button::new(text)
                .fill(if on { ACC_DIM } else { BG2 })
                .corner_radius(0);
            if ui.add(b).clicked() {
                *value = v;
            }
        }
    });
}

// ─────────────────────────────── Connect ───────────────────────────────

pub struct ConnectDialog {
    pub open: bool,
    form: HostConfig,
    port_text: String,
    password: String,
    passphrase: String,
    pub error: Option<String>,
    focus_secret: bool,
}

pub enum ConnectOutcome {
    None,
    Connect {
        config: Box<HostConfig>,
        auth: AuthSpec,
    },
    Delete(String),
    /// Read ~/.ssh/config and add its hosts to the saved list.
    Import,
}

impl Default for ConnectDialog {
    fn default() -> Self {
        Self {
            open: false,
            form: HostConfig::new("", "", "root"),
            port_text: "22".into(),
            password: String::new(),
            passphrase: String::new(),
            error: None,
            focus_secret: false,
        }
    }
}

impl ConnectDialog {
    pub fn open_new(&mut self) {
        *self = Self {
            open: true,
            ..Self::default()
        };
    }

    pub fn open_for(&mut self, h: &HostConfig) {
        *self = Self {
            open: true,
            form: h.clone(),
            port_text: h.port.to_string(),
            focus_secret: h.auth == AuthMethod::Password,
            ..Self::default()
        };
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        saved: &HostsFile,
        connected: &[String],
    ) -> ConnectOutcome {
        if !self.open {
            return ConnectOutcome::None;
        }
        let mut outcome = ConnectOutcome::None;
        let mut close = false;
        modal(
            ctx,
            "connect",
            "Connect",
            ph::PLUGS_CONNECTED,
            560.0,
            |ui| {
                if !saved.hosts.is_empty() {
                    ui.label(w::faint("SAVED HOSTS"));
                    for h in &saved.hosts {
                        let is_conn = connected.contains(&h.name);
                        egui::Frame::NONE
                            .fill(BG2)
                            .corner_radius(3)
                            .inner_margin(egui::Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    w::dot(ui, if is_conn { OK } else { TX3 });
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        ui.label(w::mono(&h.name, TX0));
                                        let auth = match h.auth {
                                            AuthMethod::Agent => "agent".to_owned(),
                                            AuthMethod::Password => "password".to_owned(),
                                            AuthMethod::Key if h.key_path.is_empty() => {
                                                "~/.ssh/id_ed25519".to_owned()
                                            }
                                            AuthMethod::Key => h.key_path.clone(),
                                        };
                                        ui.label(w::faint(format!(
                                            "{}@{}:{} · {auth}",
                                            h.user, h.address, h.port
                                        )));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if w::icon_button(ui, ph::TRASH, "Remove saved host", false)
                                            .clicked()
                                        {
                                            outcome = ConnectOutcome::Delete(h.name.clone());
                                        }
                                        if !is_conn && ui.button("Use").clicked() {
                                            self.open_for(h);
                                        }
                                    });
                                });
                            });
                    }
                    ui.add_space(6.0);
                    ui.label(w::faint(if self.form.name.is_empty() {
                        "NEW HOST"
                    } else {
                        "CONNECTION"
                    }));
                }

                let f = &mut self.form;
                field(ui, "Name", |ui| {
                    ui.add(
                        TextEdit::singleline(&mut f.name)
                            .hint_text("my-vps")
                            .desired_width(f32::INFINITY),
                    );
                });
                field(ui, "Host / port", |ui| {
                    ui.add(
                        TextEdit::singleline(&mut f.address)
                            .hint_text("203.0.113.10")
                            .desired_width(300.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.port_text)
                            .desired_width(60.0)
                            .font(egui::TextStyle::Monospace),
                    );
                });
                field(ui, "User", |ui| {
                    ui.add(
                        TextEdit::singleline(&mut f.user)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
                field(ui, "Auth", |ui| {
                    segmented(
                        ui,
                        &mut f.auth,
                        &[
                            (AuthMethod::Key, "Key file"),
                            (AuthMethod::Password, "Password"),
                            (AuthMethod::Agent, "ssh-agent"),
                        ],
                    );
                });
                match f.auth {
                    AuthMethod::Key => {
                        let hint = store::default_key_path().display().to_string();
                        field(ui, "Key file", |ui| {
                            ui.add(
                                TextEdit::singleline(&mut f.key_path)
                                    .hint_text(hint)
                                    .desired_width(f32::INFINITY)
                                    .font(egui::TextStyle::Monospace),
                            );
                        });
                        field(ui, "Passphrase", |ui| {
                            let r = ui.add(
                                TextEdit::singleline(&mut self.passphrase)
                                    .password(true)
                                    .hint_text("only if the key is encrypted")
                                    .desired_width(f32::INFINITY),
                            );
                            if self.focus_secret {
                                r.request_focus();
                                self.focus_secret = false;
                            }
                        });
                    }
                    AuthMethod::Password => {
                        field(ui, "Password", |ui| {
                            let r = ui.add(
                                TextEdit::singleline(&mut self.password)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                            if self.focus_secret {
                                r.request_focus();
                                self.focus_secret = false;
                            }
                        });
                    }
                    AuthMethod::Agent => {
                        ui.label(w::faint("Uses the Windows OpenSSH agent or Pageant (SSH_AUTH_SOCK on Linux/macOS)."));
                    }
                }
                field(ui, "Jump host", |ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.form.jump)
                            .hint_text("optional · saved host name or user@host:port")
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                });
                if let Some(e) = &self.error {
                    ui.label(RichText::new(format!("{} {e}", ph::WARNING)).color(WARN));
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(w::faint("Saved to hosts.toml · passwords are never saved"));
                    if ui
                        .button(format!("{}  Import ~/.ssh/config", ph::DOWNLOAD_SIMPLE))
                        .clicked()
                    {
                        outcome = ConnectOutcome::Import;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let go = ui
                            .add(
                                egui::Button::new(RichText::new("Save & connect").color(BG0))
                                    .fill(ACC),
                            )
                            .clicked()
                            || enter;
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            close = true;
                        }
                        if go {
                            match self.build() {
                                Ok((config, auth)) => {
                                    outcome = ConnectOutcome::Connect {
                                        config: Box::new(config),
                                        auth,
                                    };
                                    close = true;
                                }
                                Err(e) => self.error = Some(e),
                            }
                        }
                    });
                });
            },
        );
        if close {
            *self = Self::default();
        }
        outcome
    }

    fn build(&mut self) -> Result<(HostConfig, AuthSpec), String> {
        let mut c = self.form.clone();
        c.name = c.name.trim().to_owned();
        c.address = c.address.trim().to_owned();
        c.user = c.user.trim().to_owned();
        c.key_path = c.key_path.trim().to_owned();
        c.port = self
            .port_text
            .trim()
            .parse()
            .map_err(|_| "Port must be a number 1–65535".to_owned())?;
        c.validate()?;
        let auth = match c.auth {
            AuthMethod::Agent => AuthSpec::Agent,
            AuthMethod::Password => {
                if self.password.is_empty() {
                    return Err("Enter the password".into());
                }
                AuthSpec::Password(SecretString::from(std::mem::take(&mut self.password)))
            }
            AuthMethod::Key => {
                let path = if c.key_path.is_empty() {
                    store::default_key_path()
                } else {
                    c.key_path.clone().into()
                };
                if !path.exists() {
                    return Err(format!("Key file not found: {}", path.display()));
                }
                let passphrase = (!self.passphrase.is_empty())
                    .then(|| SecretString::from(std::mem::take(&mut self.passphrase)));
                AuthSpec::KeyFile { path, passphrase }
            }
        };
        Ok((c, auth))
    }
}

// ─────────────────────────────── Host key ───────────────────────────────

pub struct HostKeyPrompt {
    pub host: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub status: HostKeyStatus,
    confirm_text: String,
}

impl HostKeyPrompt {
    pub fn new(
        host: String,
        algorithm: String,
        fingerprint: String,
        status: HostKeyStatus,
    ) -> Self {
        Self {
            host,
            algorithm,
            fingerprint,
            status,
            confirm_text: String::new(),
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Option<KeyDecision> {
        let changed = matches!(self.status, HostKeyStatus::Changed { .. });
        let (title, icon) = if changed {
            ("HOST KEY CHANGED", ph::WARNING)
        } else {
            ("Unknown host key", ph::KEY)
        };
        modal(ctx, "hostkey", title, icon, 540.0, |ui| {
            let mut out = None;
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                out = Some(KeyDecision::Reject);
            }
            if let HostKeyStatus::Changed { file, line } = &self.status {
                ui.label(RichText::new(format!(
                    "The key presented by {} differs from the one recorded in {file} (line {line}). \
                     Someone may be intercepting the connection, or the server was reinstalled.",
                    self.host
                )).color(ERR));
            } else {
                ui.label(format!("{} has not been seen before. Compare the fingerprint with the one on the server:", self.host));
                ui.label(w::faint("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"));
            }
            egui::Frame::NONE.fill(BG0).corner_radius(3).inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(w::mono(&self.algorithm, TX2));
                ui.label(w::mono(&self.fingerprint, TX0));
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if changed {
                        let ok = self.confirm_text.trim() == self.host;
                        if ui.add_enabled(ok, egui::Button::new(RichText::new("Connect once anyway").color(ERR))).clicked() {
                            out = Some(KeyDecision::Once);
                        }
                        ui.add(TextEdit::singleline(&mut self.confirm_text).hint_text(format!("type {} to enable", self.host)).desired_width(180.0));
                        if ui.add(egui::Button::new(RichText::new("Cancel").color(BG0)).fill(ACC)).clicked() {
                            out = Some(KeyDecision::Reject);
                        }
                    } else {
                        if ui.add(egui::Button::new(RichText::new("Trust and remember").color(BG0)).fill(ACC)).clicked() {
                            out = Some(KeyDecision::Trust);
                        }
                        if ui.button("Connect once").clicked() {
                            out = Some(KeyDecision::Once);
                        }
                        if ui.button("Cancel").clicked() {
                            out = Some(KeyDecision::Reject);
                        }
                    }
                });
            });
            out
        })
        .flatten()
    }
}

// ─────────────────────────────── Auth retry ───────────────────────────────

pub struct AuthPrompt {
    pub host: String,
    pub message: String,
    pub method: AuthMethod,
    pub key_path: String,
    secret: String,
    focus: bool,
}

pub enum AuthOutcome {
    None,
    Retry(AuthSpec),
    Cancel,
}

impl AuthPrompt {
    pub fn new(host: String, message: String, method: AuthMethod, key_path: String) -> Self {
        Self {
            host,
            message,
            method,
            key_path,
            secret: String::new(),
            focus: true,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> AuthOutcome {
        modal(
            ctx,
            "auth",
            "Authentication failed",
            ph::LOCK_KEY,
            480.0,
            |ui| {
                ui.label(RichText::new(&self.message).color(WARN));
                let label = match self.method {
                    AuthMethod::Password => "Password",
                    AuthMethod::Key => "Key passphrase",
                    AuthMethod::Agent => "",
                };
                if self.method != AuthMethod::Agent {
                    field(ui, label, |ui| {
                        let r = ui.add(
                            TextEdit::singleline(&mut self.secret)
                                .password(true)
                                .desired_width(f32::INFINITY),
                        );
                        if self.focus {
                            r.request_focus();
                            self.focus = false;
                        }
                    });
                }
                let mut out = AuthOutcome::None;
                ui.horizontal(|ui| {
                    ui.label(w::faint(format!("Host: {}", self.host)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui
                            .add(egui::Button::new(RichText::new("Retry").color(BG0)).fill(ACC))
                            .clicked()
                            || enter
                        {
                            let s = SecretString::from(std::mem::take(&mut self.secret));
                            out = AuthOutcome::Retry(match self.method {
                                AuthMethod::Password => AuthSpec::Password(s),
                                AuthMethod::Agent => AuthSpec::Agent,
                                AuthMethod::Key => {
                                    let path = if self.key_path.is_empty() {
                                        store::default_key_path()
                                    } else {
                                        self.key_path.clone().into()
                                    };
                                    let passphrase = if crate::dialogs::is_empty_secret(&s) {
                                        None
                                    } else {
                                        Some(s)
                                    };
                                    AuthSpec::KeyFile { path, passphrase }
                                }
                            });
                        }
                        if ui.button("Close host").clicked() {
                            out = AuthOutcome::Cancel;
                        }
                    });
                });
                out
            },
        )
        .unwrap_or(AuthOutcome::None)
    }
}

fn is_empty_secret(s: &SecretString) -> bool {
    use secrecy::ExposeSecret;
    s.expose_secret().is_empty()
}

// ─────────────────────────────── Sudo password ───────────────────────────────

pub struct SudoPrompt {
    pub host: String,
    message: Option<String>,
    attempts_left: u8,
    secret: String,
    focus: bool,
}

pub enum SudoOutcome {
    None,
    Submit(SecretString),
    Skip,
}

impl SudoPrompt {
    pub fn new(host: String, message: Option<String>, attempts_left: u8) -> Self {
        Self {
            host,
            message,
            attempts_left,
            secret: String::new(),
            focus: true,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> SudoOutcome {
        modal(ctx, "sudo", "Sudo password", ph::SHIELD_WARNING, 480.0, |ui| {
            ui.label(format!(
                "Some panels (firewall, fail2ban, root-only logs) and service actions need sudo on {}.",
                self.host
            ));
            if let Some(m) = &self.message {
                ui.label(RichText::new(format!("{} {m} — {} attempt(s) left", ph::WARNING, self.attempts_left)).color(WARN));
            }
            field(ui, "Password", |ui| {
                let r = ui.add(TextEdit::singleline(&mut self.secret).password(true).desired_width(f32::INFINITY));
                if self.focus {
                    r.request_focus();
                    self.focus = false;
                }
            });
            let mut out = SudoOutcome::None;
            ui.horizontal(|ui| {
                ui.label(w::faint("Kept in memory for this session only — never saved."));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.secret.is_empty();
                    let ok = ui.add_enabled(!self.secret.is_empty(), egui::Button::new(RichText::new("Verify").color(BG0)).fill(ACC));
                    if ok.clicked() || enter {
                        out = SudoOutcome::Submit(SecretString::from(std::mem::take(&mut self.secret)));
                    }
                    if ui.button("Skip").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        out = SudoOutcome::Skip;
                    }
                });
            });
            out
        })
        .unwrap_or(SudoOutcome::None)
    }
}

// ─────────────────────────────── Watched services ───────────────────────────────

#[derive(Default)]
pub struct ServicePicker {
    pub open: bool,
    filter: String,
    selected: std::collections::BTreeSet<String>,
    mode: sw_core::config::ServiceMode,
    poll: String,
}

pub enum PickerOutcome {
    None,
    Apply {
        units: Vec<String>,
        mode: sw_core::config::ServiceMode,
        poll_secs: u32,
    },
}

impl ServicePicker {
    pub fn open_with(
        &mut self,
        current: &[String],
        mode: sw_core::config::ServiceMode,
        poll_secs: u32,
    ) {
        *self = Self {
            open: true,
            filter: String::new(),
            selected: current.iter().cloned().collect(),
            mode,
            poll: poll_secs.to_string(),
        };
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        units: &[sw_core::model::UnitInfo],
        host: &str,
    ) -> PickerOutcome {
        use sw_core::config::ServiceMode;
        if !self.open {
            return PickerOutcome::None;
        }
        let mut out = PickerOutcome::None;
        let mut close = false;
        modal(
            ctx,
            "services",
            &format!("Watched services — {host}"),
            ph::GEAR_FINE,
            600.0,
            |ui| {
                ui.add(
                    TextEdit::singleline(&mut self.filter)
                        .hint_text(format!(
                            "{} Filter {} units…",
                            ph::MAGNIFYING_GLASS,
                            units.len()
                        ))
                        .desired_width(f32::INFINITY),
                );
                let q = self.filter.to_ascii_lowercase();
                // Units from the host, plus watched ones the host didn't list (e.g. not loaded right now).
                let mut rows: Vec<(String, String, String)> = units
                    .iter()
                    .map(|u| (u.name.clone(), u.active.clone(), u.description.clone()))
                    .collect();
                for s in &self.selected {
                    if !rows.iter().any(|r| &r.0 == s) {
                        rows.push((s.clone(), "unknown".into(), String::new()));
                    }
                }
                // Watched first, then failed, then by name.
                rows.sort_by_key(|r| (!self.selected.contains(&r.0), r.1 != "failed", r.0.clone()));
                rows.retain(|r| {
                    q.is_empty()
                        || r.0.to_ascii_lowercase().contains(&q)
                        || r.2.to_ascii_lowercase().contains(&q)
                });
                if units.is_empty() {
                    ui.label(w::faint("Loading the unit list from the host…"));
                }
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for (name, active, desc) in &rows {
                            let on = self.selected.contains(name);
                            let (r, resp) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 28.0),
                                egui::Sense::click(),
                            );
                            let p = ui.painter();
                            if on {
                                p.rect_filled(r, 3, ACC_DIM);
                            } else if resp.hovered() {
                                p.rect_filled(r, 3, BG2);
                            }
                            let cb = egui::Rect::from_center_size(
                                egui::pos2(r.left() + 14.0, r.center().y),
                                vec2(13.0, 13.0),
                            );
                            p.rect_stroke(
                                cb,
                                3,
                                egui::Stroke::new(1.0, if on { ACC } else { LINE2 }),
                                egui::StrokeKind::Inside,
                            );
                            if on {
                                p.text(
                                    cb.center(),
                                    Align2::CENTER_CENTER,
                                    ph::CHECK,
                                    crate::theme::prop(11.0),
                                    ACC,
                                );
                            }
                            p.text(
                                egui::pos2(r.left() + 30.0, r.center().y),
                                Align2::LEFT_CENTER,
                                name,
                                crate::theme::mono(12.0),
                                TX0,
                            );
                            let (fg, label) = match active.as_str() {
                                "active" => (OK, "active"),
                                "failed" => (ERR, "failed"),
                                "inactive" => (TX3, "inactive"),
                                _ => (TX3, active.as_str()),
                            };
                            p.text(
                                egui::pos2(r.right() - 8.0, r.center().y),
                                Align2::RIGHT_CENTER,
                                label,
                                crate::theme::prop(10.5),
                                fg,
                            );
                            if !desc.is_empty() {
                                let d: String = desc.chars().take(40).collect();
                                p.text(
                                    egui::pos2(r.left() + 250.0, r.center().y),
                                    Align2::LEFT_CENTER,
                                    d,
                                    crate::theme::prop(11.0),
                                    TX3,
                                );
                            }
                            if resp.clicked() {
                                if on {
                                    self.selected.remove(name);
                                } else {
                                    self.selected.insert(name.clone());
                                }
                            }
                        }
                    });
                ui.add_space(6.0);
                field(ui, "Status updates", |ui| {
                    segmented(
                        ui,
                        &mut self.mode,
                        &[
                            (ServiceMode::Live, "Live (event-driven)"),
                            (ServiceMode::Poll, "Poll"),
                            (ServiceMode::Manual, "Manual"),
                        ],
                    );
                    if self.mode == ServiceMode::Poll {
                        ui.add(TextEdit::singleline(&mut self.poll).desired_width(40.0));
                        ui.label(w::dim("s"));
                    }
                });
                let cost = match self.mode {
                    ServiceMode::Live => {
                        "Follows systemd's own journal messages about these units on the same connection — near-zero cost while nothing changes. Memory/CPU per service still refresh every 10 s."
                    }
                    ServiceMode::Poll => {
                        "One batched `systemctl show` for all watched units per interval."
                    }
                    ServiceMode::Manual => {
                        "Status only when you open the section or press refresh. Zero background cost."
                    }
                };
                ui.label(w::faint(cost));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(w::faint(format!(
                        "{} watched · saved per host in hosts.toml",
                        self.selected.len()
                    )));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Apply").color(BG0)).fill(ACC))
                            .clicked()
                        {
                            out = PickerOutcome::Apply {
                                units: self.selected.iter().cloned().collect(),
                                mode: self.mode,
                                poll_secs: self.poll.trim().parse().unwrap_or(30).clamp(5, 3600),
                            };
                            close = true;
                        }
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            close = true;
                        }
                    });
                });
            },
        );
        if close {
            self.open = false;
        }
        out
    }
}

// ─────────────────────────────── Log sources ───────────────────────────────

#[derive(Default)]
pub struct LogSourcesDialog {
    pub open: bool,
    selected: Vec<sw_core::config::LogSourceConfig>,
    custom: String,
    custom_sudo: bool,
    backlog: u32,
    cap: u32,
    error: Option<String>,
}

pub enum LogsOutcome {
    None,
    Apply {
        sources: Vec<sw_core::config::LogSourceConfig>,
        backlog: u32,
        cap: u32,
    },
}

impl LogSourcesDialog {
    pub fn open_with(
        &mut self,
        current: &[sw_core::config::LogSourceConfig],
        backlog: u32,
        cap: u32,
    ) {
        *self = Self {
            open: true,
            selected: current.to_vec(),
            backlog,
            cap,
            ..Default::default()
        };
    }

    fn toggle(&mut self, kind: &str, target: &str, id: &str, preset: sw_core::logs::Preset) {
        if let Some(i) = self.selected.iter().position(|s| s.target == target) {
            self.selected.remove(i);
        } else {
            let color = (0..u8::MAX)
                .find(|c| !self.selected.iter().any(|s| s.color == *c))
                .unwrap_or(0);
            self.selected.push(sw_core::config::LogSourceConfig {
                id: id.to_owned(),
                kind: kind.to_owned(),
                target: target.to_owned(),
                preset: (kind != "journal" && kind != "eventlog").then(|| preset.name().to_owned()),
                color,
            });
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        candidates: &[sw_core::logs::LogCandidate],
        host: &str,
        windows: bool,
    ) -> LogsOutcome {
        if !self.open {
            return LogsOutcome::None;
        }
        let mut out = LogsOutcome::None;
        let mut close = false;
        modal(
            ctx,
            "logsrc",
            &format!("Log sources — {host}"),
            ph::SCROLL,
            620.0,
            |ui| {
                ui.label(w::faint(if windows {
                    "Discovered on the host: event logs with records, and log files of OpenSSH, IIS \
                     and the firewall. Selected sources stream over at most two channels."
                } else {
                    "Discovered on the host: running services (journal) and log files under /var/log. \
                     All selected sources stream over at most three channels of this connection."
                }));
                // Candidates + selected sources the host didn't list.
                let mut rows: Vec<(String, String, String, sw_core::logs::Preset)> = candidates
                    .iter()
                    .map(|c| (c.kind.clone(), c.target.clone(), c.id.clone(), c.preset))
                    .collect();
                for s in &self.selected {
                    if !rows.iter().any(|r| r.1 == s.target) {
                        let p = sw_core::logs::Preset::from_name(s.preset.as_deref().unwrap_or(""));
                        rows.push((s.kind.clone(), s.target.clone(), s.id.clone(), p));
                    }
                }
                rows.sort_by_key(|r| {
                    (
                        !self.selected.iter().any(|s| s.target == r.1),
                        r.0 != "journal" && r.0 != "eventlog",
                        r.1.clone(),
                    )
                });
                if candidates.is_empty() {
                    ui.label(w::faint("Discovering sources on the host…"));
                } else {
                    ui.label(w::faint(format!(
                        "{} sources found on the host",
                        candidates.len()
                    )));
                }
                let mut toggled = None;
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for (kind, target, id, preset) in &rows {
                            let on = self.selected.iter().any(|s| &s.target == target);
                            let (r, resp) = ui.allocate_exact_size(
                                vec2(ui.available_width(), 28.0),
                                egui::Sense::click(),
                            );
                            let p = ui.painter();
                            if on {
                                p.rect_filled(r, 3, ACC_DIM);
                            } else if resp.hovered() {
                                p.rect_filled(r, 3, BG2);
                            }
                            let cb = egui::Rect::from_center_size(
                                egui::pos2(r.left() + 14.0, r.center().y),
                                vec2(13.0, 13.0),
                            );
                            p.rect_stroke(
                                cb,
                                3,
                                egui::Stroke::new(1.0, if on { ACC } else { LINE2 }),
                                egui::StrokeKind::Inside,
                            );
                            if on {
                                p.text(
                                    cb.center(),
                                    Align2::CENTER_CENTER,
                                    ph::CHECK,
                                    crate::theme::prop(11.0),
                                    ACC,
                                );
                            }
                            p.text(
                                egui::pos2(r.left() + 30.0, r.center().y),
                                Align2::LEFT_CENTER,
                                id,
                                crate::theme::mono(12.0),
                                TX0,
                            );
                            let t: String = target
                                .chars()
                                .rev()
                                .take(46)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect();
                            p.text(
                                egui::pos2(r.left() + 170.0, r.center().y),
                                Align2::LEFT_CENTER,
                                t,
                                crate::theme::mono(11.0),
                                TX3,
                            );
                            let (badge, fg) = match kind.as_str() {
                                "journal" => ("JOURNAL", INFO),
                                "eventlog" => ("EVENT LOG", INFO),
                                "sudo-file" => ("SUDO", WARN),
                                _ => ("FILE", TX2),
                            };
                            p.text(
                                egui::pos2(r.right() - 8.0, r.center().y),
                                Align2::RIGHT_CENTER,
                                badge,
                                crate::theme::prop(10.0),
                                fg,
                            );
                            if resp.clicked() {
                                toggled = Some((kind.clone(), target.clone(), id.clone(), *preset));
                            }
                        }
                    });
                if let Some((k, t, i, p)) = toggled {
                    self.toggle(&k, &t, &i, p);
                }
                ui.add_space(6.0);
                field(ui, "Custom file", |ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.custom)
                            .hint_text(if windows {
                                "C:/app/logs/app.log"
                            } else {
                                "/opt/app/logs/app.log"
                            })
                            .desired_width(300.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    ui.checkbox(
                        &mut self.custom_sudo,
                        if windows { "needs admin" } else { "needs sudo" },
                    );
                    if ui.button("Add").clicked() {
                        let path = self.custom.trim().to_owned();
                        // Windows: C:/… (backslashes allowed); Linux: an absolute path.
                        let path = if windows {
                            sw_core::windows::win_path(&path).unwrap_or_default()
                        } else {
                            path
                        };
                        if ((windows && !path.is_empty())
                            || (!windows && sw_core::shell::is_valid_path(&path)))
                            && !self.selected.iter().any(|s| s.target == path)
                        {
                            let id = path
                                .rsplit('/')
                                .next()
                                .unwrap_or(&path)
                                .trim_end_matches(".log")
                                .to_owned();
                            let kind = if self.custom_sudo {
                                "sudo-file"
                            } else {
                                "file"
                            };
                            self.toggle(kind, &path, &id, sw_core::logs::Preset::Generic);
                            self.custom.clear();
                            self.error = None;
                        } else {
                            self.error = Some(if windows {
                                "Enter a full path (C:/…)".into()
                            } else {
                                "Enter an absolute path (starting with /)".into()
                            });
                        }
                    }
                });
                if let Some(e) = &self.error {
                    ui.label(RichText::new(e).color(WARN));
                }
                field(ui, "Initial backlog", |ui| {
                    segmented(
                        ui,
                        &mut self.backlog,
                        &[(50, "50"), (200, "200"), (1000, "1000 lines")],
                    );
                });
                field(ui, "Keep in memory", |ui| {
                    segmented(
                        ui,
                        &mut self.cap,
                        &[(2_000, "2k"), (10_000, "10k"), (50_000, "50k lines")],
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(w::faint(format!(
                        "{} selected · saved per host in hosts.toml",
                        self.selected.len()
                    )));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Apply").color(BG0)).fill(ACC))
                            .clicked()
                        {
                            out = LogsOutcome::Apply {
                                sources: self.selected.clone(),
                                backlog: self.backlog,
                                cap: self.cap,
                            };
                            close = true;
                        }
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            close = true;
                        }
                    });
                });
            },
        );
        if close {
            self.open = false;
        }
        out
    }
}

// ─────────────────────────────── Confirm action ───────────────────────────────

/// ui-spec §4.6: the exact command, the host in the title, the verb on the button.
pub struct ConfirmAction {
    pub action: sw_core::actions::Action,
    host: String,
    command: String,
    line: String,
    as_root: bool,
    opened: std::time::Instant,
    /// Shown in red above the buttons (e.g. a firewall change that could cut off SSH).
    warning: Option<String>,
    /// Shown dim under the command.
    note: Option<String>,
}

pub enum ConfirmOutcome {
    None,
    Run,
    Cancel,
}

impl ConfirmAction {
    /// `windows`: `line` is the PowerShell the action runs (protocol §18), shown as the command.
    pub fn new(
        action: sw_core::actions::Action,
        host: &str,
        line: String,
        as_root: bool,
        windows: bool,
    ) -> Self {
        let (command, line) = if windows {
            (
                line,
                "powershell, script on stdin (nothing written on the server)".to_owned(),
            )
        } else {
            (action.command().unwrap_or_default(), line)
        };
        Self {
            command,
            action,
            host: host.to_owned(),
            line,
            as_root,
            opened: std::time::Instant::now(),
            warning: None,
            note: None,
        }
    }

    pub fn with_notes(mut self, warning: Option<String>, note: Option<String>) -> Self {
        self.warning = warning;
        self.note = note;
        self
    }

    pub fn show(&mut self, ctx: &egui::Context) -> ConfirmOutcome {
        let mut out = ConfirmOutcome::None;
        let verb = self.action.verb();
        let destructive = self.action.destructive();
        modal(
            ctx,
            "confirm-action",
            &format!("{verb} — {}", self.host),
            if destructive {
                ph::WARNING
            } else {
                ph::TERMINAL
            },
            560.0,
            |ui| {
                ui.label(w::dim(if self.line.starts_with("powershell") {
                    "Runs on the server (PowerShell):"
                } else if self.as_root {
                    "Runs on the server as root (sudo):"
                } else {
                    "Runs on the server as your user:"
                }));
                egui::Frame::NONE
                    .fill(BG0)
                    .stroke(egui::Stroke::new(1.0, LINE2))
                    .corner_radius(3)
                    .inner_margin(egui::Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(w::mono(&self.command, TX0)).wrap());
                    });
                ui.label(w::faint("Exact command line:"));
                ui.add(egui::Label::new(w::mono(&self.line, TX2).size(11.0)).wrap());
                if self.line.starts_with("sudo -S") {
                    ui.label(w::faint(
                        "The sudo password goes on the channel's stdin — never in the command.",
                    ));
                }
                if let Some(n) = &self.note {
                    ui.add(egui::Label::new(w::dim(n)).wrap());
                }
                if let Some(wa) = &self.warning {
                    warning_box(ui, wa);
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(w::faint("Nothing else is sent."));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let fill = if destructive { ERR } else { ACC };
                        // Ignore the Enter that may have opened this dialog (palette).
                        let settled = self.opened.elapsed() > std::time::Duration::from_millis(250);
                        let enter = settled && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui
                            .add(egui::Button::new(RichText::new(&verb).color(BG0)).fill(fill))
                            .clicked()
                            || enter
                        {
                            out = ConfirmOutcome::Run;
                        }
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            out = ConfirmOutcome::Cancel;
                        }
                    });
                });
            },
        );
        out
    }
}

/// A red-tinted box with a warning icon (lockout risk).
fn warning_box(ui: &mut Ui, text: &str) {
    egui::Frame::NONE
        .fill(ERR_DIM)
        .corner_radius(3)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.label(RichText::new(ph::WARNING).color(ERR));
                ui.add(egui::Label::new(RichText::new(text).color(ERR)).wrap());
            });
        });
}

// ─────────────────────────────── Firewall rule ───────────────────────────────

/// What the rule dialog starts with (from a socket, an IP menu, the palette, or empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwDraft {
    pub verdict: sw_core::firewall::Verdict,
    pub port: String,
    /// `any`, `tcp` or `udp`.
    pub proto: &'static str,
    pub from: String,
    pub comment: String,
    /// Above the existing rules (`ufw prepend`).
    pub first: bool,
}

impl Default for FwDraft {
    fn default() -> Self {
        Self {
            verdict: sw_core::firewall::Verdict::Allow,
            port: String::new(),
            proto: "tcp",
            from: String::new(),
            comment: String::new(),
            first: false,
        }
    }
}

impl FwDraft {
    pub fn allow_port(port: u16, proto: &str) -> Self {
        Self {
            port: port.to_string(),
            proto: if proto == "udp" { "udp" } else { "tcp" },
            ..Self::default()
        }
    }

    /// Deny everything from one address, above the allow rules so it takes effect.
    pub fn block(ip: &str) -> Self {
        Self {
            verdict: sw_core::firewall::Verdict::Deny,
            proto: "any",
            from: ip.to_owned(),
            first: true,
            ..Self::default()
        }
    }

    /// The rule, or what is wrong with the fields (in words for the dialog).
    pub fn rule(&self) -> Result<sw_core::firewall::UfwRule, String> {
        use sw_core::firewall::{UfwRule, is_valid_ports, normalize_net};
        let mut r = UfwRule::new(self.verdict);
        let port = self.port.trim();
        if !port.is_empty() {
            if !is_valid_ports(port) {
                return Err("Port: a number (443), a list (80,443) or a range (6000:6007)".into());
            }
            r.to.port = Some(port.to_owned());
        }
        if matches!(self.proto, "tcp" | "udp") {
            r.proto = Some(self.proto.to_owned());
        }
        let from = self.from.trim();
        if !from.is_empty() && !from.eq_ignore_ascii_case("anywhere") && from != "any" {
            r.from.addr = Some(normalize_net(from).ok_or(
                "From: an IP address (203.0.113.5) or a network (10.0.0.0/24), or empty for anywhere",
            )?);
        }
        if r.to.port.is_none() && r.from.addr.is_none() {
            return Err("Give a port, a source address, or both".into());
        }
        let comment = self.comment.trim();
        if !comment.is_empty() {
            r.comment = Some(comment.to_owned());
        }
        r.validate()?;
        Ok(r)
    }

    pub fn op(&self) -> Result<sw_core::firewall::FwOp, String> {
        Ok(sw_core::firewall::FwOp::Add {
            rule: self.rule()?,
            first: self.first,
        })
    }
}

pub enum FwRuleOutcome {
    None,
    Cancel,
    Run(sw_core::actions::Action),
}

/// Add a ufw rule (ui-spec §4.9): fields, then the exact command and any lockout warning,
/// so the primary button runs it directly (non-negotiable 7 is met here, not in a second
/// confirm dialog).
pub struct FwRuleDialog {
    pub draft: FwDraft,
    opened: std::time::Instant,
    focus: bool,
}

impl FwRuleDialog {
    pub fn new(draft: FwDraft) -> Self {
        Self {
            draft,
            opened: std::time::Instant::now(),
            focus: true,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, v: &crate::state::HostView) -> FwRuleOutcome {
        use sw_core::firewall::Verdict;
        let mut out = FwRuleOutcome::None;
        let sudo = v
            .info
            .as_ref()
            .map_or(sw_ssh::api::SudoMode::Unknown, |i| i.sudo);
        let op = self.draft.op();
        let action = op.clone().map(sw_core::actions::Action::firewall);
        let line = action
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|a| sw_ssh::collector::action_line(a, sudo, v.is_windows()));
        let warning = op.as_ref().ok().and_then(|o| v.fw_warning(o));
        let note = op.as_ref().ok().and_then(|o| v.fw_note(o));
        modal(
            ctx,
            "fw-rule",
            &format!("Firewall rule — {}", v.name),
            ph::WALL,
            560.0,
            |ui| {
                let d = &mut self.draft;
                let label_w = 70.0;
                let row = |ui: &mut Ui, label: &str, add: &mut dyn FnMut(&mut Ui)| {
                    ui.horizontal(|ui| {
                        ui.add_sized(vec2(label_w, 22.0), egui::Label::new(w::dim(label)));
                        add(ui);
                    });
                };
                row(ui, "Action", &mut |ui| {
                    for vd in Verdict::ALL {
                        let (fg, bg) = if vd.admits() {
                            (OK, OK_DIM)
                        } else {
                            (ERR, ERR_DIM)
                        };
                        let tip = match vd {
                            Verdict::Allow => "Let matching connections in",
                            Verdict::Deny => "Drop them silently",
                            Verdict::Reject => "Refuse them (the client is told at once)",
                            Verdict::Limit => {
                                "Allow, but refuse an address after 6 connections in 30 s (SSH brute force)"
                            }
                        };
                        if w::toggle_chip(ui, vd.label(), d.verdict == vd, fg, bg, None)
                            .on_hover_text(tip)
                            .clicked()
                        {
                            d.verdict = vd;
                        }
                    }
                });
                row(ui, "Port", &mut |ui| {
                    let r = ui.add(
                        TextEdit::singleline(&mut d.port)
                            .hint_text("443 · 80,443 · 6000:6007 · empty = all")
                            .desired_width(220.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    if std::mem::take(&mut self.focus) {
                        r.request_focus();
                    }
                    for p in ["tcp", "udp", "any"] {
                        if w::toggle_chip(ui, p, d.proto == p, ACC, ACC_DIM, None).clicked() {
                            d.proto = p;
                        }
                    }
                });
                row(ui, "From", &mut |ui| {
                    ui.add(
                        TextEdit::singleline(&mut d.from)
                            .hint_text("Anywhere · 203.0.113.5 · 10.0.0.0/24")
                            .desired_width(220.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    if let Some(c) = v.ssh_link().client
                        && ui
                            .link(RichText::new("my address").size(11.0))
                            .on_hover_text(format!("{c}, as the server sees this connection"))
                            .clicked()
                    {
                        d.from = c.to_string();
                    }
                });
                row(ui, "Comment", &mut |ui| {
                    ui.add(
                        TextEdit::singleline(&mut d.comment)
                            .hint_text("optional")
                            .desired_width(220.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.add_space(label_w + ui.spacing().item_spacing.x);
                    ui.checkbox(&mut d.first, "Put it first")
                        .on_hover_text("ufw prepend: above the existing rules");
                });
                ui.horizontal(|ui| {
                    ui.add_space(label_w + ui.spacing().item_spacing.x);
                    ui.add(
                        egui::Label::new(w::faint(
                            "ufw uses the first rule that matches. A deny for one address only \
                             works above the rules that allow its ports.",
                        ))
                        .wrap(),
                    );
                });
                ui.add_space(2.0);
                match (&op, &line) {
                    (Ok(o), Ok(l)) => {
                        ui.label(w::dim(if v.is_windows() {
                            "Runs on the server as administrator (PowerShell):"
                        } else {
                            "Runs on the server as root (sudo):"
                        }));
                        egui::Frame::NONE
                            .fill(BG0)
                            .stroke(egui::Stroke::new(1.0, LINE2))
                            .corner_radius(3)
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let shown = if v.is_windows() {
                                    l.clone()
                                } else {
                                    o.command().unwrap_or_default()
                                };
                                ui.add(egui::Label::new(w::mono(shown, TX0)).wrap());
                            });
                        if !v.is_windows() {
                            ui.label(w::faint("Exact command line:"));
                            ui.add(egui::Label::new(w::mono(l, TX2).size(11.0)).wrap());
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        // Untouched form: a hint, not an error.
                        let blank = d.port.trim().is_empty() && d.from.trim().is_empty();
                        let text = if blank {
                            w::faint(e)
                        } else {
                            RichText::new(e).color(WARN)
                        };
                        ui.add(egui::Label::new(text).wrap());
                    }
                }
                if let Some(n) = &note {
                    ui.add(egui::Label::new(w::dim(n)).wrap());
                }
                if let Some(wa) = &warning {
                    warning_box(ui, wa);
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(w::faint("Nothing else is sent."));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let ready = line.is_ok();
                        let verb = op
                            .as_ref()
                            .map_or_else(|_| "Add rule".to_owned(), |o| o.verb());
                        let fill = if warning.is_some() { ERR } else { ACC };
                        let settled = self.opened.elapsed() > std::time::Duration::from_millis(250);
                        let enter = settled && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let btn = ui.add_enabled(
                            ready,
                            egui::Button::new(RichText::new(&verb).color(BG0)).fill(fill),
                        );
                        if (btn.clicked() || (enter && ready))
                            && let Ok(a) = &action
                        {
                            out = FwRuleOutcome::Run(a.clone());
                        }
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            out = FwRuleOutcome::Cancel;
                        }
                    });
                });
            },
        );
        out
    }
}

/// Output of a finished action (read-only results, or a failure).
pub struct ActionOutput {
    pub title: String,
    ok: bool,
    exit: Option<u32>,
    text: String,
}

impl ActionOutput {
    pub fn new(title: String, ok: bool, exit: Option<u32>, output: &str) -> Self {
        // Remote text: strip control characters line by line before drawing (CLAUDE.md §2.6).
        let text = output
            .lines()
            .map(sw_core::logs::sanitize)
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            title,
            ok,
            exit,
            text,
        }
    }

    /// `false` once closed.
    pub fn show(&mut self, ctx: &egui::Context) -> bool {
        let mut open = true;
        let mut close = false;
        egui::Window::new(format!("{}  {}", ph::TERMINAL_WINDOW, self.title))
            .id(egui::Id::new("action-output"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(vec2(640.0, 360.0))
            .anchor(Align2::CENTER_CENTER, vec2(0.0, -20.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (t, c) = match (self.ok, self.exit) {
                        (true, _) => ("done".to_owned(), OK),
                        (false, Some(code)) => (format!("exit {code}"), ERR),
                        (false, None) => ("not run".to_owned(), ERR),
                    };
                    ui.label(RichText::new(t).color(c));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Close").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            close = true;
                        }
                        if ui.button(format!("{}  Copy", ph::COPY)).clicked() {
                            ui.ctx().copy_text(self.text.clone());
                        }
                    });
                });
                egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
                    let shown = if self.text.is_empty() {
                        "(no output)"
                    } else {
                        self.text.as_str()
                    };
                    ui.add(egui::Label::new(w::mono(shown, TX1)).extend());
                });
            });
        open && !close
    }
}

// ─────────────────────────────── Listening sockets ───────────────────────────────

/// "All sockets" table (from the Network section): who listens where, what the firewall
/// says, and per-row actions — tunnel to this computer, who's connected.
#[derive(Default)]
pub struct PortsDialog {
    pub open: bool,
    filter: String,
}

impl PortsDialog {
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        v: &crate::state::HostView,
    ) -> Option<crate::state::Request> {
        use crate::state::Request;
        use sw_core::actions::Action;
        let mut out = None;
        let mut close = false;
        let fw = v.firewall.as_ref().filter(|f| f.active);
        let q = self.filter.to_ascii_lowercase();
        let rows: Vec<&sw_core::model::Listener> = v
            .listeners
            .iter()
            .filter(|l| {
                q.is_empty()
                    || l.port.to_string().contains(&q)
                    || l.process.to_ascii_lowercase().contains(&q)
                    || l.addr.contains(&q)
                    || l.proto.contains(&q)
            })
            .collect();
        modal(
            ctx,
            "ports",
            &format!("Listening sockets — {}", v.name),
            ph::PLUGS,
            840.0,
            |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.filter)
                            .hint_text(format!(
                                "{}  Filter by port, process or address",
                                ph::MAGNIFYING_GLASS
                            ))
                            .desired_width(320.0),
                    );
                    ui.label(w::faint(format!("{} of {}", rows.len(), v.listeners.len())));
                });
                let cols: [(&str, f32); 6] = [
                    ("PROTO", 52.0),
                    ("ADDRESS", 150.0),
                    ("PORT", 60.0),
                    ("PROCESS", 150.0),
                    ("EXPOSURE", 90.0),
                    ("FIREWALL", 80.0),
                ];
                ui.horizontal(|ui| {
                    for (h, wd) in cols {
                        ui.add_sized(vec2(wd, 18.0), egui::Label::new(w::faint(h)));
                    }
                });
                egui::ScrollArea::vertical().max_height(420.0).auto_shrink([false, true]).show_rows(
                ui,
                24.0,
                rows.len(),
                |ui, range| {
                    for l in &rows[range] {
                        ui.horizontal(|ui| {
                            let cell = |ui: &mut Ui, wd: f32, t: RichText| {
                                ui.add_sized(vec2(wd, 20.0), egui::Label::new(t).truncate());
                            };
                            cell(ui, cols[0].1, w::mono(&l.proto, TX2));
                            cell(ui, cols[1].1, w::mono(&l.addr, TX1));
                            cell(ui, cols[2].1, w::mono(l.port.to_string(), TX0));
                            let pids = l.pids.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
                            let proc_text = if l.process.is_empty() { "—".to_owned() } else { l.process.clone() };
                            ui.add_sized(vec2(cols[3].1, 20.0), egui::Label::new(w::mono(proc_text, TX1)).truncate())
                                .on_hover_text(if pids.is_empty() { "Process names need sudo".to_owned() } else { format!("pid {pids}") });
                            let public = l.is_public();
                            cell(ui, cols[4].1, RichText::new(if public { "public" } else { "local only" }).color(if public { WARN } else { TX3 }));
                            use sw_core::model::PortFirewall;
                            let fw_text = match (public, fw.map(|f| f.port_status(l.port))) {
                                (false, _) => ("—", TX3),
                                (true, None) => ("no firewall", ERR),
                                (true, Some(PortFirewall::Open)) => ("open", ERR),
                                (true, Some(PortFirewall::Allowed)) => ("allowed", OK),
                                (true, Some(PortFirewall::Blocked)) => ("blocked", TX2),
                            };
                            cell(ui, cols[5].1, RichText::new(fw_text.0).color(fw_text.1));
                            if l.proto == "tcp"
                                && ui
                                    .small_button(format!("{} Tunnel", ph::ARROWS_LEFT_RIGHT))
                                    .on_hover_text(format!(
                                        "Forward 127.0.0.1 on this computer to {}:{} on the server, over this SSH connection",
                                        l.reach_addr(),
                                        l.port
                                    ))
                                    .clicked()
                            {
                                let label = if l.process.is_empty() { format!("{}/{}", l.proto, l.port) } else { l.process.clone() };
                                out = Some(Request::Tunnel { host: l.reach_addr(), port: l.port, label });
                            }
                            if ui.small_button("Who").on_hover_text("Sockets on this port, with processes").clicked() {
                                out = Some(Request::Run(Action::WhoOnPort(l.port)));
                            }
                            // Public and not let in by ufw (blocked, or ufw still off): offer a rule.
                            let fw_blocks = matches!(fw.map(|f| f.port_status(l.port)), Some(PortFirewall::Blocked));
                            let ufw_off = v.ufw().is_some_and(|u| !u.active);
                            if public
                                && v.ufw().is_some()
                                && (fw_blocks || ufw_off)
                                && ui
                                    .small_button(format!("{} Allow", ph::WALL))
                                    .on_hover_text(format!("Add a ufw rule that lets {}/{} in…", l.port, l.proto))
                                    .clicked()
                            {
                                out = Some(Request::FwRule(FwDraft::allow_port(l.port, &l.proto)));
                            }
                        });
                    }
                },
            );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(w::faint(
                        "Tunnels listen on 127.0.0.1 only and ride this host's SSH connection.",
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Close").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            close = true;
                        }
                    });
                });
            },
        );
        if close || out.is_some() {
            self.open = false;
        }
        out
    }
}

pub enum CronOutcome {
    None,
    Cancel,
    Run(sw_core::actions::Action),
}

/// Add or edit a cron job (protocol §17). Saving goes through the confirm dialog with
/// the exact command.
pub struct CronDialog {
    /// Index into `Cron::tabs`.
    tab: usize,
    /// The job being edited, as it was when the dialog opened.
    job: Option<sw_core::cron::CronJob>,
    schedule: String,
    command: String,
    focus: bool,
}

impl CronDialog {
    pub fn new(tab: usize, job: Option<sw_core::cron::CronJob>) -> Self {
        let (schedule, command) = job.as_ref().map_or_else(
            || ("0 * * * *".to_owned(), String::new()),
            |j| (j.schedule.clone(), j.command.clone()),
        );
        Self {
            tab,
            job,
            schedule,
            command,
            focus: true,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, v: &crate::state::HostView) -> CronOutcome {
        let tabs = v.cron.as_ref().map_or(&[][..], |c| c.tabs.as_slice());
        let Some(t) = tabs.get(self.tab) else {
            return CronOutcome::Cancel;
        };
        let mut out = CronOutcome::None;
        let title = if self.job.is_some() {
            "Edit cron job"
        } else {
            "Add cron job"
        };
        modal(
            ctx,
            "cron-job",
            &format!("{title} — {}", v.name),
            ph::CLOCK_CLOCKWISE,
            560.0,
            |ui| {
                if self.job.is_none() && tabs.len() > 1 {
                    field(ui, "Crontab of", |ui| {
                        for (i, tb) in tabs.iter().enumerate() {
                            if w::toggle_chip(ui, &tb.user, self.tab == i, ACC, BG3, None).clicked()
                            {
                                self.tab = i;
                            }
                        }
                    });
                } else {
                    field(ui, "Crontab of", |ui| {
                        ui.label(w::mono(&t.user, TX1));
                    });
                }
                field(ui, "Schedule", |ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.schedule)
                            .hint_text("min hour day month weekday")
                            .desired_width(200.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    for (label, s) in [
                        ("5 min", "*/5 * * * *"),
                        ("hourly", "0 * * * *"),
                        ("daily", "@daily"),
                        ("at boot", "@reboot"),
                    ] {
                        if w::toggle_chip(ui, label, self.schedule == s, ACC, BG3, None).clicked() {
                            self.schedule = s.to_owned();
                        }
                    }
                });
                field(ui, "Command", |ui| {
                    let r = ui.add(
                        TextEdit::singleline(&mut self.command)
                            .hint_text("/usr/local/bin/backup.sh >/dev/null 2>&1")
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace),
                    );
                    if std::mem::take(&mut self.focus) {
                        r.request_focus();
                    }
                });
                let t = &tabs[self.tab.min(tabs.len() - 1)];
                let edit = match &self.job {
                    // The crontab was re-read since: the line may have moved.
                    Some(j) if !t.jobs.contains(j) => {
                        Err("This job changed on the server; close and open it again.".to_owned())
                    }
                    Some(j) => t.replace(j, &self.schedule, &self.command),
                    None => t.add(&self.schedule, &self.command),
                };
                if let Err(e) = &edit
                    && !self.command.trim().is_empty()
                {
                    ui.label(RichText::new(format!("{} {e}", ph::WARNING)).color(WARN));
                }
                ui.label(w::faint(
                    "% in a command means a newline to cron; write \\% for a literal one.",
                ));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let btn = ui.add_enabled(
                            edit.is_ok(),
                            egui::Button::new(RichText::new("Save…").color(BG0)).fill(ACC),
                        );
                        if btn.clicked()
                            && let Ok(e) = &edit
                        {
                            out = CronOutcome::Run(sw_core::actions::Action::Crontab(Box::new(
                                e.clone(),
                            )));
                        }
                        if ui.button("Cancel").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape))
                        {
                            out = CronOutcome::Cancel;
                        }
                    });
                });
            },
        );
        out
    }
}
