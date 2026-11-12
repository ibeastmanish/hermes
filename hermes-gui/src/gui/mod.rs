//! Untrusted GUI Process Module (`hermes.exe --gui`)
//! -------------------------------------------------
//! Pure Rust native immediate-mode interface using egui + eframe + wgpu.
//! Reads verified Events from stdin, renders directly to GPU shaders,
//! and writes untrusted Command intents to stdout. Zero secrets in memory.

pub mod palette;
pub mod palette_studio;
pub mod views;

use self::palette::Palette;
use self::palette_studio::PaletteStudio;
use self::views::chat::{ActiveTransfer, ChatMessage, ChatView};
use self::views::circuit::CircuitVisualizer;
use self::views::hub::HubView;
use self::views::identity::IdentityView;
use self::views::logs::{LogEntry, LogsView};
use self::views::modals::ModalState;
use self::views::settings::SettingsView;
use self::views::vault::VaultView;

use crate::ipc::{read_frame, write_frame, Command, ContactDto, Event, LicenseStatusDto, TransferId};
use egui::{Color32, RichText, Sense};
use std::collections::HashMap;
use std::io;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use std::time::Instant;

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum NavigationTab {
    Overview,
    Messaging,
    Identity,
    Vault,
    Circuit,
    Logs,
    Settings,
}

pub struct HermesGuiApp {
    // Communication with Core
    pub cmd_sender: Sender<Command>,
    pub ev_receiver: Receiver<Event>,

    // Active Navigation
    pub active_tab: NavigationTab,

    // Theming & Palette
    pub palette: Palette,
    pub palette_studio: PaletteStudio,

    // Views
    pub hub_view: HubView,
    pub chat_view: ChatView,
    pub circuit_view: CircuitVisualizer,
    pub identity_view: IdentityView,
    pub vault_view: VaultView,
    pub logs_view: LogsView,
    pub settings_view: SettingsView,
    pub modal_state: ModalState,

    // App State from Core Events
    pub contacts: Vec<ContactDto>,
    pub messages: HashMap<String, Vec<ChatMessage>>,
    pub transfers: HashMap<TransferId, ActiveTransfer>,
    pub logs: Vec<LogEntry>,

    pub identity_name: Option<String>,
    pub fingerprint: Option<String>,
    pub pub_key_armor: Option<String>,

    pub bootstrap_pct: u8,
    pub onion_address: Option<String>,
    pub relay_count: usize,
    pub circuit_count: usize,

    pub is_locked: bool,
    pub license_status: Option<LicenseStatusDto>,
}

impl HermesGuiApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        cmd_sender: Sender<Command>,
        ev_receiver: Receiver<Event>,
    ) -> Self {
        let palette = Palette::abstract_monochrome();
        cc.egui_ctx.set_visuals(palette.to_egui_visuals());

        // Global comfortable desktop spacing & padding
        let mut style = (*cc.egui_ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(10.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.indent = 18.0;
        cc.egui_ctx.set_style(style);

        let app = Self {
            cmd_sender: cmd_sender.clone(),
            ev_receiver,
            active_tab: NavigationTab::Overview,
            palette_studio: PaletteStudio::new(palette.clone()),
            palette,
            hub_view: HubView::new(),
            chat_view: ChatView::new(),
            circuit_view: CircuitVisualizer::new(),
            identity_view: IdentityView::new(),
            vault_view: VaultView::new(),
            logs_view: LogsView::new(),
            settings_view: SettingsView::new(),
            modal_state: ModalState::new(),
            contacts: Vec::new(),
            messages: HashMap::new(),
            transfers: HashMap::new(),
            logs: Vec::new(),
            identity_name: None,
            fingerprint: None,
            pub_key_armor: None,
            bootstrap_pct: 0,
            onion_address: None,
            relay_count: 0,
            circuit_count: 0,
            is_locked: false,
            license_status: None,
        };

        // Query initial state from Core
        let _ = cmd_sender.send(Command::QueryContacts);
        let _ = cmd_sender.send(Command::QueryTelemetry);
        let _ = cmd_sender.send(Command::QueryLicense);

        app
    }

    fn handle_events(&mut self) {
        while let Ok(event) = self.ev_receiver.try_recv() {
            match event {
                Event::MessageReceived {
                    message_id,
                    from_onion,
                    text,
                    verified,
                    timer_seconds,
                    timestamp,
                } => {
                    let msg = ChatMessage {
                        id: message_id,
                        is_self: false,
                        text,
                        verified,
                        timer_seconds,
                        created_at: Instant::now(),
                        timestamp_str: format_timestamp(timestamp),
                    };
                    self.messages.entry(from_onion).or_default().push(msg);
                }
                Event::MessageSent {
                    message_id,
                    to_onion,
                    timestamp,
                } => {
                    let msg = ChatMessage {
                        id: message_id,
                        is_self: true,
                        text: "Message sent".to_string(),
                        verified: true,
                        timer_seconds: None,
                        created_at: Instant::now(),
                        timestamp_str: format_timestamp(timestamp),
                    };
                    self.messages.entry(to_onion).or_default().push(msg);
                }
                Event::MessageExpired { message_id } => {
                    for list in self.messages.values_mut() {
                        list.retain(|m| m.id != message_id);
                    }
                }
                Event::ContactList(list) => {
                    self.contacts = list;
                }
                Event::ContactUpdated(c) => {
                    if let Some(pos) = self.contacts.iter().position(|x| x.onion == c.onion) {
                        self.contacts[pos] = c;
                    } else {
                        self.contacts.push(c);
                    }
                }
                Event::PeerOnline { onion, latency_ms: _ } => {
                    if let Some(c) = self.contacts.iter_mut().find(|x| x.onion == onion) {
                        c.online = true;
                    }
                }
                Event::PeerOffline { onion } => {
                    if let Some(c) = self.contacts.iter_mut().find(|x| x.onion == onion) {
                        c.online = false;
                    }
                }
                Event::TransferOffered {
                    transfer_id,
                    from_onion: _,
                    file_name,
                    file_size,
                    sha256: _,
                } => {
                    self.transfers.insert(
                        transfer_id.clone(),
                        ActiveTransfer {
                            id: transfer_id,
                            file_name,
                            bytes_transferred: 0,
                            total_bytes: file_size,
                            speed_bps: 0,
                            direction: crate::ipc::TransferDirection::Receiving,
                            completed: false,
                            error: None,
                        },
                    );
                }
                Event::TransferProgress {
                    transfer_id,
                    bytes_transferred,
                    total_bytes,
                    speed_bps,
                    direction,
                } => {
                    if let Some(t) = self.transfers.get_mut(&transfer_id) {
                        t.bytes_transferred = bytes_transferred;
                        t.total_bytes = total_bytes;
                        t.speed_bps = speed_bps;
                        t.direction = direction;
                    }
                }
                Event::TransferComplete {
                    transfer_id,
                    file_path: _,
                    sha256_matched: _,
                } => {
                    if let Some(t) = self.transfers.get_mut(&transfer_id) {
                        t.completed = true;
                    }
                }
                Event::TransferError { transfer_id, error } => {
                    if let Some(t) = self.transfers.get_mut(&transfer_id) {
                        t.error = Some(error);
                    }
                }
                Event::TorStatusChanged {
                    bootstrap_pct,
                    onion_address,
                    relay_count,
                    circuit_count,
                } => {
                    self.bootstrap_pct = bootstrap_pct;
                    self.onion_address = onion_address;
                    self.relay_count = relay_count;
                    self.circuit_count = circuit_count;
                }
                Event::TorLogEmitted { level, message } => {
                    self.logs.push(LogEntry {
                        level,
                        category: "TOR".to_string(),
                        message,
                        timestamp_str: now_str(),
                    });
                }
                Event::SystemLog {
                    level,
                    category,
                    message,
                    timestamp,
                } => {
                    self.logs.push(LogEntry {
                        level,
                        category,
                        message,
                        timestamp_str: format_timestamp(timestamp),
                    });
                }
                Event::IdentityCreated {
                    user_id,
                    pub_key_armor,
                    fingerprint,
                } => {
                    self.identity_name = Some(user_id);
                    self.pub_key_armor = Some(pub_key_armor);
                    self.fingerprint = Some(fingerprint);
                }
                Event::VaultLoaded {
                    identity_name,
                    fingerprint,
                    pub_key_armor,
                } => {
                    self.identity_name = Some(identity_name);
                    self.fingerprint = Some(fingerprint);
                    self.pub_key_armor = Some(pub_key_armor);
                }
                Event::MasterLockState { is_setup: _, is_locked } => {
                    self.is_locked = is_locked;
                }
                Event::LicenseStatus(status) => {
                    self.license_status = Some(status);
                }
                Event::Error { context, message } => {
                    self.logs.push(LogEntry {
                        level: "ERROR".to_string(),
                        category: context,
                        message,
                        timestamp_str: now_str(),
                    });
                }
                _ => {}
            }
        }
    }
}

impl eframe::App for HermesGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_events();

        // Top Navigation Bar (Sleek minimalist header matching reference image)
        egui::TopBottomPanel::top("top_nav")
            .frame(
                egui::Frame::none()
                    .fill(Palette::c32(self.palette.window_bg))
                    .stroke(egui::Stroke::new(1.0, Palette::c32(self.palette.border_subtle)))
                    .inner_margin(egui::Margin::symmetric(24.0, 14.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // Circular Geometric Emblem from reference photo (Δ)
                    let (rect, resp) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), Sense::click());
                    let painter = ui.painter();
                    let hovered = resp.hovered();
                    let stroke_c = if hovered { Color32::WHITE } else { Color32::from_white_alpha(180) };
                    painter.circle_stroke(rect.center(), 13.0, egui::Stroke::new(1.2, stroke_c));
                    painter.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "Δ",
                        egui::FontId::proportional(13.0),
                        stroke_c,
                    );
                    if resp.clicked() {
                        self.active_tab = NavigationTab::Overview;
                    }

                    ui.add_space(8.0);
                    let brand_resp = ui.add(
                        egui::Label::new(
                            RichText::new("H E R M E S")
                                .size(13.5)
                                .strong()
                                .color(if hovered { Color32::WHITE } else { Color32::from_rgb(235, 240, 248) }),
                        )
                        .sense(Sense::click()),
                    );
                    if brand_resp.clicked() {
                        self.active_tab = NavigationTab::Overview;
                    }

                    ui.add_space(16.0);
                    ui.separator();
                    ui.add_space(16.0);

                    // Minimalist Unboxed Navigation Links
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Overview, "OVERVIEW", &self.palette);
                    ui.add_space(14.0);
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Messaging, "MESSAGING", &self.palette);
                    ui.add_space(14.0);
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Identity, "IDENTITY", &self.palette);
                    ui.add_space(14.0);
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Vault, "VAULT", &self.palette);
                    ui.add_space(14.0);
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Circuit, "CIRCUIT", &self.palette);
                    ui.add_space(14.0);
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Logs, "LOGS", &self.palette);
                    ui.add_space(14.0);
                    minimal_nav_link(ui, &mut self.active_tab, NavigationTab::Settings, "SETTINGS", &self.palette);

                    // Right Status Controls
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("🔒 Lock").clicked() {
                            let _ = self.cmd_sender.send(Command::LockApp);
                        }

                        ui.add_space(12.0);

                        // Tor Status Pill
                        egui::Frame::none()
                            .fill(self.palette.card_bg_c32())
                            .stroke(egui::Stroke::new(1.0, self.palette.border_subtle_c32()))
                            .rounding(14.0)
                            .inner_margin(egui::Margin::symmetric(12.0, 5.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    if self.bootstrap_pct == 100 {
                                        ui.colored_label(Palette::c32(self.palette.status_online), "●");
                                        ui.label(RichText::new("TOR ONLINE").size(10.5).strong().color(self.palette.text_primary_c32()));
                                    } else {
                                        ui.colored_label(self.palette.text_dimmed_c32(), "○");
                                        ui.label(RichText::new(format!("TOR: {}%", self.bootstrap_pct)).size(10.5).color(self.palette.text_dimmed_c32()));
                                    }
                                });
                            });
                    });
                });
            });

        // Central View Area
        let is_overview = self.active_tab == NavigationTab::Overview;
        let margin = if is_overview {
            egui::Margin::ZERO
        } else {
            egui::Margin::symmetric(24.0, 18.0)
        };

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Palette::c32(self.palette.window_bg))
                    .inner_margin(margin),
            )
            .show(ctx, |ui| {
            let mut cmd_to_send = None;
            let mut send_cmd = |c: Command| {
                cmd_to_send = Some(c);
            };

            match self.active_tab {
                NavigationTab::Overview => {
                    self.hub_view.show(ui, &self.palette, &mut self.active_tab);
                }
                NavigationTab::Identity => {
                    self.identity_view.show(
                        ui,
                        &self.palette,
                        self.identity_name.as_deref(),
                        self.fingerprint.as_deref(),
                        self.pub_key_armor.as_deref(),
                        &mut send_cmd,
                    );
                }
                NavigationTab::Vault => {
                    self.vault_view.show(ui, &self.palette, &mut send_cmd);
                }
                NavigationTab::Messaging => {
                    self.chat_view.show(
                        ui,
                        &self.palette,
                        &self.contacts,
                        &mut self.messages,
                        &self.transfers,
                        &mut send_cmd,
                    );
                }
                NavigationTab::Circuit => {
                    self.circuit_view.show(
                        ui,
                        &self.palette,
                        self.bootstrap_pct,
                        self.onion_address.as_deref(),
                        self.relay_count,
                        self.circuit_count,
                    );
                }
                NavigationTab::Logs => {
                    self.logs_view.show(ui, &self.palette, &self.logs);
                }
                NavigationTab::Settings => {
                    let mut palette_changed = None;
                    let mut on_palette = |p: &Palette| {
                        palette_changed = Some(p.clone());
                    };

                    self.settings_view.show(
                        ui,
                        &mut self.palette_studio,
                        self.license_status.as_ref(),
                        &mut on_palette,
                        &mut send_cmd,
                    );

                    if let Some(new_palette) = palette_changed {
                        self.palette = new_palette;
                        ctx.set_visuals(self.palette.to_egui_visuals());
                    }
                }
            }

            if let Some(cmd) = cmd_to_send {
                let _ = self.cmd_sender.send(cmd);
            }
        });

        // Master Password Lock Overlay if locked
        if self.is_locked {
            let mut lock_cmd = None;
            self.modal_state.show_lock_modal(ctx, &self.palette, &mut |c| {
                lock_cmd = Some(c);
            });
            if let Some(c) = lock_cmd {
                let _ = self.cmd_sender.send(c);
            }
        }
    }
}

pub fn run_gui() {
    let (ev_tx, ev_rx) = channel::<Event>();
    let (cmd_tx, cmd_rx) = channel::<Command>();

    // Background thread: read Events from stdin
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        while let Ok(event) = read_frame::<_, Event>(&mut stdin) {
            if ev_tx.send(event).is_err() {
                break;
            }
        }
        eprintln!("[GUI] stdin pipe closed by Core parent, exiting.");
    });

    // Background thread: write Commands to stdout
    thread::spawn(move || {
        let mut stdout = io::stdout().lock();
        while let Ok(cmd) = cmd_rx.recv() {
            if write_frame(&mut stdout, &cmd).is_err() {
                break;
            }
        }
        eprintln!("[GUI] stdout pipe closed by Core parent, exiting.");
    });

    let native_options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title("Hermes")
            .with_inner_size([1100.0, 750.0])
            .with_min_inner_size([800.0, 600.0]),
        ..Default::default()
    };

    eprintln!("[GUI] Starting eframe::run_native...");
    let res = eframe::run_native(
        "Hermes",
        native_options,
        Box::new(|cc| Ok(Box::new(HermesGuiApp::new(cc, cmd_tx, ev_rx)))),
    );
    eprintln!("[GUI] eframe::run_native exited with: {:?}", res);
}

fn minimal_nav_link(
    ui: &mut egui::Ui,
    current: &mut NavigationTab,
    target: NavigationTab,
    label: &str,
    palette: &Palette,
) {
    let is_selected = *current == target;
    let (text, text_color) = if is_selected {
        (format!("● {}", label), Color32::WHITE)
    } else {
        (label.to_string(), palette.text_dimmed_c32())
    };

    let rt = if is_selected {
        RichText::new(text).size(11.5).strong().color(text_color)
    } else {
        RichText::new(text).size(11.5).color(text_color)
    };

    let response = ui.add(egui::Label::new(rt).sense(egui::Sense::click()));
    if response.hovered() {
        ui.output_mut(|o| o.cursor_icon = egui::CursorIcon::PointingHand);
    }
    if response.clicked() {
        *current = target;
    }
}

fn format_timestamp(ts: u64) -> String {
    let dt = chrono::DateTime::from_timestamp(ts as i64, 0).unwrap_or_default();
    dt.format("%H:%M:%S").to_string()
}

fn now_str() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}
