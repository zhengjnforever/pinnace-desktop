use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{Color32, ColorImage, CornerRadius, Event, FontId, Key, PointerButton, RichText, Sense, TextureHandle, TextureOptions, Vec2};
use pinnace_core::tailnet::{TailnetPeer, TailnetStatus};
use pinnace_ffi::codec::{InputEvent, UnlockTarget};

use crate::config::AppConfig;
use crate::discovery::LanDiscovery;
use crate::keymap::{KeyMapOptions, ModifierState, egui_key_to_x11_keysym};
use crate::session::{ConnectTarget, SessionCommand, SessionHandle, SessionStats, UiEvent, make_scroll_events};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ViewState {
    Home,
    Connecting(String),
    Session,
}

#[derive(Debug, Clone)]
enum ModalState {
    None,
    Pin { host_hint: String, input: String, error: Option<String> },
    Password { user_name: String, computer_name: String, input: String, error: Option<String> },
    Unlock { title: String, target: UnlockTarget, input: String, error: Option<String> },
}

pub struct PinnaceApp {
    config_path: PathBuf,
    config: AppConfig,
    discovery: LanDiscovery,
    session: SessionHandle,

    view: ViewState,
    modal: ModalState,
    status_banner: Option<(String, bool)>,

    manual_address: String,
    tailscale_control_url: String,
    tailscale_login_url: Option<String>,
    tailnet_status: TailnetStatus,
    tailnet_peers: Vec<TailnetPeer>,
    tailnet_error: Option<String>,

    stats: SessionStats,
    screen_locked_user: Option<String>,
    texture: Option<TextureHandle>,
    toolbar_visible: bool,

    // Input & resize tracking
    mod_state: ModifierState,
    last_buttons: u8,
    last_canvas_size: (u32, u32),
    pending_resize: Option<((u32, u32), Instant)>,
}

impl PinnaceApp {
    pub fn new(cc: &eframe::CreationContext<'_>, config_path: PathBuf, config: AppConfig) -> Self {
        let identity = config.identity().expect("valid client identity");
        let session = SessionHandle::spawn(identity, cc.egui_ctx.clone());

        if let Some(state_json) = config.tailnet_state.clone() {
            session.send(SessionCommand::TailnetResume(state_json));
        }

        let default_addr = config
            .saved_hosts
            .first()
            .map(|h| h.address.clone())
            .unwrap_or_else(|| "127.0.0.1:5988".to_owned());

        Self {
            config_path,
            config,
            discovery: LanDiscovery::start(),
            session,
            view: ViewState::Home,
            modal: ModalState::None,
            status_banner: None,
            manual_address: default_addr,
            tailscale_control_url: String::new(),
            tailscale_login_url: None,
            tailnet_status: TailnetStatus::default(),
            tailnet_peers: Vec::new(),
            tailnet_error: None,
            stats: SessionStats::default(),
            screen_locked_user: None,
            texture: None,
            toolbar_visible: true,
            mod_state: ModifierState::default(),
            last_buttons: 0,
            last_canvas_size: (1280, 800),
            pending_resize: None,
        }
    }

    fn save_config(&self) {
        if let Err(e) = self.config.save(&self.config_path) {
            tracing::warn!("failed to save config: {e}");
        }
    }

    fn start_connect(&mut self, target: ConnectTarget, viewport: (u32, u32)) {
        self.status_banner = None;
        self.modal = ModalState::None;
        self.screen_locked_user = None;
        self.session.send(SessionCommand::Connect {
            target,
            viewport,
            prefs: self.config.prefs.clone(),
        });
    }

    fn process_events(&mut self, ctx: &egui::Context) {
        for ev in self.session.drain_events() {
            match ev {
                UiEvent::Connecting(label) => {
                    self.view = ViewState::Connecting(label);
                }
                UiEvent::AwaitingPin { host_hint } => {
                    self.modal = ModalState::Pin { host_hint, input: String::new(), error: None };
                }
                UiEvent::PinError(msg) => {
                    if let ModalState::Pin { error, input, .. } = &mut self.modal {
                        *error = Some(msg);
                        input.clear();
                    }
                }
                UiEvent::AwaitingPassword { user_name, computer_name } => {
                    self.modal = ModalState::Password {
                        user_name,
                        computer_name,
                        input: String::new(),
                        error: None,
                    };
                }
                UiEvent::PasswordError(msg) => {
                    if let ModalState::Password { error, input, .. } = &mut self.modal {
                        *error = Some(msg);
                        input.clear();
                    }
                }
                UiEvent::SessionActive { host_name, host_key, address, stats } => {
                    self.config.upsert_host(host_name, address, Some(host_key));
                    self.save_config();
                    self.stats = stats;
                    self.view = ViewState::Session;
                    self.modal = ModalState::None;
                    self.status_banner = None;
                }
                UiEvent::StatsUpdated(stats) => {
                    self.stats = stats;
                }
                UiEvent::ScreenLocked { user_name } => {
                    self.screen_locked_user = user_name.clone();
                    if let Some(user) = user_name {
                        self.modal = ModalState::Unlock {
                            title: format!("Mac 已锁屏（{user}），输入登录密码解锁"),
                            target: UnlockTarget::Screen,
                            input: String::new(),
                            error: None,
                        };
                    } else if matches!(self.modal, ModalState::Unlock { target: UnlockTarget::Screen, .. }) {
                        self.modal = ModalState::None;
                    }
                }
                UiEvent::AuthPrompt(text) => {
                    if let Some(prompt) = text {
                        self.modal = ModalState::Unlock {
                            title: format!("Mac 系统认证请求：\n{prompt}"),
                            target: UnlockTarget::Prompt,
                            input: String::new(),
                            error: None,
                        };
                    } else if matches!(self.modal, ModalState::Unlock { target: UnlockTarget::Prompt, .. }) {
                        self.modal = ModalState::None;
                    }
                }
                UiEvent::UnlockError(msg) => {
                    if let ModalState::Unlock { error, input, .. } = &mut self.modal {
                        *error = Some(msg);
                        input.clear();
                    }
                }
                UiEvent::Disconnected(reason) => {
                    self.view = ViewState::Home;
                    self.modal = ModalState::None;
                    self.texture = None;
                    self.screen_locked_user = None;
                    let _ = self.mod_state.release_all();
                    if let Some(err) = reason {
                        self.status_banner = Some((err, true));
                    } else {
                        self.status_banner = Some(("已断开连接".into(), false));
                    }
                }
                UiEvent::TailnetLoginUrl(url) => {
                    self.tailscale_login_url = Some(url);
                    self.tailnet_error = None;
                }
                UiEvent::TailnetLoggedIn { state_json } => {
                    self.tailscale_login_url = None;
                    self.tailnet_error = None;
                    self.config.tailnet_state = Some(state_json.clone());
                    self.save_config();
                    self.session.send(SessionCommand::TailnetResume(state_json));
                }
                UiEvent::TailnetStateUpdated { status, peers } => {
                    self.tailnet_status = status;
                    self.tailnet_peers = peers;
                }
                UiEvent::TailnetError(err) => {
                    self.tailnet_error = Some(err);
                }
            }
        }

        if let Some(frame) = self.session.take_latest_frame() {
            let image = ColorImage::from_rgba_unmultiplied(
                [frame.width as usize, frame.height as usize],
                &frame.rgba,
            );
            if let Some(tex) = &mut self.texture {
                tex.set(image, TextureOptions::LINEAR);
            } else {
                self.texture = Some(ctx.load_texture("remote_screen", image, TextureOptions::LINEAR));
            }
        }

        if let Some((size, when)) = self.pending_resize
            && when.elapsed() >= Duration::from_millis(250)
        {
            self.pending_resize = None;
            self.last_canvas_size = size;
            self.session.send(SessionCommand::Resize(size.0, size.1));
        }
    }

    fn render_home(&mut self, ctx: &egui::Context) {
        let viewport = {
            let s = ctx.screen_rect().size();
            (s.x.max(800.0) as u32, s.y.max(600.0) as u32)
        };

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.heading(RichText::new("Pinnace Desktop").size(26.0).strong());
                    ui.add_space(8.0);
                    ui.label(RichText::new("Windows / Mac 跨平台远程控制 Mac").color(Color32::GRAY));
                });
                ui.add_space(8.0);

                if let Some((msg, is_err)) = &self.status_banner {
                    let color = if *is_err { Color32::from_rgb(220, 70, 70) } else { Color32::from_rgb(80, 180, 120) };
                    egui::Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.label(RichText::new(msg).color(color));
                        });
                    ui.add_space(8.0);
                }

                // 1. Direct manual connect
                egui::Frame::group(ui.style()).inner_margin(12.0).show(ui, |ui| {
                    ui.label(RichText::new("直连 Mac（局域网 / IP）").strong().size(16.0));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.manual_address)
                                .desired_width(280.0)
                                .hint_text("例如 192.168.1.20 或 192.168.1.20:5988"),
                        );
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if ui.button(RichText::new("连接").strong()).clicked() || enter {
                            let addr = self.manual_address.trim().to_owned();
                            if !addr.is_empty() {
                                let pinned_key = self.config.pinned_key_for(&addr);
                                self.start_connect(ConnectTarget::Direct { address: addr, pinned_key }, viewport);
                            }
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("提示：首次连接前，请先在被控 Mac 顶部菜单栏打开 Pinnace Host → 添加设备/配对。")
                            .small()
                            .color(Color32::GRAY),
                    );
                });

                ui.add_space(10.0);

                // 2. LAN Auto-Discovery
                egui::Frame::group(ui.style()).inner_margin(12.0).show(ui, |ui| {
                    ui.label(RichText::new("局域网自动发现的 Mac").strong().size(16.0));
                    ui.add_space(6.0);
                    let discovered = self.discovery.list();
                    if discovered.is_empty() {
                        ui.label(RichText::new("正在搜索同一局域网下的 Pinnace Host…").color(Color32::GRAY));
                    } else {
                        for host in discovered {
                            if let Some(addr) = host.preferred_address() {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&host.name).strong());
                                    ui.label(RichText::new(&addr).color(Color32::GRAY));
                                    if ui.button("连接").clicked() {
                                        let pinned_key = self.config.pinned_key_for(&addr);
                                        self.start_connect(
                                            ConnectTarget::Direct { address: addr, pinned_key },
                                            viewport,
                                        );
                                    }
                                });
                            }
                        }
                    }
                });

                ui.add_space(10.0);

                // 3. Saved Hosts
                if !self.config.saved_hosts.is_empty() {
                    egui::Frame::group(ui.style()).inner_margin(12.0).show(ui, |ui| {
                        ui.label(RichText::new("已保存的 Mac").strong().size(16.0));
                        ui.add_space(6.0);
                        let hosts = self.config.saved_hosts.clone();
                        let mut to_remove: Option<String> = None;
                        for host in hosts {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&host.name).strong());
                                ui.label(RichText::new(&host.address).color(Color32::GRAY));
                                if host.host_key.is_some() {
                                    ui.label(RichText::new("已配对").color(Color32::from_rgb(80, 180, 120)).small());
                                }
                                if ui.button("连接").clicked() {
                                    self.start_connect(
                                        ConnectTarget::Direct {
                                            address: host.address.clone(),
                                            pinned_key: host.host_key.clone(),
                                        },
                                        viewport,
                                    );
                                }
                                if ui.small_button("删除").clicked() {
                                    to_remove = Some(host.id.clone());
                                }
                            });
                        }
                        if let Some(id) = to_remove {
                            self.config.remove_host(&id);
                            self.save_config();
                        }
                    });
                    ui.add_space(10.0);
                }

                // 4. Built-in Tailscale / Headscale Remote Access
                egui::CollapsingHeader::new(RichText::new("远程连接（内置 Tailscale / Headscale，无需系统 VPN）").strong())
                    .default_open(self.tailnet_status.connected || self.tailscale_login_url.is_some())
                    .show(ui, |ui| {
                        if let Some(err) = &self.tailnet_error {
                            ui.label(RichText::new(err).color(Color32::from_rgb(220, 70, 70)));
                        }
                        if self.tailnet_status.connected {
                            ui.horizontal(|ui| {
                                ui.label(format!(
                                    "已登录：{}  |  本机虚拟 IP：{}",
                                    self.tailnet_status.account, self.tailnet_status.ipv4
                                ));
                                if ui.button("退出登录").clicked() {
                                    self.config.tailnet_state = None;
                                    self.save_config();
                                    self.session.send(SessionCommand::TailnetLogout);
                                }
                            });
                            ui.add_space(6.0);
                            if self.tailnet_peers.is_empty() {
                                ui.label(RichText::new("未发现在线 Mac 节点").color(Color32::GRAY));
                            } else {
                                let peers = self.tailnet_peers.clone();
                                for peer in peers {
                                    ui.horizontal(|ui| {
                                        let badge = if peer.online { "在线" } else { "离线" };
                                        let color = if peer.online {
                                            Color32::from_rgb(80, 180, 120)
                                        } else {
                                            Color32::GRAY
                                        };
                                        ui.label(RichText::new(badge).color(color).small());
                                        ui.label(RichText::new(&peer.name).strong());
                                        ui.label(RichText::new(format!("{} ({})", peer.ip, peer.os)).color(Color32::GRAY));
                                        if ui.button("远程连接").clicked()
                                            && let Ok(ip) = peer.ip.parse()
                                        {
                                            let addr = format!("{ip}:5988");
                                            let pinned_key = self.config.pinned_key_for(&addr);
                                            self.start_connect(
                                                ConnectTarget::Tailnet {
                                                    ip,
                                                    name: peer.name.clone(),
                                                    pinned_key,
                                                },
                                                viewport,
                                            );
                                        }
                                    });
                                }
                            }
                        } else {
                            ui.horizontal(|ui| {
                                ui.label("自定义服务器（可选，留空用官方 Tailscale）：");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.tailscale_control_url)
                                        .desired_width(220.0)
                                        .hint_text("https://headscale.example.com"),
                                );
                                if ui.button("登录 Tailscale").clicked() {
                                    let url = self.tailscale_control_url.trim();
                                    self.session.send(SessionCommand::TailnetStartLogin {
                                        control_url: (!url.is_empty()).then(|| url.to_owned()),
                                    });
                                }
                            });
                            if let Some(login_url) = &self.tailscale_login_url {
                                ui.add_space(6.0);
                                ui.label("请在浏览器中打开以下链接完成授权登录：");
                                ui.horizontal(|ui| {
                                    ui.hyperlink_to(login_url, login_url);
                                    if ui.small_button("复制链接").clicked() {
                                        ctx.copy_text(login_url.clone());
                                    }
                                });
                            }
                        }
                    });

                ui.add_space(10.0);

                // 5. Preferences
                egui::Frame::group(ui.style()).inner_margin(12.0).show(ui, |ui| {
                    ui.label(RichText::new("控制与画质设置").strong().size(16.0));
                    ui.add_space(6.0);
                    let mut changed = false;
                    changed |= ui
                        .checkbox(&mut self.config.prefs.swap_ctrl_cmd, "将 Ctrl 映射为 Mac 的 ⌘ Command（Windows 强烈推荐开启）")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.config.prefs.audio_enabled, "同步播放 Mac 系统声音")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.config.prefs.full_chroma, "4:4:4 全色度高清文字（需要显卡支持，否则自动软解）")
                        .changed();
                    ui.horizontal(|ui| {
                        ui.label("最大码率 (Mbps)：");
                        changed |= ui
                            .add(egui::Slider::new(&mut self.config.prefs.max_bitrate_mbps, 5..=80))
                            .changed();
                    });
                    if changed {
                        self.save_config();
                    }
                });
            });
        });
    }

    fn render_connecting(&mut self, ctx: &egui::Context, label: &str) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    ui.add_space(12.0);
                    ui.heading(format!("正在连接 {label} …"));
                    ui.add_space(12.0);
                    if ui.button("取消连接").clicked() {
                        self.session.send(SessionCommand::Disconnect);
                    }
                });
            });
        });
    }

    fn render_session(&mut self, ctx: &egui::Context) {
        // Top compact toolbar
        if self.toolbar_visible {
            egui::TopBottomPanel::top("session_toolbar").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.stats.host_name).strong());
                    ui.separator();
                    let rtt = self
                        .stats
                        .rtt_ms
                        .map(|ms| format!("{ms}ms"))
                        .unwrap_or_else(|| "-".into());
                    let dec = if self.stats.hw_decode { "硬解" } else { "软解" };
                    ui.label(
                        RichText::new(format!(
                            "{}·{} | {}x{} | {:.0} fps | {} kbps | RTT {} | {}",
                            self.stats.carrier,
                            self.stats.path_kind,
                            self.stats.width,
                            self.stats.height,
                            self.stats.fps,
                            self.stats.bitrate_kbps,
                            rtt,
                            dec
                        ))
                        .small()
                        .color(Color32::GRAY),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(RichText::new("断开").color(Color32::from_rgb(230, 80, 80))).clicked() {
                            self.session.send(SessionCommand::Disconnect);
                        }
                        if ui.button("隐藏顶栏").clicked() {
                            self.toolbar_visible = false;
                        }
                        if ui.button("解锁 Mac").clicked() {
                            self.modal = ModalState::Unlock {
                                title: "输入 Mac 登录密码以远程解锁".into(),
                                target: UnlockTarget::Screen,
                                input: String::new(),
                                error: None,
                            };
                        }
                        if ui.button("刷新画面").clicked() {
                            self.session.send(SessionCommand::RequestKeyframe);
                        }
                        if ui
                            .checkbox(&mut self.config.prefs.swap_ctrl_cmd, "Ctrl↔⌘")
                            .changed()
                        {
                            self.save_config();
                        }
                        if ui
                            .checkbox(&mut self.config.prefs.audio_enabled, "声音")
                            .changed()
                        {
                            self.save_config();
                            self.session.send(SessionCommand::SetAudio(self.config.prefs.audio_enabled));
                        }
                    });
                });
            });
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(Color32::BLACK))
            .show(ctx, |ui| {
                let avail = ui.available_size();
                let new_w = (avail.x.max(320.0) as u32) & !1;
                let new_h = (avail.y.max(240.0) as u32) & !1;
                if (new_w, new_h) != self.last_canvas_size
                    && self.pending_resize.map(|(s, _)| s) != Some((new_w, new_h))
                {
                    self.pending_resize = Some(((new_w, new_h), Instant::now()));
                }

                let (rect, response) = ui.allocate_exact_size(avail, Sense::click_and_drag());

                if let Some(tex) = &self.texture {
                    let tex_size = tex.size_vec2();
                    let scale = (rect.width() / tex_size.x).min(rect.height() / tex_size.y);
                    let draw_size = Vec2::new(tex_size.x * scale, tex_size.y * scale);
                    let draw_rect = egui::Rect::from_center_size(rect.center(), draw_size);

                    ui.painter().image(
                        tex.id(),
                        draw_rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );

                    // Forward mouse & keyboard only when no modal dialog is open
                    if matches!(self.modal, ModalState::None) {
                        self.handle_remote_input(ctx, &response, draw_rect);
                    }
                } else {
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "正在等待 Mac 视频画面…",
                        FontId::proportional(18.0),
                        Color32::LIGHT_GRAY,
                    );
                }

                if !self.toolbar_visible {
                    let btn_rect = egui::Rect::from_min_size(rect.right_top() + Vec2::new(-86.0, 8.0), Vec2::new(78.0, 24.0));
                    ui.put(btn_rect, egui::Button::new("显示顶栏")).clicked().then(|| {
                        self.toolbar_visible = true;
                    });
                }
            });
    }

    fn handle_remote_input(&mut self, ctx: &egui::Context, response: &egui::Response, draw_rect: egui::Rect) {
        let norm_pos = |pos: egui::Pos2| -> (f64, f64) {
            let x = ((pos.x - draw_rect.min.x) / draw_rect.width().max(1.0)).clamp(0.0, 1.0) as f64;
            let y = ((pos.y - draw_rect.min.y) / draw_rect.height().max(1.0)).clamp(0.0, 1.0) as f64;
            (x, y)
        };

        let key_opts = KeyMapOptions {
            swap_ctrl_cmd: self.config.prefs.swap_ctrl_cmd,
            swap_alt_option: self.config.prefs.swap_alt_option,
        };

        ctx.input(|input| {
            // 1. Pointer position & buttons
            let mut buttons: u8 = 0;
            if input.pointer.button_down(PointerButton::Primary) {
                buttons |= 1;
            }
            if input.pointer.button_down(PointerButton::Secondary) {
                buttons |= 2;
            }
            if input.pointer.button_down(PointerButton::Middle) {
                buttons |= 4;
            }

            if let Some(pos) = input.pointer.hover_pos().or_else(|| input.pointer.interact_pos())
                && (draw_rect.contains(pos) || buttons != 0 || buttons != self.last_buttons)
            {
                let (x, y) = norm_pos(pos);
                let moved = input.pointer.delta().length_sq() > 0.0;
                if moved || buttons != self.last_buttons || response.clicked() {
                    self.last_buttons = buttons;
                    self.session.send(SessionCommand::Input(InputEvent::Pointer { x, y, buttons }));
                }
            }

            // 2. Scroll wheel / trackpad
            let scroll = input.smooth_scroll_delta;
            if scroll.length_sq() > 0.01
                && let Some(pos) = input.pointer.hover_pos()
                && draw_rect.contains(pos)
            {
                let (x, y) = norm_pos(pos);
                for ev in make_scroll_events(x, y, scroll.x as f64, scroll.y as f64) {
                    self.session.send(SessionCommand::Input(ev));
                }
            }

            // 3. Modifiers
            for (keysym, down) in self.mod_state.sync(input.modifiers, key_opts) {
                self.session.send(SessionCommand::Input(InputEvent::Key { keysym, down }));
            }

            // 4. Key events & CJK/Unicode IME text
            for ev in &input.events {
                match ev {
                    Event::Key { key, pressed, modifiers, .. } => {
                        if let Some(keysym) = egui_key_to_x11_keysym(*key, modifiers.shift) {
                            self.session.send(SessionCommand::Input(InputEvent::Key {
                                keysym,
                                down: *pressed,
                            }));
                        }
                    }
                    Event::Text(text) => {
                        // Send non-ASCII text (Chinese/Japanese/emoji IME commits) directly via ControlRequest::Text
                        if text.chars().any(|c| !c.is_ascii()) {
                            self.session.send(SessionCommand::Text(text.clone()));
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        let mut submit_pin: Option<String> = None;
        let mut submit_pwd: Option<String> = None;
        let mut submit_unlock: Option<(String, UnlockTarget)> = None;
        let mut cancel_connect = false;
        let mut close_unlock = false;

        match &mut self.modal {
            ModalState::None => {}
            ModalState::Pin { host_hint, input, error } => {
                egui::Window::new("输入 6 位配对码")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .show(ctx, |ui| {
                        ui.label(format!("正在与 {host_hint} 配对"));
                        ui.label(
                            RichText::new("请在目标 Mac 屏幕上的 Pinnace Host 配对窗口中查看 6 位数字：")
                                .color(Color32::GRAY),
                        );
                        ui.add_space(8.0);
                        let resp = ui.add(
                            egui::TextEdit::singleline(input)
                                .desired_width(220.0)
                                .hint_text("6 位数字配对码"),
                        );
                        resp.request_focus();
                        if let Some(err) = error {
                            ui.label(RichText::new(err.as_str()).color(Color32::from_rgb(220, 70, 70)));
                        }
                        ui.add_space(8.0);
                        let enter = ui.input(|i| i.key_pressed(Key::Enter));
                        ui.horizontal(|ui| {
                            if ui.button("确认配对").clicked() || enter {
                                submit_pin = Some(input.clone());
                            }
                            if ui.button("取消").clicked() {
                                cancel_connect = true;
                            }
                        });
                    });
            }
            ModalState::Password { user_name, computer_name, input, error } => {
                egui::Window::new("输入 Mac 登录密码")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .show(ctx, |ui| {
                        ui.label(format!("验证 {computer_name}（用户：{user_name}）"));
                        ui.add_space(8.0);
                        let resp = ui.add(
                            egui::TextEdit::singleline(input)
                                .password(true)
                                .desired_width(240.0)
                                .hint_text("Mac 登录密码"),
                        );
                        resp.request_focus();
                        if let Some(err) = error {
                            ui.label(RichText::new(err.as_str()).color(Color32::from_rgb(220, 70, 70)));
                        }
                        ui.add_space(8.0);
                        let enter = ui.input(|i| i.key_pressed(Key::Enter));
                        ui.horizontal(|ui| {
                            if ui.button("登录并连接").clicked() || enter {
                                submit_pwd = Some(input.clone());
                            }
                            if ui.button("取消").clicked() {
                                cancel_connect = true;
                            }
                        });
                    });
            }
            ModalState::Unlock { title, target, input, error } => {
                egui::Window::new("远程解锁 / 密码认证")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .show(ctx, |ui| {
                        ui.label(title.as_str());
                        ui.add_space(8.0);
                        let resp = ui.add(
                            egui::TextEdit::singleline(input)
                                .password(true)
                                .desired_width(240.0)
                                .hint_text("Mac 登录密码"),
                        );
                        resp.request_focus();
                        if let Some(err) = error {
                            ui.label(RichText::new(err.as_str()).color(Color32::from_rgb(220, 70, 70)));
                        }
                        ui.add_space(8.0);
                        let enter = ui.input(|i| i.key_pressed(Key::Enter));
                        ui.horizontal(|ui| {
                            if ui.button("确认").clicked() || enter {
                                submit_unlock = Some((input.clone(), *target));
                            }
                            if ui.button("关闭").clicked() {
                                close_unlock = true;
                            }
                        });
                    });
            }
        }

        if let Some(pin) = submit_pin {
            self.session.send(SessionCommand::SubmitPin(pin));
        }
        if let Some(pwd) = submit_pwd {
            self.session.send(SessionCommand::SubmitPassword(pwd));
        }
        if let Some((pwd, target)) = submit_unlock {
            self.session.send(SessionCommand::SubmitUnlock { password: pwd, target });
        }
        if cancel_connect {
            self.session.send(SessionCommand::Disconnect);
            self.modal = ModalState::None;
        }
        if close_unlock {
            self.modal = ModalState::None;
        }
    }
}

impl eframe::App for PinnaceApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.process_events(ctx);

        match &self.view {
            ViewState::Home => self.render_home(ctx),
            ViewState::Connecting(label) => {
                let label = label.clone();
                self.render_connecting(ctx, &label);
            }
            ViewState::Session => self.render_session(ctx),
        }

        self.render_modals(ctx);
    }

    fn on_exit(&mut self) {
        self.session.send(SessionCommand::Disconnect);
    }
}
