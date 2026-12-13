use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use pinnace_core::identity::Identity;
use pinnace_core::tailnet::{LoginSession, TailnetNode, TailnetPeer, TailnetStatus, generate_machine_key};
use pinnace_core::tls::{self, AcceptedKeys};
use pinnace_core::transport::{Carrier, Connection, PORT, PathKind, Paths};
use pinnace_core::wire::{Channel, Frame};
use pinnace_ffi::codec::{
    AudioCodec, AuthenticationFailure, ClientInfo, CodeRejection, ControlRequest, ControlResponse, DeviceKind,
    DisplaySize, InputEvent, Integer, PasskeyRole, ReceiverReport, ScrollGesturePhase, SessionOptions, SessionRole,
    UnlockFailure, UnlockTarget, VideoCodec, decode_response, device_name, passkey_bit, passkey_commitment,
    passkey_opens, ROUNDS, NONCE_LEN,
};
use rand::RngCore;
use tokio::sync::mpsc;

use crate::config::UserPrefs;
use crate::media::{AudioDecoder, AudioPlayer, DecodedFrame, VideoDecoder, parse_video_packet};

#[derive(Debug, Clone)]
pub enum ConnectTarget {
    Direct { address: String, pinned_key: Option<String> },
    Tailnet { ip: IpAddr, name: String, pinned_key: Option<String> },
}

#[derive(Debug, Clone)]
pub enum SessionCommand {
    Connect {
        target: ConnectTarget,
        viewport: (u32, u32),
        prefs: UserPrefs,
    },
    SubmitPin(String),
    SubmitPassword(String),
    SubmitUnlock {
        password: String,
        target: UnlockTarget,
    },
    Input(InputEvent),
    Text(String),
    Resize(u32, u32),
    SetAudio(bool),
    RequestKeyframe,
    Disconnect,
    // Built-in Tailnet commands
    TailnetResume(String),
    TailnetStartLogin {
        control_url: Option<String>,
    },
    TailnetLogout,
}

#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub host_name: String,
    pub carrier: String,
    pub path_kind: String,
    pub width: u32,
    pub height: u32,
    pub fps: f32,
    pub bitrate_kbps: u32,
    pub rtt_ms: Option<u32>,
    pub hw_decode: bool,
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    Connecting(String),
    AwaitingPin { host_hint: String },
    PinError(String),
    AwaitingPassword { user_name: String, computer_name: String },
    PasswordError(String),
    SessionActive {
        host_name: String,
        host_key: String,
        address: String,
        stats: SessionStats,
    },
    StatsUpdated(SessionStats),
    ScreenLocked { user_name: Option<String> },
    AuthPrompt(Option<String>),
    UnlockError(String),
    Disconnected(Option<String>),
    // Tailnet events
    TailnetLoginUrl(String),
    TailnetLoggedIn { state_json: String },
    TailnetStateUpdated { status: TailnetStatus, peers: Vec<TailnetPeer> },
    TailnetError(String),
}

pub struct SessionHandle {
    pub cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    pub ev_rx: Arc<Mutex<mpsc::UnboundedReceiver<UiEvent>>>,
    pub latest_frame: Arc<Mutex<Option<DecodedFrame>>>,
}

impl SessionHandle {
    pub fn spawn(identity: Identity, repaint_ctx: egui::Context) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let latest_frame = Arc::new(Mutex::new(None));
        let frame_slot = Arc::clone(&latest_frame);

        std::thread::Builder::new()
            .name("pinnace-session".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                rt.block_on(run_actor(identity, cmd_rx, ev_tx, frame_slot, repaint_ctx));
            })
            .expect("spawn session thread");

        Self {
            cmd_tx,
            ev_rx: Arc::new(Mutex::new(ev_rx)),
            latest_frame,
        }
    }

    pub fn send(&self, cmd: SessionCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn drain_events(&self) -> Vec<UiEvent> {
        let mut out = Vec::new();
        if let Ok(mut rx) = self.ev_rx.lock() {
            while let Ok(ev) = rx.try_recv() {
                out.push(ev);
            }
        }
        out
    }

    pub fn take_latest_frame(&self) -> Option<DecodedFrame> {
        self.latest_frame.lock().ok().and_then(|mut slot| slot.take())
    }
}

fn local_client_info() -> ClientInfo {
    let raw_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| {
            if cfg!(target_os = "macos") {
                "Mac 客户端".to_owned()
            } else if cfg!(target_os = "windows") {
                "Windows 客户端".to_owned()
            } else {
                "PC 客户端".to_owned()
            }
        });
    let kind = if cfg!(target_os = "macos") {
        DeviceKind::Mac
    } else {
        DeviceKind::Pc
    };
    ClientInfo { name: device_name(raw_name), kind }
}

fn format_carrier(c: Carrier) -> String {
    match c {
        Carrier::Quic => "QUIC".into(),
        Carrier::Stream => "TCP".into(),
    }
}

fn format_path_kind(p: PathKind) -> String {
    match p {
        PathKind::Direct => "直连".into(),
        PathKind::Lan => "局域网".into(),
        PathKind::Punched => "P2P打洞".into(),
        PathKind::PeerRelay => "节点中继".into(),
        PathKind::Relayed => "中继".into(),
        PathKind::Unknown => "未知".into(),
    }
}

fn resolve_socket_addr(input: &str) -> Result<SocketAddr> {
    let trimmed = input.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, PORT));
    }
    let with_port = if trimmed.contains(':') && !trimmed.starts_with('[') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}:{PORT}")
    };
    let mut addrs = with_port
        .to_socket_addrs()
        .with_context(|| format!("无法解析地址: {trimmed}"))?;
    // Prefer IPv4 when resolving hostnames
    let all: Vec<SocketAddr> = addrs.by_ref().collect();
    all.iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| all.first().copied())
        .ok_or_else(|| anyhow!("未找到可用网络地址: {trimmed}"))
}

async fn run_actor(
    identity: Identity,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
    ev_tx: mpsc::UnboundedSender<UiEvent>,
    frame_slot: Arc<Mutex<Option<DecodedFrame>>>,
    repaint_ctx: egui::Context,
) {
    let mut tailnet_node: Option<Arc<TailnetNode>> = None;
    let mut tailnet_poll = tokio::time::interval(Duration::from_secs(3));

    loop {
        tokio::select! {
            _ = tailnet_poll.tick() => {
                if let Some(node) = &tailnet_node {
                    let _ = ev_tx.send(UiEvent::TailnetStateUpdated {
                        status: node.status(),
                        peers: node.peers(),
                    });
                    repaint_ctx.request_repaint();
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    SessionCommand::TailnetResume(state_json) => {
                        match TailnetNode::resume(&state_json).await {
                            Ok(node) => {
                                let status = node.status();
                                let peers = node.peers();
                                tailnet_node = Some(node);
                                let _ = ev_tx.send(UiEvent::TailnetStateUpdated { status, peers });
                                repaint_ctx.request_repaint();
                            }
                            Err(e) => {
                                let _ = ev_tx.send(UiEvent::TailnetError(format!("恢复 Tailscale 失败: {e}")));
                                repaint_ctx.request_repaint();
                            }
                        }
                    }
                    SessionCommand::TailnetStartLogin { control_url } => {
                        let ev_tx_clone = ev_tx.clone();
                        let ctx_clone = repaint_ctx.clone();
                        let hostname = format!("{}-pinnace-client", local_client_info().name.replace(' ', "-"));
                        let machine_key = generate_machine_key();
                        tokio::spawn(async move {
                            match LoginSession::start(control_url.as_deref(), &hostname, &machine_key).await {
                                Ok(login) => {
                                    let url = login.auth_url().to_owned();
                                    if !url.is_empty() {
                                        let _ = ev_tx_clone.send(UiEvent::TailnetLoginUrl(url));
                                        ctx_clone.request_repaint();
                                    }
                                    match login.wait_authorized().await {
                                        Ok(state_json) => {
                                            let _ = ev_tx_clone.send(UiEvent::TailnetLoggedIn { state_json });
                                        }
                                        Err(e) => {
                                            let _ = ev_tx_clone.send(UiEvent::TailnetError(format!("Tailscale 登录失败: {e}")));
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = ev_tx_clone.send(UiEvent::TailnetError(format!("无法发起 Tailscale 登录: {e}")));
                                }
                            }
                            ctx_clone.request_repaint();
                        });
                    }
                    SessionCommand::TailnetLogout => {
                        if let Some(node) = tailnet_node.take() {
                            node.logout().await;
                        }
                        let _ = ev_tx.send(UiEvent::TailnetStateUpdated {
                            status: TailnetStatus::default(),
                            peers: Vec::new(),
                        });
                        repaint_ctx.request_repaint();
                    }
                    SessionCommand::Connect { target, viewport, prefs } => {
                        let result = run_connection(
                            &identity,
                            tailnet_node.as_ref(),
                            target,
                            viewport,
                            prefs,
                            &mut cmd_rx,
                            &ev_tx,
                            &frame_slot,
                            &repaint_ctx,
                        ).await;
                        let reason = result.err().map(|e| e.to_string());
                        let _ = ev_tx.send(UiEvent::Disconnected(reason));
                        repaint_ctx.request_repaint();
                    }
                    _ => {}
                }
            }
            else => break,
        }
    }
}

struct PasskeyState {
    code: String,
    round: u8,
    current_nonce: Vec<u8>,
    host_commitment: Option<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
async fn run_connection(
    identity: &Identity,
    tailnet_node: Option<&Arc<TailnetNode>>,
    target: ConnectTarget,
    viewport: (u32, u32),
    prefs: UserPrefs,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    ev_tx: &mpsc::UnboundedSender<UiEvent>,
    frame_slot: &Arc<Mutex<Option<DecodedFrame>>>,
    repaint_ctx: &egui::Context,
) -> Result<()> {
    let (display_target, pinned_key) = match &target {
        ConnectTarget::Direct { address, pinned_key } => (address.clone(), pinned_key.clone()),
        ConnectTarget::Tailnet { ip, name, pinned_key } => (format!("{name} ({ip})"), pinned_key.clone()),
    };
    let _ = ev_tx.send(UiEvent::Connecting(display_target.clone()));
    repaint_ctx.request_repaint();

    let accepted = match &pinned_key {
        Some(key) => AcceptedKeys::only([key.clone()]),
        None => AcceptedKeys::Any,
    };
    let tls_cfg = tls::client_config(identity, accepted).context("构建 TLS 配置失败")?;
    let paths = Paths::new(tls_cfg).context("初始化传输端点失败")?;

    let saved_address = match &target {
        ConnectTarget::Direct { address, .. } => {
            let sock = resolve_socket_addr(address)?;
            paths.add_address(sock, address.clone()).await.context("添加目标地址失败")?;
            sock.to_string()
        }
        ConnectTarget::Tailnet { ip, name, .. } => {
            let node = tailnet_node.ok_or_else(|| anyhow!("请先登录 Tailscale"))?;
            let ok = node.join(&paths, pinned_key.as_deref(), Some(*ip), name).await;
            if !ok {
                bail!("未能通过 Tailscale 连接到 {name} ({ip})，请确认目标 Mac 已开启 PinnaceHost 并在线");
            }
            format!("{ip}:{PORT}")
        }
    };

    let mut conn: Connection = tokio::time::timeout(Duration::from_secs(12), paths.connect())
        .await
        .map_err(|_| anyhow!("连接超时，请检查目标 IP/端口或防火墙"))?
        .map_err(|e| anyhow!("连接失败: {e}"))?;

    let peer_key = conn.peer_key().to_owned();
    let own_key = identity.key().to_owned();
    let client_info = local_client_info();
    let mut passkey: Option<PasskeyState> = None;
    let mut host_name = display_target.clone();
    let mut in_session = false;

    let mut video_dec = VideoDecoder::new(true)?;
    let hw_decode = video_dec.is_hw();
    let mut audio_dec = AudioDecoder::new().ok();
    let audio_player = AudioPlayer::new();
    let mut audio_enabled = prefs.audio_enabled;

    let mut clipboard = arboard::Clipboard::new().ok();
    let mut last_clipboard_text: String = clipboard
        .as_mut()
        .and_then(|c| c.get_text().ok())
        .unwrap_or_default();

    // Telemetry & reporting (every 250ms in session)
    let mut report_tick = tokio::time::interval(Duration::from_millis(250));
    let mut clip_tick = tokio::time::interval(Duration::from_millis(450));
    let mut interval_bytes: u64 = 0;
    let mut last_report_at = Instant::now();
    let mut last_stats_at = Instant::now();
    let mut fps_frames: u32 = 0;
    let mut min_one_way_us: Option<i64> = None;
    let mut interval_min_one_way_us: Option<i64> = None;
    let mut max_frame_capacity_bps: u64 = 0;
    let mut last_keyframe_req = Instant::now() - Duration::from_secs(10);
    let mut current_size = viewport;

    let mut stats = SessionStats {
        host_name: host_name.clone(),
        carrier: format_carrier(conn.carrier()),
        path_kind: format_path_kind(conn.path_kind()),
        width: viewport.0,
        height: viewport.1,
        fps: 0.0,
        bitrate_kbps: 0,
        rtt_ms: conn.rtt().map(|d| d.as_millis() as u32),
        hw_decode,
    };

    loop {
        tokio::select! {
            _ = report_tick.tick(), if in_session => {
                let elapsed_ms = last_report_at.elapsed().as_millis().max(1) as u32;
                let queue_delay_ms = match (min_one_way_us, interval_min_one_way_us) {
                    (Some(base), Some(cur)) => ((cur - base).max(0) / 1000) as u32,
                    _ => 0,
                };
                let report = ReceiverReport {
                    bytes: Integer(interval_bytes as i64),
                    milliseconds: Integer(elapsed_ms as i64),
                    queue_delay: Integer(queue_delay_ms as i64),
                    capacity: (max_frame_capacity_bps > 0).then_some(Integer(max_frame_capacity_bps as i64)),
                };
                let _ = send_frame(&conn, Channel::Report, report.encode()).await;

                if last_stats_at.elapsed() >= Duration::from_secs(1) {
                    let secs = last_stats_at.elapsed().as_secs_f32().max(0.1);
                    stats.fps = fps_frames as f32 / secs;
                    stats.bitrate_kbps = ((interval_bytes * 8) as f32 / (elapsed_ms as f32)) as u32;
                    stats.carrier = format_carrier(conn.carrier());
                    stats.path_kind = format_path_kind(conn.path_kind());
                    stats.rtt_ms = conn.rtt().map(|d| d.as_millis() as u32);
                    let _ = ev_tx.send(UiEvent::StatsUpdated(stats.clone()));
                    repaint_ctx.request_repaint();
                    fps_frames = 0;
                    last_stats_at = Instant::now();
                }

                interval_bytes = 0;
                interval_min_one_way_us = None;
                max_frame_capacity_bps = 0;
                last_report_at = Instant::now();
            }

            _ = clip_tick.tick(), if in_session => {
                if let Some(cb) = clipboard.as_mut()
                    && let Ok(text) = cb.get_text()
                    && text != last_clipboard_text
                    && !text.is_empty()
                    && text.len() <= 128 * 1024
                {
                    last_clipboard_text = text.clone();
                    let req = ControlRequest::SetPasteboard { text };
                    let _ = send_frame(&conn, Channel::Control, req.encode()).await;
                }
            }

            recv = conn.recv_timed() => {
                let (frame, arrival_dur) = match recv {
                    Ok(item) => item,
                    Err(e) => {
                        return Err(anyhow!("连接中断: {e}"));
                    }
                };
                match frame.channel {
                    Channel::Control => {
                        let Some(resp) = decode_response(frame.payload.to_vec()) else {
                            bail!("收到无法解析的控制消息");
                        };
                        match resp {
                            ControlResponse::Hello { host } => {
                                host_name = host.computer_name.clone();
                                stats.host_name = host_name.clone();
                                if let Some(user) = host.locked {
                                    let _ = ev_tx.send(UiEvent::ScreenLocked { user_name: Some(user.name) });
                                }
                                let options = SessionOptions {
                                    display: DisplaySize {
                                        width: Integer(current_size.0.max(640) as i64),
                                        height: Integer(current_size.1.max(480) as i64),
                                    },
                                    max_bitrate: Integer((prefs.max_bitrate_mbps.clamp(2, 100) as i64) * 1_000_000),
                                    full_chroma: prefs.full_chroma,
                                    hdr: false,
                                    max_fps: Some(Integer(prefs.max_fps.clamp(15, 120) as i64)),
                                    fits_content: false,
                                    video_codecs: vec![VideoCodec::Hevc],
                                    audio_codecs: vec![AudioCodec::AacEld],
                                    audio: audio_enabled,
                                    frame_spread: Integer(1),
                                };
                                let req = ControlRequest::BeginSession {
                                    options,
                                    role: SessionRole::Control,
                                };
                                send_frame(&conn, Channel::Control, req.encode()).await?;
                            }
                            ControlResponse::PairingRequired {} => {
                                let req = ControlRequest::RequestCode { client: client_info.clone() };
                                send_frame(&conn, Channel::Control, req.encode()).await?;
                            }
                            ControlResponse::EnterCode {} => {
                                let _ = ev_tx.send(UiEvent::AwaitingPin { host_hint: host_name.clone() });
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::PasskeyCommit { round, commitment } => {
                                if let Some(pk) = passkey.as_mut()
                                    && round.0 == pk.round as i64
                                {
                                    pk.host_commitment = Some(commitment);
                                    let req = ControlRequest::PasskeyReveal {
                                        round,
                                        nonce: pk.current_nonce.clone(),
                                    };
                                    send_frame(&conn, Channel::Control, req.encode()).await?;
                                }
                            }
                            ControlResponse::PasskeyReveal { round, nonce } => {
                                if let Some(pk) = passkey.as_mut()
                                    && round.0 == pk.round as i64
                                {
                                    let bit = passkey_bit(pk.round, pk.code.clone()).unwrap_or(0);
                                    let valid = pk.host_commitment.take().is_some_and(|c| {
                                        passkey_opens(
                                            c,
                                            PasskeyRole::Host,
                                            own_key.clone(),
                                            peer_key.clone(),
                                            pk.round,
                                            nonce,
                                            bit,
                                        )
                                    });
                                    if !valid {
                                        passkey = None;
                                        let _ = ev_tx.send(UiEvent::PinError("主机校验失败，请重新输入配对码".into()));
                                        repaint_ctx.request_repaint();
                                        continue;
                                    }
                                    pk.round += 1;
                                    if pk.round < ROUNDS {
                                        send_passkey_commit(&conn, pk, &own_key, &peer_key).await?;
                                    } else {
                                        // All 20 rounds verified; host will now send PasswordRequired
                                        passkey = None;
                                    }
                                }
                            }
                            ControlResponse::CodeRejected { reason } => {
                                passkey = None;
                                let msg = match reason {
                                    CodeRejection::Wrong => "配对码错误或已刷新，请查看 Mac 上最新 6 位数字重新输入",
                                    CodeRejection::TooSoon => "提交太快，请稍等 1 秒后重试",
                                };
                                let _ = ev_tx.send(UiEvent::PinError(msg.into()));
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::PasswordRequired { user } => {
                                host_name = user.computer_name.clone();
                                let _ = ev_tx.send(UiEvent::AwaitingPassword {
                                    user_name: user.name,
                                    computer_name: user.computer_name,
                                });
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::PasswordRejected {} => {
                                let _ = ev_tx.send(UiEvent::PasswordError("Mac 登录密码错误，请重试（注意连续错 3 次会被锁定）".into()));
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::AuthenticationFailed { reason } => {
                                let msg = match reason {
                                    AuthenticationFailure::PairingClosed => {
                                        "目标 Mac 未开启配对窗口：请在被控 Mac 顶部菜单栏点击 Pinnace Host → 添加设备/配对，然后再点连接"
                                    }
                                    AuthenticationFailure::WrongPassword => "Mac 登录密码错误，连接已关闭",
                                    AuthenticationFailure::CodesUsedUp => "配对码错误次数过多，请在 Mac 上重新打开配对窗口",
                                    AuthenticationFailure::PasswordLocked => "密码错误次数过多已锁定，请重启 Mac 上的 Pinnace Host 后再试",
                                    AuthenticationFailure::PasswordBusy => "目标 Mac 正在验证其他设备，请稍后再试",
                                    AuthenticationFailure::Denied => "配对已被拒绝或超时",
                                };
                                bail!("{msg}");
                            }
                            ControlResponse::SessionReady { display, .. } => {
                                in_session = true;
                                conn.enter_session();
                                stats.width = display.width.0.max(0) as u32;
                                stats.height = display.height.0.max(0) as u32;
                                let _ = ev_tx.send(UiEvent::SessionActive {
                                    host_name: host_name.clone(),
                                    host_key: peer_key.clone(),
                                    address: saved_address.clone(),
                                    stats: stats.clone(),
                                });
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::SessionFailed { failure } => {
                                bail!("Mac 端启动远程桌面失败（请检查辅助功能与屏幕录制权限）: {failure:?}");
                            }
                            ControlResponse::Display(size) => {
                                stats.width = size.width.0.max(0) as u32;
                                stats.height = size.height.0.max(0) as u32;
                                let _ = ev_tx.send(UiEvent::StatsUpdated(stats.clone()));
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::Quality(q) => {
                                stats.width = q.size.width.0.max(0) as u32;
                                stats.height = q.size.height.0.max(0) as u32;
                            }
                            ControlResponse::ScreenLock { user } => {
                                let _ = ev_tx.send(UiEvent::ScreenLocked {
                                    user_name: user.map(|u| u.name),
                                });
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::AuthPrompt { text } => {
                                let _ = ev_tx.send(UiEvent::AuthPrompt(text));
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::UnlockFailed { reason } => {
                                let msg = match reason {
                                    UnlockFailure::WrongPassword => "解锁密码错误",
                                    UnlockFailure::TooManyAttempts => "尝试次数过多，请稍后再试",
                                    UnlockFailure::PromptGone => "系统认证弹窗已关闭",
                                };
                                let _ = ev_tx.send(UiEvent::UnlockError(msg.into()));
                                repaint_ctx.request_repaint();
                            }
                            ControlResponse::Pasteboard { text } => {
                                last_clipboard_text = text.clone();
                                if let Some(cb) = clipboard.as_mut() {
                                    let _ = cb.set_text(text);
                                }
                            }
                            _ => {}
                        }
                    }

                    Channel::Video => {
                        let pkt_len = frame.payload.len() as u64;
                        interval_bytes += pkt_len;
                        if arrival_dur.as_micros() > 0 && pkt_len > 4096 {
                            let bps = (pkt_len * 8 * 1_000_000) / (arrival_dur.as_micros() as u64);
                            if bps > max_frame_capacity_bps {
                                max_frame_capacity_bps = bps;
                            }
                        }

                        match parse_video_packet(&frame.payload) {
                            Ok(parsed) => {
                                // Track relative one-way delay for congestion reporting
                                let now_us = Instant::now().elapsed().as_micros() as i64;
                                let _ = now_us;
                                let local_us = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_micros() as i64)
                                    .unwrap_or(0);
                                let diff = local_us.saturating_sub(parsed.header.sent_at as i64);
                                min_one_way_us = Some(min_one_way_us.map_or(diff, |m| m.min(diff)));
                                interval_min_one_way_us = Some(interval_min_one_way_us.map_or(diff, |m| m.min(diff)));

                                match video_dec.decode(&parsed.annexb, parsed.header.sequence) {
                                    Ok(Some(decoded)) => {
                                        fps_frames += 1;
                                        if let Ok(mut slot) = frame_slot.lock() {
                                            *slot = Some(decoded);
                                        }
                                        repaint_ctx.request_repaint();
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        tracing::debug!("video decode error (seq {}): {e}", parsed.header.sequence);
                                        if last_keyframe_req.elapsed() >= Duration::from_secs(1) {
                                            last_keyframe_req = Instant::now();
                                            let _ = send_frame(&conn, Channel::Control, ControlRequest::RequestKeyframe {}.encode()).await;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!("malformed video packet: {e}");
                            }
                        }
                    }

                    Channel::Audio => {
                        if audio_enabled {
                            if frame.payload.is_empty() {
                                if let Some(dec) = audio_dec.as_mut() {
                                    dec.reset();
                                }
                                audio_player.clear();
                            } else if let Some(dec) = audio_dec.as_mut()
                                && let Ok(Some(pcm)) = dec.decode(&frame.payload)
                            {
                                audio_player.push(&pcm);
                            }
                        }
                    }

                    _ => {}
                }
            }

            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    SessionCommand::SubmitPin(pin) => {
                        let digits: String = pin.chars().filter(|c| c.is_ascii_digit()).collect();
                        if digits.len() != 6 {
                            let _ = ev_tx.send(UiEvent::PinError("请输入完整的 6 位数字配对码".into()));
                            repaint_ctx.request_repaint();
                            continue;
                        }
                        let mut pk = PasskeyState {
                            code: digits,
                            round: 0,
                            current_nonce: Vec::new(),
                            host_commitment: None,
                        };
                        send_passkey_commit(&conn, &mut pk, &own_key, &peer_key).await?;
                        passkey = Some(pk);
                    }
                    SessionCommand::SubmitPassword(password) => {
                        let req = ControlRequest::Authenticate {
                            password,
                            client: client_info.clone(),
                        };
                        send_frame(&conn, Channel::Control, req.encode()).await?;
                    }
                    SessionCommand::SubmitUnlock { password, target } => {
                        if in_session {
                            let req = ControlRequest::Unlock { password, target };
                            let _ = send_frame(&conn, Channel::Control, req.encode()).await;
                        }
                    }
                    SessionCommand::Input(ev) => {
                        if in_session {
                            let _ = send_frame(&conn, Channel::Input, ev.encode()).await;
                        }
                    }
                    SessionCommand::Text(text) => {
                        if in_session && !text.is_empty() {
                            let req = ControlRequest::Text(text);
                            let _ = send_frame(&conn, Channel::Control, req.encode()).await;
                        }
                    }
                    SessionCommand::Resize(w, h) => {
                        current_size = (w.max(640), h.max(480));
                        if in_session {
                            let req = ControlRequest::ResizeDisplay(DisplaySize {
                                width: Integer(current_size.0 as i64),
                                height: Integer(current_size.1 as i64),
                            });
                            let _ = send_frame(&conn, Channel::Control, req.encode()).await;
                        }
                    }
                    SessionCommand::SetAudio(on) => {
                        audio_enabled = on;
                        if !on {
                            audio_player.clear();
                        }
                        if in_session {
                            let req = ControlRequest::SetAudio { on };
                            let _ = send_frame(&conn, Channel::Control, req.encode()).await;
                        }
                    }
                    SessionCommand::RequestKeyframe => {
                        if in_session {
                            let req = ControlRequest::RequestKeyframe {};
                            let _ = send_frame(&conn, Channel::Control, req.encode()).await;
                        }
                    }
                    SessionCommand::Disconnect => {
                        if in_session {
                            let _ = send_frame(&conn, Channel::Control, ControlRequest::Leave {}.encode()).await;
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn send_passkey_commit(
    conn: &Connection,
    pk: &mut PasskeyState,
    own_key: &str,
    peer_key: &str,
) -> Result<()> {
    let mut nonce = vec![0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let bit = passkey_bit(pk.round, pk.code.clone()).ok_or_else(|| anyhow!("invalid passkey digit"))?;
    let commitment = passkey_commitment(
        PasskeyRole::Phone,
        own_key.to_owned(),
        peer_key.to_owned(),
        pk.round,
        nonce.clone(),
        bit,
    );
    pk.current_nonce = nonce;
    pk.host_commitment = None;
    let req = ControlRequest::PasskeyCommit {
        round: Integer(pk.round as i64),
        commitment,
    };
    send_frame(&conn, Channel::Control, req.encode()).await?;
    Ok(())
}

/// Live handshake smoke test against a running `PinnaceHost` (TLS 1.3 X25519MLKEM768 + ALPN pinnace/1 + preamble +
/// first CBOR admission message). Never submits any password.
async fn send_frame(conn: &Connection, channel: Channel, payload: Vec<u8>) -> Result<()> {
    let frame = Frame::new(channel, Bytes::from(payload))
        .map_err(|e| anyhow!("构建协议帧失败: {e}"))?;
    conn.send(frame).await.map_err(|e| anyhow!("发送协议帧失败: {e}"))
}

pub fn run_smoke_test(address: &str) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async {
        let identity = Identity::generate().context("generate ephemeral identity")?;
        let sock = resolve_socket_addr(address)?;
        let tls_cfg = tls::client_config(&identity, AcceptedKeys::Any)?;
        let paths = Paths::new(tls_cfg)?;
        paths.add_address(sock, address.to_owned()).await?;

        let mut conn = tokio::time::timeout(Duration::from_secs(8), paths.connect())
            .await
            .map_err(|_| anyhow!("connect timeout to {sock}"))??;

        println!(
            "HANDSHAKE_OK carrier={:?} path={:?} peer_key={}...",
            conn.carrier(),
            conn.path_kind(),
            &conn.peer_key()[..16.min(conn.peer_key().len())]
        );

        let frame = loop {
            let f = tokio::time::timeout(Duration::from_secs(5), conn.recv())
                .await
                .map_err(|_| anyhow!("timeout waiting for host admission response"))??;
            if f.channel == Channel::Control {
                break f;
            }
            println!("SKIPPED_NON_CONTROL_FRAME channel={:?} len={}", f.channel, f.payload.len());
        };
        let resp = decode_response(frame.payload.to_vec())
            .ok_or_else(|| anyhow!("failed to decode CBOR ControlResponse"))?;
        println!("ADMISSION_RESPONSE={resp:?}");
        Ok(())
    })
}

pub fn make_scroll_events(x: f64, y: f64, dx: f64, dy: f64) -> [InputEvent; 3] {
    [
        InputEvent::Scroll { x, y, dx: 0.0, dy: 0.0, phase: ScrollGesturePhase::Began },
        InputEvent::Scroll { x, y, dx, dy, phase: ScrollGesturePhase::Changed },
        InputEvent::Scroll { x, y, dx, dy, phase: ScrollGesturePhase::Ended },
    ]
}
