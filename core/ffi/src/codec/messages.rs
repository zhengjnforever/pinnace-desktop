//! Section 5: control messages, CBOR on the control channel. A message is a map with one entry, from its case's index
//! to the case's fields, each keyed by its index. Indices follow declaration order, so reordering a field or a case
//! changes the wire format; new ones go at the end. A message without fields is an empty struct variant, which keeps
//! its `{index: {}}` shape.
//!
//! These types are the apps' own: UniFFI generates them for Swift and Kotlin, so each app works with them as they are
//! here, writing them with their `encode` and reading them with `decode_request` and `decode_response`. Their names are
//! chosen for what they generate: `max_fps` becomes `maxFps`, `Text(String)` becomes `text(String)`.

use serde::{Deserialize, Serialize};

use super::cbor;

/// A count, size or index: `Int` in Swift, `Long` in Kotlin. The wire takes any CBOR integer, so its width is the
/// apps' choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Integer(pub i64);

uniffi::custom_type!(Integer, i64, { lower: |value| value.0, try_lift: |value| Ok(Integer(value)) });

/// A rectangle on the wire: x, y, width and height as fields 0 to 3.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct WireRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// A `WireRect` that Swift sees as a `CGRect`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CgRect(pub WireRect);

uniffi::custom_type!(CgRect, WireRect, { lower: |rect| rect.0, try_lift: |rect| Ok(CgRect(rect)) });

/// Client → host control messages, the CBOR on `Channel.control` (`Host/Protocol/v1.md`, section 5.1). Input
/// events and attachments aren't here: see `InputEvent` and `Blob`. Closing the relay connection ends the session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum ControlRequest {
    /// Answers `pairingRequired`: the host shows a code to type, and answers `enterCode`. See `Pairing`.
    RequestCode { client: ClientInfo },
    /// The client's commitment to bit `round` of the code its person typed, after `enterCode` or `codeRejected`; round
    /// 0 starts an attempt. See `Passkey`.
    PasskeyCommit {
        round: Integer,
        #[serde(with = "cbor::bytes")]
        commitment: Vec<u8>,
    },
    /// Opens the client's commitment for `round`, once the host committed to its own.
    PasskeyReveal {
        round: Integer,
        #[serde(with = "cbor::bytes")]
        nonce: Vec<u8>,
    },
    /// Answers `passwordRequired` with the host's login password, which the client keeps to unlock the host with. Sent
    /// only to a host the client knows, by the key it saved for it or from its account, or one whose commitments opened
    /// to the code typed on the client for every round in this connection. Answered with `hello`, or with
    /// `authenticationFailed`.
    Authenticate { password: String, client: ClientInfo },
    /// Asks a host that greeted with `hello` or `passwordRequired` to pair anyway, before `beginSession`: the client
    /// doesn't know the host's key yet, as after the host's identity changed, so it can't tell the host from a device
    /// posing as it. Answered with `pairingRequired`, or `authenticationFailed(.pairingClosed)`.
    RequestPairing {},
    /// Asks for a small picture of the host's screen as it is now, answered with a `preview` blob. Heard once the
    /// client is let in, with or without a session, so a client can show its hosts' screens in its list.
    FetchPreview {},
    /// Starts the session. Every session shows the same display, made at the size of the first one's client; `role`
    /// says whether this one operates the host or watches.
    BeginSession { options: SessionOptions, role: SessionRole },
    /// Makes this session the one that operates the host, the one that did watching from then on. Every session is told
    /// with `controller`.
    TakeControl {},
    /// Resizes the display, for example when the device turns; only the operating session's is heard. Every session is
    /// sent `display`.
    ResizeDisplay(DisplaySize),
    /// Asks for a keyframe, after the client could not decode the stream.
    RequestKeyframe {},
    /// Changes `SessionOptions.maxBitrate`, `maxFps` and `frameSpread` while the session runs.
    SetMaxBitrate {
        bitrate: Integer,
        #[uniffi(default = None)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_fps: Option<Integer>,
        frame_spread: Integer,
    },
    /// Changes `SessionOptions.fitsContent` while the session runs.
    SetFitsContent { fits: bool },
    /// Types `text` with the modifiers held, as if each character were typed on the host's keyboard.
    Text(String),
    /// Takes keyboard focus out of the text input it is in, as the client puts its keyboard away. The host tells where
    /// focus went with `textInputFocus`, as for any move.
    LeaveTextInput {},
    /// Asks for the frontmost app's menu bar; the host answers with `menuBar` and pushes it again whenever another app
    /// comes forward.
    FetchMenuBar {},
    /// Asks for the items of the menu `source` names, answered with `menu`, or `menuFailed`.
    FetchMenu { source: MenuSource },
    /// Chooses the item at index path `item` of the menu `source` names (see `MenuItem`) as if clicked. Answered only
    /// when it fails, with `menuFailed`; a window a Dock menu's item brings forward comes to the session's display as
    /// with `awaitingWindow`.
    PressMenuItem { source: MenuSource, item: Vec<Integer> },
    /// Asks for the frontmost app's Touch Bar, answered with `touchBar`; the host pushes it again whenever another app
    /// comes forward.
    FetchTouchBar {},
    /// Presses the Touch Bar item at `path`: an index into the top-level items, then into each one's children. Answered
    /// with the Touch Bar as it is afterwards, or `touchBarFailed`.
    PressTouchBarItem { pid: i32, path: Vec<Integer> },
    /// Asks for the launcher, answered with `launcher`, then a blob for every app icon whose path is not in
    /// `cachedIcons`, and a blob for every window.
    FetchLauncher { cached_icons: Vec<String> },
    /// Opens the app at `path` and puts its window full screen on the session's display. Answered with `launched` once
    /// it is there, or `launchFailed`.
    OpenApp { path: String },
    /// Brings window `id` to the session's display and puts it full screen, like `openApp`.
    ShowWindow { id: u32 },
    /// Closes window `id` (or the active window on the session's display when `id` is nil) as its close button does.
    /// With `id`, answered with `launcher` once it closed, or `closeFailed`.
    CloseWindow {
        #[uniffi(default = None)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u32>,
    },
    /// Types the Mac's login password into the lock screen or into the Mac's authentication prompt (the one that offers
    /// the password in place of Touch ID), once the host has checked it. Answered with `screenLock` without a user for
    /// the screen, with the prompt going away (`authPrompt` without text) for the prompt, or with `unlockFailed`.
    Unlock { password: String, target: UnlockTarget },
    /// Changes `SessionOptions.audio` while the session runs, as the client mutes the host or stops showing the
    /// session.
    SetAudio { on: bool },
    /// The client isn't sending what `captureWanted` asks for.
    CaptureFailed { reason: CaptureFailure },
    /// Sets the continuous value of the Touch Bar slider at `path`.
    SetTouchBarValue { pid: i32, path: Vec<Integer>, value: f64 },
    /// Lists the threads of `provider`, or of every provider when it is nil, answered with `threads`.
    FetchThreads {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
    },
    /// Creates a thread in `cwd` with no message, answered with `threadStarted`. The client sends its first prompt with
    /// `thread` once the thread exists, so a draft that is never sent leaves no thread behind.
    StartThread {
        provider: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    /// Does `action` to thread `id` of `provider`. A failure is answered with `threadError`.
    Thread { provider: String, id: String, action: ThreadAction },
    /// Lists the models of `provider`, with their reasoning efforts and service tiers, answered with `models`.
    FetchModels { provider: String },
    /// Ends the session on purpose, as leaving it in the app does: the host locks the Mac at once. A dropped connection
    /// leaves the Mac unlocked for a while, in case the client comes back. Heard from `admitted` on.
    Leave {},
    /// Puts `text` on the Mac's pasteboard, as copying it there would; only the operating session's is heard.
    SetPasteboard { text: String },
    /// Asks the host to relay its developer tools to this client's own device over this connection, in tunnel frames,
    /// and gives the device's pairing advert as the device announces it now. Sent again on the same connection whenever
    /// the device renames its advert, about every half minute. Of one client's connections that asked, the one that
    /// asked last carries them.
    BridgeDevice(PairingAdvert),
}

#[uniffi::export]
impl ControlRequest {
    /// The CBOR a control frame carries. The core frames it, deflating it when big. Every message the types can hold
    /// has an encoding: the profile leaves out only what they don't derive.
    pub fn encode(&self) -> Vec<u8> {
        cbor::to_vec(self).expect("a message the profile holds")
    }

    /// The phases this request may be sent in (section 6). A request outside them is a protocol violation.
    pub fn phases(&self) -> Vec<RelayPhase> {
        use RelayPhase::*;
        match self {
            Self::RequestCode { .. } | Self::PasskeyCommit { .. } | Self::PasskeyReveal { .. } | Self::Authenticate { .. } => {
                vec![Admission]
            }
            Self::RequestPairing {} => vec![Admission, Admitted],
            Self::BeginSession { .. } => vec![Admitted],
            // Sent before `sessionReady` too, as a client may leave while its session starts.
            Self::Leave {} => vec![Admitted, Starting, Session],
            Self::FetchPreview {}
            | Self::FetchThreads { .. }
            | Self::StartThread { .. }
            | Self::Thread { .. }
            | Self::FetchModels { .. }
            | Self::BridgeDevice(_) => vec![Admitted, Session],
            Self::TakeControl {}
            | Self::ResizeDisplay(_)
            | Self::RequestKeyframe {}
            | Self::SetMaxBitrate { .. }
            | Self::SetFitsContent { .. }
            | Self::Text(_)
            | Self::LeaveTextInput {}
            | Self::FetchMenuBar {}
            | Self::FetchMenu { .. }
            | Self::PressMenuItem { .. }
            | Self::FetchTouchBar {}
            | Self::PressTouchBarItem { .. }
            | Self::FetchLauncher { .. }
            | Self::OpenApp { .. }
            | Self::ShowWindow { .. }
            | Self::CloseWindow { .. }
            | Self::Unlock { .. }
            | Self::SetAudio { .. }
            | Self::CaptureFailed { .. }
            | Self::SetTouchBarValue { .. }
            | Self::SetPasteboard { .. } => vec![Session],
        }
    }
}

/// The phases of a relay connection, in order (`Host/Protocol/v1.md`, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum RelayPhase {
    /// From the preambles until `hello`.
    Admission,
    /// After `hello`, until `beginSession`.
    Admitted,
    /// After `beginSession`, until `sessionReady`.
    Starting,
    /// After `sessionReady`.
    Session,
}

/// What `thread` does to one thread.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum ThreadAction {
    /// Starts pushing the thread as `threadUpdate`s; the first has `reset` and every item of the thread.
    Watch {},
    /// Stops pushing the thread.
    Unwatch {},
    /// Sends one prompt, with the settings the client chose. They stay for the thread from this turn on. While a turn
    /// runs, the text is steered into it and the settings wait for the next turn.
    Prompt {
        text: String,
        #[serde(with = "cbor::byte_lists")]
        images: Vec<Vec<u8>>,
        settings: AgentSettings,
    },
    /// Answers the thread's request `request` with `decision`. `text` is the reason for a denial, which goes to the
    /// model as a steer. `answers` has one list per question, in the order the request gave them.
    Answer {
        request: String,
        decision: Decision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        answers: Vec<Vec<String>>,
    },
    /// Interrupts the turn that runs.
    Interrupt {},
    Rename { title: String },
    /// Forks the thread into a new one, answered with `threadStarted`.
    Fork {},
    /// Reverts the thread to before the user item `before_item`, answered with `threadUpdate` and `reset`.
    Revert { before_item: String },
    /// Compacts the thread's context; its progress arrives as a compaction item.
    Compact {},
    /// Starts a code review of the thread, answered with `threadStarted`.
    Review { target: AgentReviewTarget },
    /// Asks for the image at `path` of one of the thread's items, answered with an `agentImage` blob. Only paths that
    /// appear in the thread's items are read.
    FetchImage { path: String },
    /// Writes `text` to the command item `item` that waits for input.
    TerminalInput { item: String, text: String },
}

/// The menu `fetchMenu` and `pressMenuItem` are about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum MenuSource {
    /// Top-level menu `index` of the menu bar of app `pid`, a `MenuBar`'s.
    Bar { pid: i32, index: Integer },
    /// The menu of the Dock tile of the app at `path`, a `DockApp`'s, as a right-click opens it. The Mac shows it for
    /// about half a second as it is read.
    Dock { path: String },
}

/// Host → client control messages, the CBOR on `Channel.control` (`Host/Protocol/v1.md`, section 5.2). Pictures of
/// the Mac, such as the preview and app icons, arrive as `Blob`s instead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum ControlResponse {
    /// Sent when a client the host approved connects, or once its password let it in. Nothing else comes before it but
    /// pairing and the password.
    Hello { host: HostInfo },
    /// Sent instead of `hello` to a client whose key the host doesn't know, neither from the same iCloud account nor
    /// from an earlier pairing, and in answer to `requestPairing`, while the host's pairing window is open; answered
    /// with `requestCode` (see `Pairing`). With the window closed the host sends `authenticationFailed(.pairingClosed)`
    /// instead and closes the connection, as it does if the window closes before the pairing ends. The host ignores
    /// every request but the next step of pairing until it sends `hello`.
    PairingRequired {},
    /// Asks for the login password of `user`, the Mac's: sent instead of `hello` to a phone on the Mac's iCloud account
    /// that hasn't given it yet, and after the last `passkeyReveal` of a code that passed. Answered with
    /// `authenticate`; a phone that can't tell this Mac from a device posing as it answers `requestPairing` instead.
    PasswordRequired { user: MacUser },
    /// The password `authenticate` gave was wrong; the Mac waits for another, as the login window does, and makes a
    /// phone that keeps getting it wrong wait longer before checking the next.
    PasswordRejected {},
    /// The Mac shows a code for the phone's person to type; answered with `passkeyCommit` for round 0.
    EnterCode {},
    /// The Mac's commitment to bit `round` of the code it shows. See `Passkey`.
    PasskeyCommit {
        round: Integer,
        #[serde(with = "cbor::bytes")]
        commitment: Vec<u8>,
    },
    /// Opens the Mac's commitment for `round`, once the phone's opened to the Mac's bit.
    PasskeyReveal {
        round: Integer,
        #[serde(with = "cbor::bytes")]
        nonce: Vec<u8>,
    },
    /// The attempt that began with `passkeyCommit` for round 0 didn't pass; the phone may start another.
    CodeRejected { reason: CodeRejection },
    /// Pairing didn't let the client in; the connection closes after it.
    AuthenticationFailed { reason: AuthenticationFailure },
    /// Sent once the session's display exists and its media is about to start, with the codecs the host chose.
    SessionReady { display: DisplaySize, video_codec: VideoCodec, audio_codec: AudioCodec },
    /// Which session operates the Mac: sent right after `sessionReady`, and to every session whenever it changes.
    /// `showsWindow` says whether the display shows a window, for a session that just came to operate the Mac.
    Controller { controller: Controller, shows_window: bool },
    /// Sent if the host cannot start the session, for example without the Screen Recording permission.
    SessionFailed { failure: Failure },
    /// The display after the operating session's `resizeDisplay`, sent to every session.
    Display(DisplaySize),
    /// What the video is sent as now; it changes as the bitrate follows the network.
    Quality(StreamQuality),
    /// The frontmost app's menu bar, sent on `fetchMenuBar` and whenever the frontmost app changes.
    MenuBar(MenuBar),
    /// The items of the menu `source` names, answering `fetchMenu`.
    Menu { source: MenuSource, items: Vec<MenuItem> },
    /// A menu request could not be served, for example without the Accessibility permission.
    MenuFailed { failure: Failure },
    /// The launcher's windows and apps, answering `fetchLauncher`.
    Launcher { contents: LauncherContents },
    /// The window `openApp` or `showWindow` asked for is full screen on the phone's display, its animation over.
    Launched {},
    /// `openApp` or `showWindow` could not be done.
    LaunchFailed { failure: Failure },
    /// The app will open a window to take the phone's display, answered like `showWindow` with `launched` or
    /// `launchFailed`, or with `noWindowOpened` when none comes in time.
    AwaitingWindow { app_name: String },
    /// The app `awaitingWindow` announced opened no new window in time, or focus went back to the phone's window.
    NoWindowOpened {},
    /// The window on the phone's display closed, or its app quit, and the display shows nothing.
    WindowClosed {},
    /// `closeWindow` could not be done, or the window is still open, as when its app asks whether to save it.
    CloseFailed { failure: Failure },
    /// App `pid`'s Touch Bar, empty when it has none or it can't be read. Its tab previews arrive as blobs.
    TouchBar { pid: i32, items: Vec<TouchBarItem> },
    /// A Touch Bar press could not be done.
    TouchBarFailed { failure: Failure },
    /// Focus moved into a text input on the phone's display, or out of one with no state; also sent when another app
    /// comes forward.
    TextInputFocus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<TextInputState>,
    },
    /// The insertion point of the focused input moved, as typing or a click moves it.
    TextInputMoved { state: TextInputState },
    /// Whether the Mac's screen is locked: by `user`, whose password unlocks it, or not at all when nil. Sent as the
    /// session starts, after `controller`, and whenever it locks or unlocks, at the Mac or answering `unlock`.
    ScreenLock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<MacUser>,
    },
    /// `unlock` didn't type its password, so the screen or the prompt is as it was.
    UnlockFailed { reason: UnlockFailure },
    /// What the host wants from the phone's camera now, nil when nothing; sent again whenever it changes. The phone
    /// sends its camera's pictures on `video` meanwhile, or answers with `captureFailed`.
    CaptureWanted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        camera: Option<CameraWant>,
    },
    /// The host couldn't decode the camera's pictures and waits for a keyframe.
    RequestCameraKeyframe {},
    /// Where the active window's traffic-light button cluster sits on the phone's display, in fractions of its width
    /// and height from its top-left; nil when no window on the display can be closed now.
    CloseButton {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rect: Option<WireRect>,
    },
    /// The threads, answering `fetchThreads` and pushed when they change.
    Threads { threads: Vec<AgentThread> },
    /// A thread's current state with the items that changed. Every item replaces the one with its id, or is added;
    /// `reset` empties the thread's items first.
    ThreadUpdate { thread: AgentThread, reset: bool, items: Vec<AgentItem> },
    /// A new thread exists (created, forked or reviewed), for the client to open.
    ThreadStarted { thread: AgentThread },
    /// The models of `provider`, answering `fetchModels`.
    Models { provider: String, models: Vec<AgentModel> },
    /// A request on the thread `id` of `provider` could not be done, or the provider's own request when `id` is nil.
    ThreadError {
        provider: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        failure: Failure,
    },
    /// The Mac's authentication prompt the phone can answer, as the text it shows, or nothing once it is gone. Sent to the
    /// operating phone as it changes, and when it takes control.
    AuthPrompt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
    /// Text was copied on the Mac, sent to the operating session for the client's own pasteboard.
    Pasteboard { text: String },
}

#[uniffi::export]
impl ControlResponse {
    /// The CBOR a control frame carries, like `ControlRequest.encode`.
    pub fn encode(&self) -> Vec<u8> {
        cbor::to_vec(self).expect("a message the profile holds")
    }
}

/// How a session takes part. Only one session operates the Mac at a time; the others watch the same display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum SessionRole {
    /// Operates the Mac, taking over from the session that did.
    Control,
    /// Watches; pointer, keys, launches, presses and unlocking are ignored until it sends `takeControl`.
    Observe,
}

/// Which session operates the Mac, as one session sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum Controller {
    You {},
    /// Another device, by the name it paired with.
    Other { name: String },
    /// None does: the one that did left. Any session may `takeControl`.
    Nobody {},
}

/// Why the Mac didn't take a typed code; the phone may try again with the code the Mac shows now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum CodeRejection {
    /// A bit didn't match: the code was mistyped, or had already changed. The Mac shows a new one.
    Wrong,
    /// Another attempt is running, or the last one began less than a second ago. Nothing was used up.
    TooSoon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum AuthenticationFailure {
    WrongPassword,
    /// The code passed too late, after the window or its attempt ended, or the phone is no longer on the Mac's iCloud
    /// account.
    Denied,
    /// The window's codes ran out (`Pairing.CodeSchedule.maxFailures`), and it closed: someone has to open it again at
    /// the Mac.
    CodesUsedUp,
    /// The host doesn't know the client and its pairing window is closed: someone has to open it at the Mac first. Sent
    /// instead of `pairingRequired`, before anything else; nothing was shown at the Mac and no password checked.
    PairingClosed,
    /// Too many wrong login passwords in a row, the last of which may be the one just given: the host checks none
    /// until it is relaunched. Also the answer to `requestCode` then, as the password after the code wouldn't be checked.
    PasswordLocked,
    /// Another device's password was still being checked: nothing was checked, and the client may try again soon.
    PasswordBusy,
}

/// What `ControlRequest.unlock` types its password into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum UnlockTarget {
    /// The Mac's lock screen.
    Screen,
    /// The Mac's authentication prompt, the one that offers the password in place of Touch ID.
    Prompt,
}

/// Why `ControlRequest.unlock` didn't type its password: the screen stays locked, or the prompt stays up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum UnlockFailure {
    /// The password isn't the Mac's login password; nothing was typed.
    WrongPassword,
    /// Too many wrong passwords from this phone: this one wasn't checked, and the phone has to wait before the next.
    TooManyAttempts,
    /// The target is the prompt, which is gone or shows no password field to type into; nothing was typed.
    PromptGone,
}

/// Why the host couldn't do what a request asked, for the `…Failed` responses and `LauncherContents.notice`. It says
/// what went wrong, never in words: each client words it in its own language. `detail` and the names in a case are
/// the Mac's own text (a system error, an app's name) and are shown as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum Failure {
    /// The host doesn't have the Accessibility permission.
    Accessibility {},
    /// The host doesn't have the Screen & System Audio Recording permission, for the picture.
    ScreenRecording {},
    /// The host doesn't have the Screen & System Audio Recording permission, for the sound.
    AudioRecording {},
    /// The host couldn't make the session's display, or it is gone.
    VirtualDisplay {},
    /// The client offered no video and audio codecs the host can send.
    UnsupportedCodecs {},
    /// The Mac's screen is locked.
    ScreenLocked {},
    /// The frontmost app has no menu bar.
    NoMenuBar {},
    /// The menu or Touch Bar changed since the client read it: the item isn't there any more.
    Changed {},
    /// The app has no tile in the Dock, for its Dock menu.
    NotInDock {},
    /// The app didn't answer Accessibility.
    NotResponding {},
    /// The app has no window to show, as an app that runs in the background or the menu bar.
    NoWindow {},
    /// The window closed.
    WindowGone {},
    /// The window is there, but out of reach, as on a Space the Mac didn't switch to.
    WindowUnreachable {},
    /// The window can't be moved to the session's display.
    CannotMove {},
    /// The window has no close button.
    NoCloseButton {},
    /// The window is still open after its close button was pressed, as when its app asks whether to save it.
    StillOpen {},
    /// The app couldn't be opened, for the reason the Mac gives.
    OpenFailed { detail: String },
    /// No agent provider answers to `provider`.
    UnknownProvider { provider: String },
    /// The thread isn't on the Mac any more.
    ThreadNotFound {},
    /// The app an agent provider needs, by its name, isn't installed on the Mac.
    AppNotInstalled { app: String },
    /// Anything else, as the Mac or a plugin words it.
    Other { detail: String },
    /// The thread can't take input from the phone: a terminal or the TUI has it, or its provider is read-only here.
    ReadOnly {},
    /// The request is no longer waiting: it was answered on the Mac, timed out, or the turn ended.
    RequestGone {},
}

/// Why the client sends nothing of what `captureWanted` asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum CaptureFailure {
    /// The person didn't let the app use the camera.
    Denied,
    /// The app is in the background, where it can't capture.
    Background,
    /// Another app holds the camera.
    Busy,
    /// The device is too hot to capture.
    Thermal,
    /// The person turned the camera off in the app.
    Off,
}

/// What `ControlResponse.captureWanted` asks of the client's camera: the size its apps see, which the host fits the
/// pictures into whatever their shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct CameraWant {
    pub size: DisplaySize,
    pub fps: u32,
    /// Most preferred first.
    pub codecs: Vec<VideoCodec>,
}

/// Device category reported during pairing, authentication, and account discovery (`Host/Protocol/v1.md`, section 5.3).
/// The numbers are also how the apps save it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
#[repr(u8)]
pub enum DeviceKind {
    Iphone = 0,
    Ipad = 1,
    Duo = 2,
    Android = 3,
    Harmony = 4,
    Mac = 5,
    Pc = 6,
}

/// What a client tells a host about itself during pairing and authentication (`Host/Protocol/v1.md`, section 5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct ClientInfo {
    pub name: String,
    pub kind: DeviceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum HostPlatform {
    Macos,
    Windows,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum HostFeature {
    Launcher,
    MenuBar,
    TouchBar,
    TextInput,
    Unlock,
    Audio,
    /// The Mac has the phone's camera among its own, and may send `captureWanted`.
    Camera,
}

/// A video codec a session may use, as `SessionOptions.videoCodecs` lists them and `sessionReady` names the one chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum VideoCodec {
    /// H.265 Main or Main 10.
    Hevc,
    /// H.264 High, for hosts without an HEVC encoder.
    H264,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum AudioCodec {
    AacEld,
    Opus,
}

/// What the host tells a client about itself when the client connects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct HostInfo {
    /// The Mac's name, as in its Sharing settings, such as "Ann's MacBook Pro"; what a phone calls it unless its person
    /// named it.
    pub computer_name: String,
    pub platform: HostPlatform,
    /// The host app's version string (such as `"0.1.7"`).
    pub version: String,
    /// The parts of the protocol this host serves. A client doesn't ask for what isn't listed.
    pub features: Vec<HostFeature>,
    /// Installed agent providers on this host (such as `["codex"]`), empty when none is installed.
    pub agent_providers: Vec<String>,
    /// The name of the device operating the Mac in another connection, which the phone asks its person about before
    /// `beginSession`: watch, or take over. Nil when no device operates it, or the one that does is this same device,
    /// as after a dropped connection.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<String>,
    /// Whose password unlocks the Mac's screen, while it is locked, so the phone can ask for it before the display is
    /// made, and its list can say so without connecting. Nil when unlocked. Changes from here on come as `screenLock`,
    /// once the session is ready.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<MacUser>,
    /// A newer host release version available to install (such as `"0.1.8"`), when the host has found one.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<String>,
}

/// A client's choices for one session. The host always covers its own displays while a session runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct SessionOptions {
    /// The usable stage viewport in points the host sizes windows to.
    pub display: DisplaySize,
    /// The bitrate the host aims for, in bits per second: it climbs there as fast as the network shows room, and never
    /// above.
    pub max_bitrate: Integer,
    /// The phone decodes 4:4:4 video in hardware, so the host may send it once the bitrate allows.
    pub full_chroma: bool,
    /// The phone's screen shows HDR, so the host sends HDR video: what the Mac shows brighter than white stays so.
    pub hdr: bool,
    /// The most frames a second the video may have; absent leaves it to the host, which sends up to 60.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fps: Option<Integer>,
    /// The host sends only what the picture needs rather than all the bitrate allows: text stops getting sharper once
    /// it looks right, and a still screen gets one sharper pass rather than three.
    pub fits_content: bool,
    /// Video codecs the phone decodes, most preferred first.
    pub video_codecs: Vec<VideoCodec>,
    /// Audio codecs the phone decodes, most preferred first.
    pub audio_codecs: Vec<AudioCodec>,
    /// The host sends the Mac's sound. Off, it sends none, so a muted phone doesn't pay for sound it throws away.
    pub audio: bool,
    /// How many frame intervals one frame may take to cross the network. At 1 a sudden scroll stays on time and blurs
    /// until the picture settles; more keeps it sharper and lets it arrive later.
    pub frame_spread: Integer,
}

/// 2D integer dimensions: points for the session's stage viewport (`SessionOptions.display`, `resizeDisplay`,
/// `sessionReady`, `display`), and pixels for encoded video (`StreamQuality.size`, `CameraWant.size`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct DisplaySize {
    pub width: Integer,
    pub height: Integer,
}

/// A device's `_remotepairing._tcp` advert as it announces it on its own network (`bridgeDevice`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct PairingAdvert {
    /// The service's instance name.
    pub name: String,
    pub port: u16,
    /// The TXT strings, each `key=value`.
    pub txt: Vec<String>,
}

/// The video as the host encodes it now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct StreamQuality {
    /// The encoder's target, in bits per second.
    pub bitrate: Integer,
    pub fps: Integer,
    /// 4:4:4, every pixel's own color, which keeps colored text sharp; otherwise 4:2:0.
    pub full_chroma: bool,
    /// Resolution tier (`1.0`, `0.75`, `0.5`) relative to the stage's native capture size.
    pub scale: f64,
    /// HDR: 10-bit BT.2100 with the HLG transfer function; otherwise SDR in sRGB.
    pub hdr: bool,
    /// Encoded video dimensions in pixels.
    pub size: DisplaySize,
}

/// Whose login password `ControlResponse.passwordRequired` asks for, as the phone shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct MacUser {
    /// The full name, else the account name.
    pub name: String,
    /// The account picture as a small JPEG, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "cbor::optional_bytes")]
    pub picture: Option<Vec<u8>>,
    /// The Mac's name, as `HostInfo.computerName`, so the phone can say whose password it asks for before `hello`.
    pub computer_name: String,
}

/// The frontmost Mac app's menu bar: only the top-level titles. A menu's items are fetched when the phone opens it, so
/// enabled states and checkmarks are as fresh as on the Mac.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct MenuBar {
    /// The app the menus belong to; requests carry it back so a press never lands in an app that came forward since.
    pub pid: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    /// Top-level menus in order, starting with the Apple menu ("Apple") and the app menu.
    pub titles: Vec<String>,
}

/// One menu item. Items are addressed by their index path in their menu: the item's index there, then in each submenu
/// on the way down, separators included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct MenuItem {
    pub title: String,
    #[uniffi(default = true)]
    pub is_enabled: bool,
    /// The checkmark or other mark shown before the title (AXMenuItemMarkChar).
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
    /// The key equivalent as macOS shows it, for example "⌥⌘N".
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    /// Nil for a leaf item.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submenu: Option<Vec<MenuItem>>,
}

/// What the phone's launcher shows: the Mac's open windows, the apps in its Dock, then every app that can be opened.
/// Icons and window thumbnails follow as `appIcon` and `windowThumbnail` blobs, so the list appears at once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct LauncherContents {
    /// Front to back.
    pub windows: Vec<LauncherWindow>,
    /// In the Dock's order: the apps kept there, running or not, then those only running. Empty when the Dock can't be
    /// read.
    pub dock: Vec<DockApp>,
    /// Sorted by name.
    pub apps: Vec<LauncherApp>,
    /// Why the list is incomplete: `accessibility` when the host can't open windows, `screenRecording` when it can't
    /// show their previews.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<Failure>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct LauncherWindow {
    /// The CGWindowID.
    pub id: u32,
    pub pid: i32,
    pub title: String,
    pub app_name: String,
    /// The owning app's bundle path, which keys its icon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
    /// The window's size in points, which gives its card its shape before the preview arrives.
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct DockApp {
    pub path: String,
    pub name: String,
    pub is_running: bool,
    /// What the Dock's badge on the app says, such as an unread count.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct LauncherApp {
    /// The bundle path, for example "/System/Applications/Notes.app".
    pub path: String,
    /// The name Finder shows, in the Mac's language.
    pub name: String,
    /// The bundle's file name without ".app", usually English, so "notes" also finds 备忘录.
    pub file_name: String,
}

/// One logical item or group on the frontmost app's Touch Bar, ordered left to right (`Host/Protocol/v1.md`, section
/// 5.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Enum)]
#[serde(deny_unknown_fields)]
pub enum TouchBarItem {
    /// One button or a segmented cluster sharing a capsule.
    Buttons(Vec<TouchBarButton>),
    /// A horizontal scrubber strip (such as Safari tabs or a color swatch palette).
    Scrubber { id: Vec<Integer>, items: Vec<TouchBarButton> },
    /// A continuous slider normalized to `0...1`.
    Slider(TouchBarSlider),
}

/// One pressable Touch Bar control, segment, or scrubber choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct TouchBarButton {
    /// Raw index path into `AXFunctionRowTopLevelElements` and `AXChildren` on the host.
    pub path: Vec<Integer>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Optional 24-bit sRGB color (`0xRRGGBB`), for color swatches and color wells.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    #[uniffi(default = true)]
    pub is_enabled: bool,
    #[uniffi(default = false)]
    pub is_selected: bool,
}

/// A continuous value slider on the Touch Bar, normalized to `0...1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct TouchBarSlider {
    pub path: Vec<Integer>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub value: f64,
    /// Optional 24-bit sRGB channel tint (`0xRRGGBB`).
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    #[uniffi(default = true)]
    pub is_enabled: bool,
}

/// Where the text input focus is in on the Mac, so the phone can bring up its keyboard and keep the input clear of it.
/// Rects are on the phone's display, in fractions of its width and height from its top-left.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct TextInputState {
    pub frame: CgRect,
    /// The insertion point, when the input tells where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caret: Option<CgRect>,
}

/// A thread of an agent provider, as the client lists and shows it (`Host/Protocol/v1.md`, section 5.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentThread {
    /// The provider, such as `"codex"` or `"claude"`.
    pub provider: String,
    /// The provider's own thread identifier.
    pub id: String,
    pub title: String,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Unix epoch seconds of the most recent update.
    pub updated_at: i64,
    /// Bundle path of the desktop app that shows the thread, keyed like `LauncherApp.path` so its icon applies directly.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
    /// The phone can't send input to the thread: a terminal or the TUI has it, or the provider is read-only for now.
    pub read_only: bool,
    pub settings: AgentSettings,
    pub status: AgentStatus,
}

/// How a thread runs: the thread's current settings in `AgentThread`, and the client's choice in `ThreadAction.prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentSettings {
    /// The model's id, as `AgentModel.id` gives it.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The reasoning effort, one of the model's `efforts`; nil when the model has none.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The service tier's id, one of the model's `tiers`; nil for the standard tier.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// The approval policy. Only Codex threads have one.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
}

/// What a thread is doing now, and what it waits for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentStatus {
    pub state: ThreadState,
    /// The item in progress, without its output. A running thread with no current item is thinking or between steps.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<AgentItem>,
    /// The error when the thread `failed`; the provider's reason when it waits on something without requests.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// What the phone answers. Only while the thread is `waiting`.
    pub requests: Vec<AgentRequest>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<AgentUsage>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<AgentGoal>,
}

/// The context window in use: the last turn's tokens, against the model's window when it is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentUsage {
    pub used: i64,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<i64>,
}

/// The thread's goal, shown only; the phone doesn't set one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentGoal {
    pub objective: String,
    /// The provider's word for the goal's state, shown as it is.
    pub status: String,
    pub tokens_used: i64,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<i64>,
}

/// One entry of a thread: a message, a command, an edit, a tool call, a plan, a notice. A later item with the same `id`
/// replaces the earlier one in place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentItem {
    /// The provider's own identifier for the entry.
    pub id: String,
    pub kind: ItemKind,
    pub state: ItemState,
    /// The main text: a command, a tool's name, the words of a message, a plan, or a notice.
    pub text: String,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Command output, a diff, or a tool's result, which can be long; the host cuts it at 64 KiB.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// The files an edit changes, by name.
    pub files: Vec<String>,
    /// Image paths, to fetch with `ThreadAction.fetchImage`.
    pub images: Vec<String>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The steps of a `todo` item.
    pub todos: Vec<AgentTodo>,
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentTodo {
    pub text: String,
    /// `pending`, `running` or `done`.
    pub state: ItemState,
}

/// Something the phone must answer before the thread goes on: an approval, a question, a form or a link.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentRequest {
    /// Made by the host, unique; the phone sends it back to answer and nothing else identifies the request.
    pub id: String,
    pub kind: RequestKind,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    /// One line: the command, the file's purpose, the tool's name, the plan's title, a form's heading, or a link's text.
    pub text: String,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The files, the paths and hosts it reaches, or a link's address.
    pub targets: Vec<String>,
    /// The rule an `allowAlways` saves, shown to the person before they choose it.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The buttons, never empty. Their labels follow from the kind and the decision.
    pub decisions: Vec<Decision>,
    /// The fields of a question or a form, in order.
    pub questions: Vec<AgentQuestion>,
    /// Unix epoch milliseconds when the provider resolves the request on its own; the request goes away then.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<i64>,
}

/// One field of a question or a form. Choice, text, number and bool share it; the fields that don't apply stay empty.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentQuestion {
    pub kind: FieldKind,
    pub header: String,
    pub text: String,
    /// The choices of a `choice` field.
    pub options: Vec<AgentChoice>,
    /// A `choice` the person may pick several of.
    pub multiple: bool,
    /// A `choice` that also takes a typed answer, given as one more answer.
    pub other: bool,
    /// A `text` field whose input is hidden.
    pub secret: bool,
    /// The person must answer before submitting.
    pub required: bool,
    /// The value the field starts with: `"true"` or `"false"` for a bool.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// A `number` field's range.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// Other limits the phone shows and checks before submitting, such as a length or a format.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One choice of a `choice` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentChoice {
    pub label: String,
    /// What the answer carries when this choice is picked.
    pub value: String,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// A preview of the choice, shown while it is picked: the provider's own text, such as a code snippet.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

/// A model a provider offers, with the reasoning efforts and service tiers it supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentModel {
    /// The value `settings.model` takes.
    pub id: String,
    pub name: String,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub is_default: bool,
    /// The reasoning efforts the model supports; empty hides the effort choice.
    pub efforts: Vec<String>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_effort: Option<String>,
    /// The service tiers the model supports; empty hides the speed choice.
    pub tiers: Vec<AgentTier>,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_tier: Option<String>,
}

/// A service tier, such as a faster one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentTier {
    pub id: String,
    pub name: String,
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What a code review covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(deny_unknown_fields)]
pub struct AgentReviewTarget {
    pub kind: ReviewKind,
    /// A branch name, a commit's sha, or the custom instructions; nil for `uncommitted`.
    #[uniffi(default = None)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Whether a thread has a turn running, or what the last turn ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum ThreadState {
    /// No turn is running, and the last one didn't fail.
    Idle,
    Running,
    /// Waiting for an answer: `requests` isn't empty, or the provider waits on something the phone can't answer.
    Waiting,
    /// The last turn finished.
    Done,
    /// The last turn failed; `text` says why.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum ItemKind {
    User,
    Assistant,
    Reasoning,
    Plan,
    Todo,
    Command,
    Edit,
    Tool,
    /// A review mode, a hook, a model change, a warning, an automatic review, or a retry after an error.
    Notice,
    Compaction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum ItemState {
    /// Waiting for an answer.
    Pending,
    Running,
    Done,
    Failed,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum RequestKind {
    Command,
    Edit,
    Tool,
    /// A permission, a directory or a network access.
    Access,
    Question,
    /// Confirming a plan.
    Plan,
    /// A form or a link from an MCP server.
    Mcp,
}

/// An answer to a request, and the label of its button. The same value means both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum Decision {
    Allow,
    AllowSession,
    AllowAlways,
    Deny,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum FieldKind {
    Choice,
    Text,
    Number,
    Bool,
}

/// When the provider asks before it runs a command or changes a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum Approval {
    Untrusted,
    OnRequest,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, uniffi::Enum)]
pub enum ReviewKind {
    Uncommitted,
    Branch,
    Commit,
    Custom,
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ControlRequest {
        fn decode(bytes: &[u8]) -> Result<Self, cbor::Error> {
            cbor::from_slice(bytes)
        }
    }

    impl ControlResponse {
        fn decode(bytes: &[u8]) -> Result<Self, cbor::Error> {
            cbor::from_slice(bytes)
        }
    }

    fn size(width: i64, height: i64) -> DisplaySize {
        DisplaySize { width: Integer(width), height: Integer(height) }
    }

    fn path(indices: &[i64]) -> Vec<Integer> {
        indices.iter().copied().map(Integer).collect()
    }

    fn rect() -> WireRect {
        WireRect { x: 1.0, y: 2.5, width: 30.0, height: 40.0 }
    }

    fn options() -> SessionOptions {
        SessionOptions {
            display: size(1180, 2556),
            max_bitrate: Integer(40_000_000),
            full_chroma: true,
            hdr: false,
            max_fps: None,
            fits_content: true,
            video_codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            audio_codecs: vec![AudioCodec::AacEld, AudioCodec::Opus],
            audio: true,
            frame_spread: Integer(1),
        }
    }

    fn user() -> MacUser {
        MacUser { name: "Ada".into(), picture: Some(vec![0xFF, 0xD8, 0xFF]), computer_name: "Studio".into() }
    }

    fn agent_item() -> AgentItem {
        AgentItem {
            id: "item_1".into(),
            kind: ItemKind::Command,
            state: ItemState::Running,
            text: "swift test".into(),
            detail: Some("/tmp/Pinnace".into()),
            output: Some("ok".into()),
            files: Vec::new(),
            images: Vec::new(),
            exit_code: Some(0),
            todos: Vec::new(),
        }
    }

    fn agent_thread() -> AgentThread {
        AgentThread {
            provider: "codex".into(),
            id: "thr_1".into(),
            title: "Fix build".into(),
            cwd: Some("/tmp".into()),
            updated_at: 1_700_000_000,
            app_path: Some("/Applications/ChatGPT.app".into()),
            read_only: false,
            settings: AgentSettings {
                model: Some("gpt-5".into()),
                effort: Some("high".into()),
                tier: Some("fast".into()),
                approval: Some(Approval::OnRequest),
            },
            status: AgentStatus {
                state: ThreadState::Waiting,
                current: Some(agent_item()),
                text: None,
                requests: vec![
                    AgentRequest {
                        id: "req_1".into(),
                        kind: RequestKind::Command,
                        item_id: Some("item_1".into()),
                        text: "swift test".into(),
                        detail: Some("Runs the package tests".into()),
                        targets: vec!["/tmp/Pinnace".into()],
                        rule: Some("swift test".into()),
                        decisions: vec![Decision::Allow, Decision::AllowSession, Decision::Deny, Decision::Cancel],
                        questions: Vec::new(),
                        deadline: Some(1_700_000_060_000),
                    },
                    AgentRequest {
                        id: "req_2".into(),
                        kind: RequestKind::Question,
                        item_id: None,
                        text: "Which target?".into(),
                        detail: None,
                        targets: Vec::new(),
                        rule: None,
                        decisions: vec![Decision::Allow, Decision::Cancel],
                        questions: vec![
                            AgentQuestion {
                                kind: FieldKind::Choice,
                                header: "Scope".into(),
                                text: "Which target?".into(),
                                options: vec![AgentChoice {
                                    label: "App".into(),
                                    value: "app".into(),
                                    detail: None,
                                    preview: Some("let x = 1".into()),
                                }],
                                multiple: false,
                                other: true,
                                secret: false,
                                required: true,
                                preset: None,
                                min: None,
                                max: None,
                                detail: None,
                            },
                            AgentQuestion {
                                kind: FieldKind::Number,
                                header: "Retries".into(),
                                text: "How many?".into(),
                                options: Vec::new(),
                                multiple: false,
                                other: false,
                                secret: false,
                                required: false,
                                preset: Some("3".into()),
                                min: Some(1.0),
                                max: Some(10.0),
                                detail: None,
                            },
                        ],
                        deadline: None,
                    },
                ],
                usage: Some(AgentUsage { used: 52_000, window: Some(200_000) }),
                goal: Some(AgentGoal {
                    objective: "Green build".into(),
                    status: "active".into(),
                    tokens_used: 1_000,
                    token_budget: None,
                }),
            },
        }
    }

    fn thread(action: ThreadAction) -> ControlRequest {
        ControlRequest::Thread { provider: "codex".into(), id: "thr_1".into(), action }
    }

    fn all_requests() -> Vec<ControlRequest> {
        vec![
            ControlRequest::RequestCode { client: ClientInfo { name: "iPhone".into(), kind: DeviceKind::Iphone } },
            ControlRequest::RequestCode { client: ClientInfo { name: "Duo".into(), kind: DeviceKind::Duo } },
            ControlRequest::RequestCode { client: ClientInfo { name: "Pixel".into(), kind: DeviceKind::Android } },
            ControlRequest::RequestCode { client: ClientInfo { name: "Mate".into(), kind: DeviceKind::Harmony } },
            ControlRequest::RequestCode { client: ClientInfo { name: "Mac".into(), kind: DeviceKind::Mac } },
            ControlRequest::RequestCode { client: ClientInfo { name: "PC".into(), kind: DeviceKind::Pc } },
            ControlRequest::PasskeyCommit { round: Integer(0), commitment: vec![1; 32] },
            ControlRequest::PasskeyReveal { round: Integer(19), nonce: vec![2; 32] },
            ControlRequest::Authenticate {
                password: "hunter2".into(),
                client: ClientInfo { name: "Pad".into(), kind: DeviceKind::Ipad },
            },
            ControlRequest::RequestPairing {},
            ControlRequest::FetchPreview {},
            ControlRequest::BeginSession { options: options(), role: SessionRole::Control },
            ControlRequest::BeginSession { options: SessionOptions { max_fps: Some(Integer(60)), ..options() }, role: SessionRole::Observe },
            ControlRequest::TakeControl {},
            ControlRequest::ResizeDisplay(size(1180, 2556)),
            ControlRequest::RequestKeyframe {},
            ControlRequest::SetMaxBitrate { bitrate: Integer(20_000_000), max_fps: None, frame_spread: Integer(1) },
            ControlRequest::SetMaxBitrate { bitrate: Integer(1_500_000), max_fps: Some(Integer(1)), frame_spread: Integer(4) },
            ControlRequest::SetFitsContent { fits: false },
            ControlRequest::Text("héllo".into()),
            ControlRequest::LeaveTextInput {},
            ControlRequest::FetchMenuBar {},
            ControlRequest::FetchMenu { source: MenuSource::Bar { pid: 501, index: Integer(2) } },
            ControlRequest::FetchMenu { source: MenuSource::Dock { path: "/Applications/Safari.app".into() } },
            ControlRequest::PressMenuItem { source: MenuSource::Bar { pid: 501, index: Integer(2) }, item: path(&[0, 3]) },
            ControlRequest::PressMenuItem {
                source: MenuSource::Dock { path: "/Applications/Safari.app".into() },
                item: path(&[7, 0]),
            },
            ControlRequest::FetchTouchBar {},
            ControlRequest::PressTouchBarItem { pid: 501, path: path(&[0]) },
            ControlRequest::FetchLauncher { cached_icons: vec!["/Applications/Safari.app".into()] },
            ControlRequest::OpenApp { path: "/Applications/Safari.app".into() },
            ControlRequest::ShowWindow { id: 42 },
            ControlRequest::CloseWindow { id: Some(42) },
            ControlRequest::CloseWindow { id: None },
            ControlRequest::Unlock { password: "hunter2".into(), target: UnlockTarget::Screen },
            ControlRequest::Unlock { password: "hunter2".into(), target: UnlockTarget::Prompt },
            ControlRequest::SetAudio { on: false },
            ControlRequest::CaptureFailed { reason: CaptureFailure::Denied },
            ControlRequest::CaptureFailed { reason: CaptureFailure::Background },
            ControlRequest::CaptureFailed { reason: CaptureFailure::Busy },
            ControlRequest::CaptureFailed { reason: CaptureFailure::Thermal },
            ControlRequest::CaptureFailed { reason: CaptureFailure::Off },
            ControlRequest::SetTouchBarValue { pid: 501, path: path(&[0, 2]), value: 0.5 },
            ControlRequest::FetchThreads { provider: None },
            ControlRequest::FetchThreads { provider: Some("codex".into()) },
            ControlRequest::StartThread { provider: "codex".into(), cwd: None },
            ControlRequest::StartThread { provider: "claude".into(), cwd: Some("/tmp".into()) },
            thread(ThreadAction::Watch {}),
            thread(ThreadAction::Unwatch {}),
            thread(ThreadAction::Prompt {
                text: "fix it".into(),
                images: vec![vec![0x89, 0x50], Vec::new()],
                settings: AgentSettings {
                    model: Some("gpt-5".into()),
                    effort: Some("high".into()),
                    tier: None,
                    approval: Some(Approval::OnRequest),
                },
            }),
            thread(ThreadAction::Answer {
                request: "req_1".into(),
                decision: Decision::Deny,
                text: Some("use the other file".into()),
                answers: vec![vec!["yes".into()], Vec::new()],
            }),
            thread(ThreadAction::Answer {
                request: "req_2".into(),
                decision: Decision::AllowAlways,
                text: None,
                answers: Vec::new(),
            }),
            thread(ThreadAction::Interrupt {}),
            thread(ThreadAction::Rename { title: "Build".into() }),
            thread(ThreadAction::Fork {}),
            thread(ThreadAction::Revert { before_item: "item_4".into() }),
            thread(ThreadAction::Compact {}),
            thread(ThreadAction::Review { target: AgentReviewTarget { kind: ReviewKind::Branch, text: Some("main".into()) } }),
            thread(ThreadAction::FetchImage { path: "/tmp/a.png".into() }),
            thread(ThreadAction::TerminalInput { item: "cmd_1".into(), text: "y\n".into() }),
            ControlRequest::FetchModels { provider: "codex".into() },
            ControlRequest::Leave {},
            ControlRequest::SetPasteboard { text: "从手机复制".into() },
            ControlRequest::BridgeDevice(PairingAdvert {
                name: "6A1C2E0B-5D7F-4E8A-9B3C-2F1D0E4A7C9B".into(),
                port: 49152,
                txt: vec!["identifier=6A1C2E0B-5D7F-4E8A-9B3C-2F1D0E4A7C9B".into(), "authTag=k3Vq9xZa".into(), "ver=26".into()],
            }),
        ]
    }

    fn all_responses() -> Vec<ControlResponse> {
        let button = TouchBarButton {
            path: path(&[0, 0]),
            title: Some("Play".into()),
            symbol: Some("play.fill".into()),
            color: Some(0xFF2600),
            is_enabled: true,
            is_selected: true,
        };
        vec![
            ControlResponse::Hello {
                host: HostInfo {
                    computer_name: "Studio".into(),
                    platform: HostPlatform::Macos,
                    version: "0.1.7".into(),
                    features: vec![HostFeature::Launcher, HostFeature::MenuBar, HostFeature::TouchBar, HostFeature::TextInput, HostFeature::Unlock, HostFeature::Audio, HostFeature::Camera],
                    agent_providers: vec!["codex".into()],
                    controller: Some("iPad".into()),
                    locked: Some(user()),
                    update: Some("0.1.8".into()),
                },
            },
            ControlResponse::PairingRequired {},
            ControlResponse::PasswordRequired { user: user() },
            ControlResponse::PasswordRejected {},
            ControlResponse::EnterCode {},
            ControlResponse::PasskeyCommit { round: Integer(3), commitment: vec![3; 32] },
            ControlResponse::PasskeyReveal { round: Integer(3), nonce: vec![4; 32] },
            ControlResponse::CodeRejected { reason: CodeRejection::Wrong },
            ControlResponse::CodeRejected { reason: CodeRejection::TooSoon },
            ControlResponse::AuthenticationFailed { reason: AuthenticationFailure::WrongPassword },
            ControlResponse::AuthenticationFailed { reason: AuthenticationFailure::Denied },
            ControlResponse::AuthenticationFailed { reason: AuthenticationFailure::CodesUsedUp },
            ControlResponse::AuthenticationFailed { reason: AuthenticationFailure::PairingClosed },
            ControlResponse::AuthenticationFailed { reason: AuthenticationFailure::PasswordLocked },
            ControlResponse::AuthenticationFailed { reason: AuthenticationFailure::PasswordBusy },
            ControlResponse::SessionReady {
                display: size(1180, 2556),
                video_codec: VideoCodec::Hevc,
                audio_codec: AudioCodec::Opus,
            },
            ControlResponse::Controller { controller: Controller::You {}, shows_window: true },
            ControlResponse::Controller { controller: Controller::Nobody {}, shows_window: false },
            ControlResponse::Controller { controller: Controller::Other { name: "iPad".into() }, shows_window: false },
            ControlResponse::SessionFailed { failure: Failure::UnsupportedCodecs {} },
            ControlResponse::SessionFailed { failure: Failure::Other { detail: "No".into() } },
            ControlResponse::Display(size(100, 200)),
            ControlResponse::Quality(StreamQuality {
                    bitrate: Integer(1),
                    fps: Integer(60),
                    full_chroma: false,
                    scale: 0.75,
                    hdr: true,
                    size: size(1200, 900),
            }),
            ControlResponse::MenuBar(MenuBar { pid: 501, app_name: None, titles: vec!["Apple".into(), "Finder".into()] }),
            ControlResponse::Menu {
                source: MenuSource::Bar { pid: 501, index: Integer(1) },
                items: vec![MenuItem {
                    title: "View".into(),
                    is_enabled: true,
                    mark: Some("✓".into()),
                    shortcut: Some("⌥⌘N".into()),
                    submenu: Some(vec![MenuItem { title: String::new(), is_enabled: false, mark: None, shortcut: None, submenu: None }]),
                }],
            },
            ControlResponse::MenuFailed { failure: Failure::Changed {} },
            ControlResponse::Launcher {
                contents: LauncherContents {
                    windows: vec![LauncherWindow {
                        id: 7,
                        pid: 501,
                        title: "Doc".into(),
                        app_name: "Pages".into(),
                        app_path: Some("/Applications/Pages.app".into()),
                        width: 800.0,
                        height: 600.5,
                    }],
                    dock: vec![DockApp {
                        path: "/Applications/Mail.app".into(),
                        name: "Mail".into(),
                        is_running: true,
                        badge: Some("3".into()),
                    }],
                    apps: vec![],
                    notice: Some(Failure::ScreenRecording {}),
                },
            },
            ControlResponse::Launched {},
            ControlResponse::LaunchFailed { failure: Failure::OpenFailed { detail: "No".into() } },
            ControlResponse::AwaitingWindow { app_name: "Notes".into() },
            ControlResponse::NoWindowOpened {},
            ControlResponse::WindowClosed {},
            ControlResponse::CloseFailed { failure: Failure::StillOpen {} },
            ControlResponse::TouchBar {
                pid: 501,
                items: vec![
                    TouchBarItem::Buttons(vec![button.clone()]),
                    TouchBarItem::Scrubber { id: path(&[0, 1]), items: vec![button] },
                    TouchBarItem::Slider(TouchBarSlider {
                            path: path(&[0, 2]),
                            title: Some("Red".into()),
                            symbol: None,
                            value: 0.5,
                            color: Some(0xFF383C),
                            is_enabled: true,
                    }),
                ],
            },
            ControlResponse::TouchBarFailed { failure: Failure::NotResponding {} },
            ControlResponse::TextInputFocus { state: Some(TextInputState { frame: CgRect(rect()), caret: Some(CgRect(rect())) }) },
            ControlResponse::TextInputFocus { state: None },
            ControlResponse::TextInputMoved { state: TextInputState { frame: CgRect(rect()), caret: None } },
            ControlResponse::ScreenLock { user: Some(MacUser { picture: None, ..user() }) },
            ControlResponse::ScreenLock { user: None },
            ControlResponse::UnlockFailed { reason: UnlockFailure::WrongPassword },
            ControlResponse::UnlockFailed { reason: UnlockFailure::TooManyAttempts },
            ControlResponse::UnlockFailed { reason: UnlockFailure::PromptGone },
            ControlResponse::CaptureWanted {
                camera: Some(CameraWant {
                    size: size(1280, 720),
                    fps: 30,
                    codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                }),
            },
            ControlResponse::CaptureWanted { camera: None },
            ControlResponse::RequestCameraKeyframe {},
            ControlResponse::Menu {
                source: MenuSource::Dock { path: "/Applications/Safari.app".into() },
                items: vec![MenuItem { title: "Quit".into(), is_enabled: true, mark: None, shortcut: None, submenu: None }],
            },
            ControlResponse::CloseButton { rect: Some(rect()) },
            ControlResponse::CloseButton { rect: None },
            ControlResponse::Threads { threads: vec![agent_thread()] },
            ControlResponse::ThreadUpdate {
                thread: agent_thread(),
                reset: false,
                items: vec![
                    agent_item(),
                    AgentItem {
                        id: "item_2".into(),
                        kind: ItemKind::Todo,
                        state: ItemState::Done,
                        text: "Plan".into(),
                        detail: None,
                        output: None,
                        files: vec!["Pinnace.swift".into()],
                        images: vec!["/tmp/a.png".into()],
                        exit_code: None,
                        todos: vec![AgentTodo { text: "Write the test".into(), state: ItemState::Pending }],
                    },
                ],
            },
            ControlResponse::ThreadStarted { thread: agent_thread() },
            ControlResponse::Models {
                provider: "codex".into(),
                models: vec![AgentModel {
                    id: "gpt-5".into(),
                    name: "GPT-5".into(),
                    detail: Some("Balanced".into()),
                    is_default: true,
                    efforts: vec!["low".into(), "high".into()],
                    default_effort: Some("low".into()),
                    tiers: vec![AgentTier { id: "fast".into(), name: "Fast".into(), detail: None }],
                    default_tier: None,
                }],
            },
            ControlResponse::ThreadError {
                provider: "codex".into(),
                id: Some("thr_1".into()),
                failure: Failure::ReadOnly {},
            },
            ControlResponse::ThreadError { provider: "claude".into(), id: None, failure: Failure::RequestGone {} },
            ControlResponse::AuthPrompt { text: Some("“Safari”正在尝试自动填充密码。".into()) },
            ControlResponse::AuthPrompt { text: None },
            ControlResponse::Pasteboard { text: "Copied on the Mac".into() },
        ]
    }

    #[test]
    fn every_request_round_trips_as_one_entry_map() {
        for request in all_requests() {
            let bytes = request.encode();
            assert_eq!(bytes[0], 0xA1, "{request:?}");
            assert_eq!(ControlRequest::decode(&bytes).unwrap(), request);
        }
    }

    #[test]
    fn every_response_round_trips_as_one_entry_map() {
        for response in all_responses() {
            let bytes = response.encode();
            assert_eq!(bytes[0], 0xA1, "{response:?}");
            assert_eq!(ControlResponse::decode(&bytes).unwrap(), response);
        }
    }

    #[test]
    fn fieldless_messages_are_an_index_and_an_empty_map() {
        assert_eq!(ControlRequest::TakeControl {}.encode(), [0xA1, 0x07, 0xA0]);
        assert_eq!(ControlRequest::Leave {}.encode(), [0xA1, 0x18, 0x1F, 0xA0]);
        assert_eq!(ControlRequest::decode(&[0xA1, 0x07, 0xA0]).unwrap(), ControlRequest::TakeControl {});
        assert_eq!(ControlRequest::decode(&[0xA1, 0x18, 0x1F, 0xA0]).unwrap(), ControlRequest::Leave {});
    }

    #[test]
    fn fields_are_keyed_by_declaration_order() {
        let resize = ControlRequest::ResizeDisplay(size(1180, 2556));
        assert_eq!(
            resize.encode(),
            [0xA1, 0x08, 0xA1, 0x00, 0xA2, 0x00, 0x19, 0x04, 0x9C, 0x01, 0x19, 0x09, 0xFC]
        );
    }

    #[test]
    fn failures_are_cases_not_text() {
        let menu = ControlResponse::MenuFailed { failure: Failure::Accessibility {} };
        assert_eq!(menu.encode(), [0xA1, 0x10, 0xA1, 0x00, 0xA1, 0x00, 0xA0]);
        let other = ControlResponse::MenuFailed { failure: Failure::Other { detail: "x".into() } };
        assert_eq!(other.encode(), [0xA1, 0x10, 0xA1, 0x00, 0xA1, 0x14, 0xA1, 0x00, 0x61, b'x']);
        // Text where a failure goes is a protocol error.
        assert!(ControlResponse::decode(&[0xA1, 0x10, 0xA1, 0x00, 0x61, b'x']).is_err());
    }

    #[test]
    fn controller_cases_are_indexed_you_other_nobody() {
        let you = ControlResponse::Controller { controller: Controller::You {}, shows_window: true };
        assert_eq!(you.encode(), [0xA1, 0x0A, 0xA2, 0x00, 0xA1, 0x00, 0xA0, 0x01, 0xF5]);
        let nobody = ControlResponse::Controller { controller: Controller::Nobody {}, shows_window: false };
        assert_eq!(nobody.encode(), [0xA1, 0x0A, 0xA2, 0x00, 0xA1, 0x02, 0xA0, 0x01, 0xF4]);
        let other = ControlResponse::Controller { controller: Controller::Other { name: "iPad".into() }, shows_window: false };
        assert_eq!(other.encode(), [0xA1, 0x0A, 0xA2, 0x00, 0xA1, 0x01, 0xA1, 0x00, 0x64, 0x69, 0x50, 0x61, 0x64, 0x01, 0xF4]);
    }

    #[test]
    fn byte_fields_are_byte_strings() {
        let commit = ControlRequest::PasskeyCommit { round: Integer(1), commitment: vec![0xFB, 0xFF] };
        assert_eq!(commit.encode(), [0xA1, 0x01, 0xA2, 0x00, 0x01, 0x01, 0x42, 0xFB, 0xFF]);
    }

    #[test]
    fn byte_lists_are_lists_of_byte_strings() {
        let prompt = thread(ThreadAction::Prompt {
            text: String::new(),
            images: vec![vec![0xFB, 0xFF]],
            settings: AgentSettings { model: None, effort: None, tier: None, approval: None },
        });
        let bytes = prompt.encode();
        assert!(bytes.windows(4).any(|window| window == [0x81, 0x42, 0xFB, 0xFF]));
    }

    #[test]
    fn a_thread_action_and_a_menu_source_are_messages_of_their_own() {
        let watch = ControlRequest::Thread { provider: "c".into(), id: "t".into(), action: ThreadAction::Watch {} };
        assert_eq!(watch.encode(), [0xA1, 0x18, 0x1D, 0xA3, 0x00, 0x61, b'c', 0x01, 0x61, b't', 0x02, 0xA1, 0x00, 0xA0]);
        let dock = ControlRequest::FetchMenu { source: MenuSource::Dock { path: "/A".into() } };
        assert_eq!(dock.encode(), [0xA1, 0x0F, 0xA1, 0x00, 0xA1, 0x01, 0xA1, 0x00, 0x62, b'/', b'A']);
    }

    #[test]
    fn an_unlocked_screen_is_a_lock_without_a_user() {
        assert_eq!(ControlResponse::ScreenLock { user: None }.encode(), [0xA1, 0x18, 0x1C, 0xA0]);
    }

    #[test]
    fn requests_are_allowed_only_in_their_phases() {
        use RelayPhase::*;
        let phases = |request: ControlRequest| request.phases();
        assert_eq!(phases(ControlRequest::PasskeyCommit { round: Integer(0), commitment: Vec::new() }), [Admission]);
        assert_eq!(phases(ControlRequest::RequestPairing {}), [Admission, Admitted]);
        assert_eq!(phases(ControlRequest::BeginSession { options: options(), role: SessionRole::Control }), [Admitted]);
        assert_eq!(phases(ControlRequest::Leave {}), [Admitted, Starting, Session]);
        assert_eq!(phases(ControlRequest::FetchPreview {}), [Admitted, Session]);
        assert_eq!(phases(thread(ThreadAction::Interrupt {})), [Admitted, Session]);
        assert_eq!(phases(ControlRequest::ResizeDisplay(size(1, 1))), [Session]);
        let press = ControlRequest::PressMenuItem { source: MenuSource::Dock { path: "/A".into() }, item: Vec::new() };
        assert_eq!(phases(press), [Session]);
    }

    #[test]
    fn absent_fields_are_left_out_and_null_is_refused() {
        let focus = ControlResponse::TextInputFocus { state: None };
        assert_eq!(focus.encode(), [0xA1, 0x18, 0x1A, 0xA0]);
        assert_eq!(ControlResponse::decode(&[0xA1, 0x18, 0x1A, 0xA0]).unwrap(), focus);
        assert!(ControlResponse::decode(&[0xA1, 0x18, 0x1A, 0xA1, 0x00, 0xF6]).is_err());
    }

    #[test]
    fn integers_do_not_stand_in_for_floats() {
        let moved = ControlResponse::TextInputMoved {
            state: TextInputState { frame: CgRect(WireRect { x: 1.0, y: 2.0, width: 3.0, height: 4.0 }), caret: None },
        };
        assert_eq!(ControlResponse::decode(&moved.encode()).unwrap(), moved);
        let integral = [0xA1, 0x18, 0x1B, 0xA1, 0x00, 0xA1, 0x00, 0xA4, 0x00, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03, 0x04];
        assert!(ControlResponse::decode(&integral).is_err());
        assert!(ControlResponse::decode(&[0xA1, 0x18, 0x1B, 0xA1, 0x00, 0xA1, 0x00]).is_err());
    }

    #[test]
    fn unknown_fields_and_messages_are_errors() {
        assert!(ControlRequest::decode(&[0xA1, 0x07, 0xA1, 0x00, 0x01]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x18, 0x63, 0xA0]).is_err());
        assert!(ControlResponse::decode(&[0xA1, 0x18, 0x1A, 0xA1, 0x05, 0xF6]).is_err());
    }

    #[test]
    fn unnamed_fields_are_keyed_from_zero() {
        assert_eq!(ControlRequest::Text("a".into()).encode(), [0xA1, 0x0C, 0xA1, 0x00, 0x61, b'a']);
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0xA1, 0x01, 0x61, b'a']).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0xA2, 0x00, 0x61, b'a', 0x01, 0x61, b'b']).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0xA0]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0x61, b'a']).is_err());
    }

    #[test]
    fn exactly_one_entry() {
        assert!(ControlRequest::decode(&[0xA2, 0x07, 0xA0, 0x08, 0xA0]).is_err());
        assert!(ControlRequest::decode(&[0xA0]).is_err());
    }

    #[test]
    fn missing_fields_and_wrong_types_are_errors() {
        assert!(ControlRequest::decode(&[0xA1, 0x08, 0xA1, 0x00, 0xA1, 0x00, 0x19, 0x04, 0x9C]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x08, 0xA1, 0x00, 0xA2, 0x00, 0xF9, 0x3C, 0x00, 0x01, 0x19, 0x09, 0xFC]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x08, 0xA1, 0x00, 0xA2, 0x00, 0xF6, 0x01, 0x19, 0x09, 0xFC]).is_err());
        // An array doesn't stand in for a map of fields, nor a byte string for text.
        assert!(ControlRequest::decode(&[0xA1, 0x07, 0x80]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x08, 0xA1, 0x00, 0x82, 0x19, 0x04, 0x9C, 0x19, 0x09, 0xFC]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0xA1, 0x00, 0x41, 0x61]).is_err());
        // A case's one unnamed field is keyed 0, and alone.
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0xA1, 0x01, 0x61, 0x61]).is_err());
        assert!(ControlRequest::decode(&[0xA1, 0x0C, 0xA2, 0x00, 0x61, 0x61, 0x01, 0x61, 0x61]).is_err());
    }

    #[test]
    fn text_keeps_its_bytes_and_fields_come_in_order() {
        // A byte order mark is part of the text, kept rather than stripped, so the text has one form.
        let bom = [0xA1, 0x00, 0xA1, 0x00, 0xA2, 0x00, 0x63, 0xEF, 0xBB, 0xBF, 0x01, 0x00];
        assert_eq!(
            ControlRequest::decode(&bom).unwrap(),
            ControlRequest::RequestCode { client: ClientInfo { name: "\u{FEFF}".into(), kind: DeviceKind::Iphone } }
        );
        assert!(ControlRequest::decode(&[0xA1, 0x08, 0xA1, 0x00, 0xA2, 0x01, 0x19, 0x09, 0xFC, 0x00, 0x19, 0x04, 0x9C]).is_err());
    }

    #[test]
    fn an_unknown_field_inside_a_model_is_refused() {
        let mut hello = vec![0xA1, 0x00, 0xA1, 0x00, 0xA5, 0x00, 0x66];
        hello.extend_from_slice(b"Studio");
        hello.extend([0x01, 0x00, 0x02, 0x65]);
        hello.extend_from_slice(b"0.1.7");
        hello.extend([0x03, 0x81, 0x00, 0x04, 0x80]);
        assert_eq!(
            ControlResponse::decode(&hello).unwrap(),
            ControlResponse::Hello {
                host: HostInfo {
                    computer_name: "Studio".into(),
                    platform: HostPlatform::Macos,
                    version: "0.1.7".into(),
                    features: vec![HostFeature::Launcher],
                    agent_providers: Vec::new(),
                    controller: None,
                    locked: None,
                    update: None,
                },
            }
        );
        let mut unknown = hello.clone();
        unknown[4] = 0xA6;
        unknown.extend([0x09, 0x02]);
        assert!(ControlResponse::decode(&unknown).is_err());
    }

    #[test]
    fn an_array_claiming_a_million_items_that_never_come_is_refused() {
        assert!(ControlRequest::decode(&[0xA1, 0x13, 0xA1, 0x00, 0x9A, 0x00, 0x0F, 0x42, 0x40]).is_err());
    }

}
