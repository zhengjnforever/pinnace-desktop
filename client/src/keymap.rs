use egui::{Key, Modifiers};

// Standard X11 keysyms (matches macOS PinnaceHostKit KeyInjector expectations)
pub const XK_BACKSPACE: u32 = 0xFF08;
pub const XK_TAB: u32 = 0xFF09;
pub const XK_RETURN: u32 = 0xFF0D;
pub const XK_ESCAPE: u32 = 0xFF1B;
pub const XK_DELETE: u32 = 0xFFFF;

pub const XK_HOME: u32 = 0xFF50;
pub const XK_LEFT: u32 = 0xFF51;
pub const XK_UP: u32 = 0xFF52;
pub const XK_RIGHT: u32 = 0xFF53;
pub const XK_DOWN: u32 = 0xFF54;
pub const XK_PAGE_UP: u32 = 0xFF55;
pub const XK_PAGE_DOWN: u32 = 0xFF56;
pub const XK_END: u32 = 0xFF57;
pub const XK_INSERT: u32 = 0xFF63;

pub const XK_F1: u32 = 0xFFBE;
pub const XK_SHIFT_L: u32 = 0xFFE1;
pub const XK_CONTROL_L: u32 = 0xFFE3;
pub const XK_ALT_L: u32 = 0xFFE9;
pub const XK_SUPER_L: u32 = 0xFFEB;

#[derive(Debug, Clone, Copy, Default)]
pub struct KeyMapOptions {
    pub swap_ctrl_cmd: bool,
    pub swap_alt_option: bool,
}

/// Tracks currently pressed modifier keys on the remote Mac so we only emit state transitions.
#[derive(Debug, Default, Clone, Copy)]
pub struct ModifierState {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub super_key: bool,
}

impl ModifierState {
    /// Computes the sequence of `(keysym, down)` modifier transitions needed to match `mods`.
    pub fn sync(&mut self, mods: Modifiers, opts: KeyMapOptions) -> Vec<(u32, bool)> {
        let mut events = Vec::new();

        // On Windows/Linux, egui sets `mods.ctrl` for Ctrl and `mods.mac_cmd` is false.
        // On macOS, egui sets `mods.mac_cmd` for Cmd and `mods.ctrl` for Control.
        let local_ctrl = mods.ctrl;
        let local_super = mods.mac_cmd || (mods.command && !mods.ctrl);
        let local_alt = mods.alt;
        let local_shift = mods.shift;

        let (remote_ctrl, remote_super) = if opts.swap_ctrl_cmd {
            (local_super, local_ctrl)
        } else {
            (local_ctrl, local_super)
        };
        let remote_alt = if opts.swap_alt_option { local_super } else { local_alt };

        if remote_shift_changed(&mut self.shift, local_shift) {
            events.push((XK_SHIFT_L, self.shift));
        }
        if remote_shift_changed(&mut self.ctrl, remote_ctrl) {
            events.push((XK_CONTROL_L, self.ctrl));
        }
        if remote_shift_changed(&mut self.alt, remote_alt) {
            events.push((XK_ALT_L, self.alt));
        }
        if remote_shift_changed(&mut self.super_key, remote_super) {
            events.push((XK_SUPER_L, self.super_key));
        }

        events
    }

    pub fn release_all(&mut self) -> Vec<(u32, bool)> {
        let mut events = Vec::new();
        if self.shift {
            self.shift = false;
            events.push((XK_SHIFT_L, false));
        }
        if self.ctrl {
            self.ctrl = false;
            events.push((XK_CONTROL_L, false));
        }
        if self.alt {
            self.alt = false;
            events.push((XK_ALT_L, false));
        }
        if self.super_key {
            self.super_key = false;
            events.push((XK_SUPER_L, false));
        }
        events
    }
}

fn remote_shift_changed(current: &mut bool, target: bool) -> bool {
    if *current != target {
        *current = target;
        true
    } else {
        false
    }
}

/// Maps an `egui::Key` to its X11 keysym (`u32`).
pub fn egui_key_to_x11_keysym(key: Key, shift: bool) -> Option<u32> {
    let ch = |lo: u8, hi: u8| u32::from(if shift { hi } else { lo });
    let sym = match key {
        Key::ArrowDown => XK_DOWN,
        Key::ArrowLeft => XK_LEFT,
        Key::ArrowRight => XK_RIGHT,
        Key::ArrowUp => XK_UP,
        Key::Escape => XK_ESCAPE,
        Key::Tab => XK_TAB,
        Key::Backspace => XK_BACKSPACE,
        Key::Enter => XK_RETURN,
        Key::Space => 0x0020,
        Key::Insert => XK_INSERT,
        Key::Delete => XK_DELETE,
        Key::Home => XK_HOME,
        Key::End => XK_END,
        Key::PageUp => XK_PAGE_UP,
        Key::PageDown => XK_PAGE_DOWN,

        Key::Colon => b':' as u32,
        Key::Comma => ch(b',', b'<'),
        Key::Backslash => ch(b'\\', b'|'),
        Key::Pipe => b'|' as u32,
        Key::Slash => ch(b'/', b'?'),
        Key::Questionmark => b'?' as u32,
        Key::Exclamationmark => b'!' as u32,
        Key::OpenBracket => ch(b'[', b'{'),
        Key::CloseBracket => ch(b']', b'}'),
        Key::OpenCurlyBracket => b'{' as u32,
        Key::CloseCurlyBracket => b'}' as u32,
        Key::Backtick => ch(b'`', b'~'),
        Key::Minus => ch(b'-', b'_'),
        Key::Period => ch(b'.', b'>'),
        Key::Plus => b'+' as u32,
        Key::Equals => ch(b'=', b'+'),
        Key::Semicolon => ch(b';', b':'),
        Key::Quote => ch(b'\'', b'"'),

        Key::Num0 => ch(b'0', b')'),
        Key::Num1 => ch(b'1', b'!'),
        Key::Num2 => ch(b'2', b'@'),
        Key::Num3 => ch(b'3', b'#'),
        Key::Num4 => ch(b'4', b'$'),
        Key::Num5 => ch(b'5', b'%'),
        Key::Num6 => ch(b'6', b'^'),
        Key::Num7 => ch(b'7', b'&'),
        Key::Num8 => ch(b'8', b'*'),
        Key::Num9 => ch(b'9', b'('),

        Key::A => ch(b'a', b'A'),
        Key::B => ch(b'b', b'B'),
        Key::C => ch(b'c', b'C'),
        Key::D => ch(b'd', b'D'),
        Key::E => ch(b'e', b'E'),
        Key::F => ch(b'f', b'F'),
        Key::G => ch(b'g', b'G'),
        Key::H => ch(b'h', b'H'),
        Key::I => ch(b'i', b'I'),
        Key::J => ch(b'j', b'J'),
        Key::K => ch(b'k', b'K'),
        Key::L => ch(b'l', b'L'),
        Key::M => ch(b'm', b'M'),
        Key::N => ch(b'n', b'N'),
        Key::O => ch(b'o', b'O'),
        Key::P => ch(b'p', b'P'),
        Key::Q => ch(b'q', b'Q'),
        Key::R => ch(b'r', b'R'),
        Key::S => ch(b's', b'S'),
        Key::T => ch(b't', b'T'),
        Key::U => ch(b'u', b'U'),
        Key::V => ch(b'v', b'V'),
        Key::W => ch(b'w', b'W'),
        Key::X => ch(b'x', b'X'),
        Key::Y => ch(b'y', b'Y'),
        Key::Z => ch(b'z', b'Z'),

        Key::F1 => XK_F1,
        Key::F2 => XK_F1 + 1,
        Key::F3 => XK_F1 + 2,
        Key::F4 => XK_F1 + 3,
        Key::F5 => XK_F1 + 4,
        Key::F6 => XK_F1 + 5,
        Key::F7 => XK_F1 + 6,
        Key::F8 => XK_F1 + 7,
        Key::F9 => XK_F1 + 8,
        Key::F10 => XK_F1 + 9,
        Key::F11 => XK_F1 + 10,
        Key::F12 => XK_F1 + 11,
        _ => return None,
    };
    Some(sym)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_keys() {
        assert_eq!(egui_key_to_x11_keysym(Key::A, false), Some(b'a' as u32));
        assert_eq!(egui_key_to_x11_keysym(Key::A, true), Some(b'A' as u32));
        assert_eq!(egui_key_to_x11_keysym(Key::Enter, false), Some(XK_RETURN));
        assert_eq!(egui_key_to_x11_keysym(Key::Escape, false), Some(XK_ESCAPE));
        assert_eq!(egui_key_to_x11_keysym(Key::F12, false), Some(XK_F1 + 11));
    }

    #[test]
    fn swaps_ctrl_and_cmd_on_windows_mode() {
        let mut st = ModifierState::default();
        let opts = KeyMapOptions { swap_ctrl_cmd: true, swap_alt_option: false };
        let mods = Modifiers { ctrl: true, ..Default::default() };
        let evs = st.sync(mods, opts);
        assert_eq!(evs, vec![(XK_SUPER_L, true)]);
        let rel = st.release_all();
        assert_eq!(rel, vec![(XK_SUPER_L, false)]);
    }
}
