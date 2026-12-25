//! macOS CGEvent input dispatch and complete kVK_* virtual keycode table.
//!
//! Virtual keycode and hotkey planning logic compiles and runs on all OSes; live CGEvent
//! injection is gated behind target_os = "macos" and fails closed if Accessibility TCC
//! permission is not granted.

use std::collections::HashSet;
use std::sync::Mutex;

use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

/// CGEventFlags modifier bitmasks (from CoreGraphics/CGEventTypes.h).
pub const FLAG_ALPHA_SHIFT: u64 = 0x0001_0000;
pub const FLAG_SHIFT: u64 = 0x0002_0000;
pub const FLAG_CONTROL: u64 = 0x0004_0000;
pub const FLAG_ALTERNATE: u64 = 0x0008_0000;
pub const FLAG_COMMAND: u64 = 0x0010_0000;
pub const FLAG_SECONDARY_FN: u64 = 0x0080_0000;

/// Selected ANSI macOS virtual keycodes (Carbon/Events.h kVK_*).
pub const KVK_ANSI_A: u16 = 0x00;
pub const KVK_ANSI_S: u16 = 0x01;
pub const KVK_ANSI_D: u16 = 0x02;
pub const KVK_ANSI_F: u16 = 0x03;
pub const KVK_ANSI_H: u16 = 0x04;
pub const KVK_ANSI_G: u16 = 0x05;
pub const KVK_ANSI_Z: u16 = 0x06;
pub const KVK_ANSI_X: u16 = 0x07;
pub const KVK_ANSI_C: u16 = 0x08;
pub const KVK_ANSI_V: u16 = 0x09;
pub const KVK_ANSI_B: u16 = 0x0B;
pub const KVK_ANSI_Q: u16 = 0x0C;
pub const KVK_ANSI_W: u16 = 0x0D;
pub const KVK_ANSI_E: u16 = 0x0E;
pub const KVK_ANSI_R: u16 = 0x0F;
pub const KVK_ANSI_Y: u16 = 0x10;
pub const KVK_ANSI_T: u16 = 0x11;
pub const KVK_ANSI_1: u16 = 0x12;
pub const KVK_ANSI_2: u16 = 0x13;
pub const KVK_ANSI_3: u16 = 0x14;
pub const KVK_ANSI_4: u16 = 0x15;
pub const KVK_ANSI_6: u16 = 0x16;
pub const KVK_ANSI_5: u16 = 0x17;
pub const KVK_ANSI_EQUAL: u16 = 0x18;
pub const KVK_ANSI_9: u16 = 0x19;
pub const KVK_ANSI_7: u16 = 0x1A;
pub const KVK_ANSI_MINUS: u16 = 0x1B;
pub const KVK_ANSI_8: u16 = 0x1C;
pub const KVK_ANSI_0: u16 = 0x1D;
pub const KVK_ANSI_RIGHT_BRACKET: u16 = 0x1E;
pub const KVK_ANSI_O: u16 = 0x1F;
pub const KVK_ANSI_U: u16 = 0x20;
pub const KVK_ANSI_LEFT_BRACKET: u16 = 0x21;
pub const KVK_ANSI_I: u16 = 0x22;
pub const KVK_ANSI_P: u16 = 0x23;
pub const KVK_RETURN: u16 = 0x24;
pub const KVK_ANSI_L: u16 = 0x25;
pub const KVK_ANSI_J: u16 = 0x26;
pub const KVK_ANSI_QUOTE: u16 = 0x27;
pub const KVK_ANSI_K: u16 = 0x28;
pub const KVK_ANSI_SEMICOLON: u16 = 0x29;
pub const KVK_ANSI_BACKSLASH: u16 = 0x2A;
pub const KVK_ANSI_COMMA: u16 = 0x2B;
pub const KVK_ANSI_SLASH: u16 = 0x2C;
pub const KVK_ANSI_N: u16 = 0x2D;
pub const KVK_ANSI_M: u16 = 0x2E;
pub const KVK_ANSI_PERIOD: u16 = 0x2F;
pub const KVK_TAB: u16 = 0x30;
pub const KVK_SPACE: u16 = 0x31;
pub const KVK_ANSI_GRAVE: u16 = 0x32;
pub const KVK_DELETE: u16 = 0x33;
pub const KVK_ESCAPE: u16 = 0x35;
pub const KVK_COMMAND: u16 = 0x37;
pub const KVK_SHIFT: u16 = 0x38;
pub const KVK_CAPS_LOCK: u16 = 0x39;
pub const KVK_OPTION: u16 = 0x3A;
pub const KVK_CONTROL: u16 = 0x3B;
pub const KVK_RIGHT_SHIFT: u16 = 0x3C;
pub const KVK_RIGHT_OPTION: u16 = 0x3D;
pub const KVK_RIGHT_CONTROL: u16 = 0x3E;
pub const KVK_FUNCTION: u16 = 0x3F;
pub const KVK_F5: u16 = 0x60;
pub const KVK_F6: u16 = 0x61;
pub const KVK_F7: u16 = 0x62;
pub const KVK_F3: u16 = 0x63;
pub const KVK_F8: u16 = 0x64;
pub const KVK_F9: u16 = 0x65;
pub const KVK_F11: u16 = 0x67;
pub const KVK_F10: u16 = 0x6D;
pub const KVK_F12: u16 = 0x6F;
pub const KVK_HOME: u16 = 0x73;
pub const KVK_PAGE_UP: u16 = 0x74;
pub const KVK_FORWARD_DELETE: u16 = 0x75;
pub const KVK_F4: u16 = 0x76;
pub const KVK_END: u16 = 0x77;
pub const KVK_F2: u16 = 0x78;
pub const KVK_PAGE_DOWN: u16 = 0x79;
pub const KVK_F1: u16 = 0x7A;
pub const KVK_LEFT_ARROW: u16 = 0x7B;
pub const KVK_RIGHT_ARROW: u16 = 0x7C;
pub const KVK_DOWN_ARROW: u16 = 0x7D;
pub const KVK_UP_ARROW: u16 = 0x7E;

/// Maps a human-readable key name to its macOS virtual keycode (kVK_*).
#[must_use]
pub fn key_name_to_vk(name: &str) -> Option<u16> {
    let norm = name.trim().to_ascii_lowercase();
    match norm.as_str() {
        "a" => Some(KVK_ANSI_A),
        "b" => Some(KVK_ANSI_B),
        "c" => Some(KVK_ANSI_C),
        "d" => Some(KVK_ANSI_D),
        "e" => Some(KVK_ANSI_E),
        "f" => Some(KVK_ANSI_F),
        "g" => Some(KVK_ANSI_G),
        "h" => Some(KVK_ANSI_H),
        "i" => Some(KVK_ANSI_I),
        "j" => Some(KVK_ANSI_J),
        "k" => Some(KVK_ANSI_K),
        "l" => Some(KVK_ANSI_L),
        "m" => Some(KVK_ANSI_M),
        "n" => Some(KVK_ANSI_N),
        "o" => Some(KVK_ANSI_O),
        "p" => Some(KVK_ANSI_P),
        "q" => Some(KVK_ANSI_Q),
        "r" => Some(KVK_ANSI_R),
        "s" => Some(KVK_ANSI_S),
        "t" => Some(KVK_ANSI_T),
        "u" => Some(KVK_ANSI_U),
        "v" => Some(KVK_ANSI_V),
        "w" => Some(KVK_ANSI_W),
        "x" => Some(KVK_ANSI_X),
        "y" => Some(KVK_ANSI_Y),
        "z" => Some(KVK_ANSI_Z),
        "0" => Some(KVK_ANSI_0),
        "1" => Some(KVK_ANSI_1),
        "2" => Some(KVK_ANSI_2),
        "3" => Some(KVK_ANSI_3),
        "4" => Some(KVK_ANSI_4),
        "5" => Some(KVK_ANSI_5),
        "6" => Some(KVK_ANSI_6),
        "7" => Some(KVK_ANSI_7),
        "8" => Some(KVK_ANSI_8),
        "9" => Some(KVK_ANSI_9),
        "-" | "minus" => Some(KVK_ANSI_MINUS),
        "=" | "equal" | "equals" => Some(KVK_ANSI_EQUAL),
        "[" | "leftbracket" => Some(KVK_ANSI_LEFT_BRACKET),
        "]" | "rightbracket" => Some(KVK_ANSI_RIGHT_BRACKET),
        "\\" | "backslash" => Some(KVK_ANSI_BACKSLASH),
        ";" | "semicolon" => Some(KVK_ANSI_SEMICOLON),
        "'" | "quote" | "apostrophe" => Some(KVK_ANSI_QUOTE),
        "," | "comma" => Some(KVK_ANSI_COMMA),
        "." | "period" => Some(KVK_ANSI_PERIOD),
        "/" | "slash" => Some(KVK_ANSI_SLASH),
        "`" | "grave" | "backtick" => Some(KVK_ANSI_GRAVE),
        "return" | "enter" => Some(KVK_RETURN),
        "tab" => Some(KVK_TAB),
        "space" | " " => Some(KVK_SPACE),
        "delete" | "backspace" => Some(KVK_DELETE),
        "forwarddelete" | "forward_delete" | "del" => Some(KVK_FORWARD_DELETE),
        "escape" | "esc" => Some(KVK_ESCAPE),
        "command" | "cmd" | "meta" | "super" => Some(KVK_COMMAND),
        "shift" | "leftshift" | "left_shift" => Some(KVK_SHIFT),
        "rightshift" | "right_shift" => Some(KVK_RIGHT_SHIFT),
        "capslock" | "caps_lock" => Some(KVK_CAPS_LOCK),
        "option" | "opt" | "alt" | "leftalt" | "left_alt" => Some(KVK_OPTION),
        "rightoption" | "right_option" | "rightalt" | "right_alt" => Some(KVK_RIGHT_OPTION),
        "control" | "ctrl" | "leftctrl" | "left_ctrl" => Some(KVK_CONTROL),
        "rightcontrol" | "right_control" | "rightctrl" | "right_ctrl" => Some(KVK_RIGHT_CONTROL),
        "fn" | "function" => Some(KVK_FUNCTION),
        "left" | "arrowleft" | "left_arrow" => Some(KVK_LEFT_ARROW),
        "right" | "arrowright" | "right_arrow" => Some(KVK_RIGHT_ARROW),
        "down" | "arrowdown" | "down_arrow" => Some(KVK_DOWN_ARROW),
        "up" | "arrowup" | "up_arrow" => Some(KVK_UP_ARROW),
        "home" => Some(KVK_HOME),
        "end" => Some(KVK_END),
        "pageup" | "page_up" => Some(KVK_PAGE_UP),
        "pagedown" | "page_down" => Some(KVK_PAGE_DOWN),
        "f1" => Some(KVK_F1),
        "f2" => Some(KVK_F2),
        "f3" => Some(KVK_F3),
        "f4" => Some(KVK_F4),
        "f5" => Some(KVK_F5),
        "f6" => Some(KVK_F6),
        "f7" => Some(KVK_F7),
        "f8" => Some(KVK_F8),
        "f9" => Some(KVK_F9),
        "f10" => Some(KVK_F10),
        "f11" => Some(KVK_F11),
        "f12" => Some(KVK_F12),
        _ => None,
    }
}

/// Maps a modifier key name to its CGEventFlags bitmask.
#[must_use]
pub fn modifier_name_to_flag(name: &str) -> Option<u64> {
    match name.trim().to_ascii_lowercase().as_str() {
        "command" | "cmd" | "meta" | "super" => Some(FLAG_COMMAND),
        "shift" | "leftshift" | "left_shift" | "rightshift" | "right_shift" => Some(FLAG_SHIFT),
        "control" | "ctrl" | "leftctrl" | "left_ctrl" | "rightctrl" | "right_ctrl" => {
            Some(FLAG_CONTROL)
        }
        "option" | "opt" | "alt" | "leftalt" | "left_alt" | "rightalt" | "right_alt" => {
            Some(FLAG_ALTERNATE)
        }
        "capslock" | "caps_lock" => Some(FLAG_ALPHA_SHIFT),
        "fn" | "function" => Some(FLAG_SECONDARY_FN),
        _ => None,
    }
}

/// A single virtual key step in a planned hotkey chord.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyStep {
    pub vk: u16,
    pub key_down: bool,
    pub flags: u64,
}

/// Deterministic press-then-reverse-release plan for a macOS hotkey chord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyPlan {
    pub flags: u64,
    pub steps: Vec<KeyStep>,
}

/// Builds a deterministic key-down / reverse-key-up plan for a hotkey chord.
pub fn plan_hotkey_sequence(keys: &[String]) -> Result<HotkeyPlan, DeskError> {
    if keys.is_empty() {
        return Err(DeskError::protocol(
            ErrorCode::DeskTargetNotFound,
            "hotkey requires at least one key",
        ));
    }

    let mut resolved = Vec::with_capacity(keys.len());
    let mut flags = 0u64;
    for key in keys {
        let vk = key_name_to_vk(key).ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                format!("unsupported macOS virtual key name: {key}"),
            )
        })?;
        if let Some(mask) = modifier_name_to_flag(key) {
            flags |= mask;
        }
        resolved.push((vk, modifier_name_to_flag(key)));
    }

    let mut steps = Vec::with_capacity(resolved.len() * 2);
    let mut active_flags = 0u64;
    for &(vk, mask) in &resolved {
        if let Some(m) = mask {
            active_flags |= m;
        }
        steps.push(KeyStep {
            vk,
            key_down: true,
            flags: active_flags,
        });
    }
    for &(vk, mask) in resolved.iter().rev() {
        if let Some(m) = mask {
            active_flags &= !m;
        }
        steps.push(KeyStep {
            vk,
            key_down: false,
            flags: active_flags,
        });
    }

    Ok(HotkeyPlan { flags, steps })
}

#[derive(Debug, Default)]
struct HeldState {
    keys: HashSet<u16>,
    mouse_buttons: HashSet<u32>,
    last_pos: (f64, f64),
}

/// Stateful macOS CGEvent input dispatcher that tracks held keys/buttons for safe release_all().
#[derive(Debug, Default)]
pub struct MacosInputDispatcher {
    held: Mutex<HeldState>,
}

impl MacosInputDispatcher {
    /// Creates a new CGEvent input dispatcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn require_accessibility() -> Result<(), DeskError> {
        #[cfg(target_os = "macos")]
        {
            if unsafe { crate::cf::AXIsProcessTrusted() == 0 } {
                return Err(DeskError::protocol(
                    ErrorCode::DeskPermissionMissing,
                    format!(
                        "macOS Accessibility permission is required for CGEvent input; grant access in {}",
                        crate::probe::ACCESSIBILITY_SETTINGS_PATH
                    ),
                ));
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "macOS CGEvent input is only available on macOS",
            ))
        }
    }

    /// Moves the pointer to logical coordinates (x, y).
    pub fn move_pointer(&self, x: f64, y: f64) -> Result<(), DeskError> {
        Self::require_accessibility()?;
        if let Ok(mut guard) = self.held.lock() {
            guard.last_pos = (x, y);
        }
        #[cfg(target_os = "macos")]
        {
            post_mouse_event(
                crate::cf::K_CG_EVENT_MOUSE_MOVED,
                x,
                y,
                crate::cf::K_CG_MOUSE_BUTTON_LEFT,
                1,
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (x, y);
            unreachable!()
        }
    }

    /// Performs a left click at logical coordinates (x, y).
    pub fn click(&self, x: f64, y: f64) -> Result<(), DeskError> {
        self.click_with_count(x, y, false, 1)
    }

    /// Performs a left double-click at logical coordinates (x, y).
    pub fn double_click(&self, x: f64, y: f64) -> Result<(), DeskError> {
        self.click_with_count(x, y, false, 2)
    }

    /// Performs a right click at logical coordinates (x, y).
    pub fn right_click(&self, x: f64, y: f64) -> Result<(), DeskError> {
        self.click_with_count(x, y, true, 1)
    }

    fn click_with_count(
        &self,
        x: f64,
        y: f64,
        right: bool,
        click_count: i64,
    ) -> Result<(), DeskError> {
        Self::require_accessibility()?;
        #[cfg(target_os = "macos")]
        {
            let (down_type, up_type, btn) = if right {
                (
                    crate::cf::K_CG_EVENT_RIGHT_MOUSE_DOWN,
                    crate::cf::K_CG_EVENT_RIGHT_MOUSE_UP,
                    crate::cf::K_CG_MOUSE_BUTTON_RIGHT,
                )
            } else {
                (
                    crate::cf::K_CG_EVENT_LEFT_MOUSE_DOWN,
                    crate::cf::K_CG_EVENT_LEFT_MOUSE_UP,
                    crate::cf::K_CG_MOUSE_BUTTON_LEFT,
                )
            };

            for state in 1..=click_count {
                if let Ok(mut guard) = self.held.lock() {
                    guard.last_pos = (x, y);
                    guard.mouse_buttons.insert(btn);
                }
                post_mouse_event(down_type, x, y, btn, state)?;
                post_mouse_event(up_type, x, y, btn, state)?;
                if let Ok(mut guard) = self.held.lock() {
                    guard.mouse_buttons.remove(&btn);
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (x, y, right, click_count);
            unreachable!()
        }
    }

    /// Performs a left-button drag from (from_x, from_y) to (to_x, to_y).
    pub fn drag(&self, from_x: f64, from_y: f64, to_x: f64, to_y: f64) -> Result<(), DeskError> {
        Self::require_accessibility()?;
        #[cfg(target_os = "macos")]
        {
            let btn = crate::cf::K_CG_MOUSE_BUTTON_LEFT;
            if let Ok(mut guard) = self.held.lock() {
                guard.last_pos = (from_x, from_y);
                guard.mouse_buttons.insert(btn);
            }
            post_mouse_event(
                crate::cf::K_CG_EVENT_LEFT_MOUSE_DOWN,
                from_x,
                from_y,
                btn,
                1,
            )?;
            post_mouse_event(crate::cf::K_CG_EVENT_LEFT_MOUSE_DRAGGED, to_x, to_y, btn, 1)?;
            if let Ok(mut guard) = self.held.lock() {
                guard.last_pos = (to_x, to_y);
            }
            post_mouse_event(crate::cf::K_CG_EVENT_LEFT_MOUSE_UP, to_x, to_y, btn, 1)?;
            if let Ok(mut guard) = self.held.lock() {
                guard.mouse_buttons.remove(&btn);
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (from_x, from_y, to_x, to_y);
            unreachable!()
        }
    }

    /// Dispatches a scroll wheel event at logical coordinates (x, y).
    pub fn scroll(&self, x: f64, y: f64, delta_x: i32, delta_y: i32) -> Result<(), DeskError> {
        Self::require_accessibility()?;
        self.move_pointer(x, y)?;
        #[cfg(target_os = "macos")]
        {
            use crate::cf::{
                CGEventCreateScrollWheelEvent2, CGEventPost, CfOwned, K_CG_HID_EVENT_TAP,
                K_CG_SCROLL_EVENT_UNIT_PIXEL,
            };
            let raw = unsafe {
                CGEventCreateScrollWheelEvent2(
                    std::ptr::null(),
                    K_CG_SCROLL_EVENT_UNIT_PIXEL,
                    2,
                    delta_y,
                    delta_x,
                    0,
                )
            };
            let ev = CfOwned::from_ptr(raw).ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "CGEventCreateScrollWheelEvent2 returned null",
                )
            })?;
            unsafe {
                CGEventPost(K_CG_HID_EVENT_TAP, ev.as_mut_ptr());
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (delta_x, delta_y);
            unreachable!()
        }
    }

    /// Presses and releases a single named key.
    pub fn key_press(&self, key: &str) -> Result<(), DeskError> {
        let plan = plan_hotkey_sequence(&[key.to_string()])?;
        self.execute_plan(&plan)
    }

    /// Presses and releases a hotkey chord (e.g., ["Command", "C"]).
    pub fn key_hotkey(&self, keys: &[String]) -> Result<(), DeskError> {
        let plan = plan_hotkey_sequence(keys)?;
        self.execute_plan(&plan)
    }

    fn execute_plan(&self, plan: &HotkeyPlan) -> Result<(), DeskError> {
        Self::require_accessibility()?;
        #[cfg(target_os = "macos")]
        {
            for step in &plan.steps {
                if let Ok(mut guard) = self.held.lock() {
                    if step.key_down {
                        guard.keys.insert(step.vk);
                    } else {
                        guard.keys.remove(&step.vk);
                    }
                }
                post_key_event(step.vk, step.key_down, step.flags)?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = plan;
            unreachable!()
        }
    }

    /// Types arbitrary UTF-8 text via CGEventKeyboardSetUnicodeString (UTF-16 chunks).
    pub fn type_text(&self, text: &str) -> Result<(), DeskError> {
        Self::require_accessibility()?;
        #[cfg(target_os = "macos")]
        {
            use crate::cf::{
                CGEventCreateKeyboardEvent, CGEventKeyboardSetUnicodeString, CGEventPost, CfOwned,
                K_CG_HID_EVENT_TAP,
            };

            let utf16: Vec<u16> = text.encode_utf16().collect();
            for chunk in utf16.chunks(16) {
                let down_raw = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, true) };
                let down = CfOwned::from_ptr(down_raw).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        "CGEventCreateKeyboardEvent (down) returned null",
                    )
                })?;
                unsafe {
                    CGEventKeyboardSetUnicodeString(down.as_mut_ptr(), chunk.len(), chunk.as_ptr());
                    CGEventPost(K_CG_HID_EVENT_TAP, down.as_mut_ptr());
                }

                let up_raw = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, false) };
                let up = CfOwned::from_ptr(up_raw).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        "CGEventCreateKeyboardEvent (up) returned null",
                    )
                })?;
                unsafe {
                    CGEventKeyboardSetUnicodeString(up.as_mut_ptr(), chunk.len(), chunk.as_ptr());
                    CGEventPost(K_CG_HID_EVENT_TAP, up.as_mut_ptr());
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = text;
            unreachable!()
        }
    }

    /// Releases all currently tracked held keys and mouse buttons.
    pub fn release_all(&self) -> Result<(), DeskError> {
        let (keys, buttons, pos) = match self.held.lock() {
            Ok(mut guard) => {
                let keys: Vec<u16> = guard.keys.drain().collect();
                let buttons: Vec<u32> = guard.mouse_buttons.drain().collect();
                let pos = guard.last_pos;
                (keys, buttons, pos)
            }
            Err(_) => return Ok(()),
        };

        #[cfg(target_os = "macos")]
        {
            if unsafe { crate::cf::AXIsProcessTrusted() != 0 } {
                for vk in keys {
                    let _ = post_key_event(vk, false, 0);
                }
                for btn in buttons {
                    let up_type = if btn == crate::cf::K_CG_MOUSE_BUTTON_RIGHT {
                        crate::cf::K_CG_EVENT_RIGHT_MOUSE_UP
                    } else {
                        crate::cf::K_CG_EVENT_LEFT_MOUSE_UP
                    };
                    let _ = post_mouse_event(up_type, pos.0, pos.1, btn, 1);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (keys, buttons, pos);
        }
        Ok(())
    }
}

impl Drop for MacosInputDispatcher {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

#[cfg(target_os = "macos")]
fn post_mouse_event(
    event_type: u32,
    x: f64,
    y: f64,
    button: u32,
    click_state: i64,
) -> Result<(), DeskError> {
    use crate::cf::{
        CGEventCreateMouseEvent, CGEventPost, CGEventSetIntegerValueField, CGPoint, CfOwned,
        K_CG_HID_EVENT_TAP, K_CG_MOUSE_EVENT_CLICK_STATE,
    };

    let raw =
        unsafe { CGEventCreateMouseEvent(std::ptr::null(), event_type, CGPoint { x, y }, button) };
    let ev = CfOwned::from_ptr(raw).ok_or_else(|| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "CGEventCreateMouseEvent returned null",
        )
    })?;
    unsafe {
        if click_state > 1 {
            CGEventSetIntegerValueField(ev.as_mut_ptr(), K_CG_MOUSE_EVENT_CLICK_STATE, click_state);
        }
        CGEventPost(K_CG_HID_EVENT_TAP, ev.as_mut_ptr());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn post_key_event(vk: u16, key_down: bool, flags: u64) -> Result<(), DeskError> {
    use crate::cf::{
        CGEventCreateKeyboardEvent, CGEventPost, CGEventSetFlags, CfOwned, K_CG_HID_EVENT_TAP,
    };

    let raw = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), vk, key_down) };
    let ev = CfOwned::from_ptr(raw).ok_or_else(|| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "CGEventCreateKeyboardEvent returned null",
        )
    })?;
    unsafe {
        if flags != 0 {
            CGEventSetFlags(ev.as_mut_ptr(), flags);
        }
        CGEventPost(K_CG_HID_EVENT_TAP, ev.as_mut_ptr());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keycode_table_covers_core_keys_and_modifiers() {
        assert_eq!(key_name_to_vk("a"), Some(KVK_ANSI_A));
        assert_eq!(key_name_to_vk("Command"), Some(KVK_COMMAND));
        assert_eq!(key_name_to_vk("Option"), Some(KVK_OPTION));
        assert_eq!(key_name_to_vk("Return"), Some(KVK_RETURN));
        assert_eq!(key_name_to_vk("Escape"), Some(KVK_ESCAPE));
        assert_eq!(key_name_to_vk("F12"), Some(KVK_F12));
        assert_eq!(key_name_to_vk("Left"), Some(KVK_LEFT_ARROW));
        assert_eq!(key_name_to_vk("nonexistent_key_xyz"), None);
    }

    #[test]
    fn hotkey_plan_presses_in_order_and_releases_in_reverse() {
        let plan =
            plan_hotkey_sequence(&["Command".to_string(), "Shift".to_string(), "c".to_string()])
                .expect("plan hotkey");
        assert_eq!(plan.flags, FLAG_COMMAND | FLAG_SHIFT);
        assert_eq!(plan.steps.len(), 6);
        assert_eq!(
            plan.steps
                .iter()
                .map(|s| (s.vk, s.key_down))
                .collect::<Vec<_>>(),
            vec![
                (KVK_COMMAND, true),
                (KVK_SHIFT, true),
                (KVK_ANSI_C, true),
                (KVK_ANSI_C, false),
                (KVK_SHIFT, false),
                (KVK_COMMAND, false),
            ]
        );
    }
}
