//! Windows `SendInput` dispatch, virtual keycode table, hotkey planner, and multi-monitor
//! virtual-desktop `0..65535` coordinate normalization.

use std::collections::HashSet;
use std::sync::Mutex;

use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

// Standard Windows Virtual-Key Codes (VK_*).
pub const VK_BACK: u16 = 0x08;
pub const VK_TAB: u16 = 0x09;
pub const VK_RETURN: u16 = 0x0D;
pub const VK_SHIFT: u16 = 0x10;
pub const VK_CONTROL: u16 = 0x11;
pub const VK_MENU: u16 = 0x12; // Alt
pub const VK_PAUSE: u16 = 0x13;
pub const VK_CAPITAL: u16 = 0x14;
pub const VK_ESCAPE: u16 = 0x1B;
pub const VK_SPACE: u16 = 0x20;
pub const VK_PRIOR: u16 = 0x21; // PageUp
pub const VK_NEXT: u16 = 0x22; // PageDown
pub const VK_END: u16 = 0x23;
pub const VK_HOME: u16 = 0x24;
pub const VK_LEFT: u16 = 0x25;
pub const VK_UP: u16 = 0x26;
pub const VK_RIGHT: u16 = 0x27;
pub const VK_DOWN: u16 = 0x28;
pub const VK_SNAPSHOT: u16 = 0x2C; // PrintScreen
pub const VK_INSERT: u16 = 0x2D;
pub const VK_DELETE: u16 = 0x2E;
pub const VK_LWIN: u16 = 0x5B;
pub const VK_RWIN: u16 = 0x5C;
pub const VK_F1: u16 = 0x70;
pub const VK_F2: u16 = 0x71;
pub const VK_F3: u16 = 0x72;
pub const VK_F4: u16 = 0x73;
pub const VK_F5: u16 = 0x74;
pub const VK_F6: u16 = 0x75;
pub const VK_F7: u16 = 0x76;
pub const VK_F8: u16 = 0x77;
pub const VK_F9: u16 = 0x78;
pub const VK_F10: u16 = 0x79;
pub const VK_F11: u16 = 0x7A;
pub const VK_F12: u16 = 0x7B;
pub const VK_OEM_1: u16 = 0xBA; // ;:
pub const VK_OEM_PLUS: u16 = 0xBB; // =+
pub const VK_OEM_COMMA: u16 = 0xBC; // ,<
pub const VK_OEM_MINUS: u16 = 0xBD; // -_
pub const VK_OEM_PERIOD: u16 = 0xBE; // .>
pub const VK_OEM_2: u16 = 0xBF; // /?
pub const VK_OEM_3: u16 = 0xC0; // `~
pub const VK_OEM_4: u16 = 0xDB; // [{
pub const VK_OEM_5: u16 = 0xDC; // \|
pub const VK_OEM_6: u16 = 0xDD; // ]}
pub const VK_OEM_7: u16 = 0xDE; // '"

/// Maps a logical key name (e.g., `"Ctrl"`, `"Return"`, `"c"`, `"F5"`, `"Left"`) to a
/// Windows Virtual-Key code (`VK_*`).
#[must_use]
pub fn key_name_to_vk(name: &str) -> Option<u16> {
    let trimmed = name.trim();
    if trimmed.len() == 1 {
        let ch = trimmed.chars().next()?;
        if ch.is_ascii_alphabetic() {
            return Some(u16::from(ch.to_ascii_uppercase() as u8));
        }
        if ch.is_ascii_digit() {
            return Some(u16::from(ch as u8));
        }
        return match ch {
            ' ' => Some(VK_SPACE),
            ';' | ':' => Some(VK_OEM_1),
            '=' | '+' => Some(VK_OEM_PLUS),
            ',' | '<' => Some(VK_OEM_COMMA),
            '-' | '_' => Some(VK_OEM_MINUS),
            '.' | '>' => Some(VK_OEM_PERIOD),
            '/' | '?' => Some(VK_OEM_2),
            '`' | '~' => Some(VK_OEM_3),
            '[' | '{' => Some(VK_OEM_4),
            '\\' | '|' => Some(VK_OEM_5),
            ']' | '}' => Some(VK_OEM_6),
            '\'' | '"' => Some(VK_OEM_7),
            _ => None,
        };
    }

    match trimmed.to_ascii_lowercase().as_str() {
        "return" | "enter" => Some(VK_RETURN),
        "tab" => Some(VK_TAB),
        "space" | "spacebar" => Some(VK_SPACE),
        "backspace" | "back" => Some(VK_BACK),
        "escape" | "esc" => Some(VK_ESCAPE),
        "delete" | "del" => Some(VK_DELETE),
        "insert" | "ins" => Some(VK_INSERT),
        "home" => Some(VK_HOME),
        "end" => Some(VK_END),
        "pageup" | "page_up" | "pgup" | "prior" => Some(VK_PRIOR),
        "pagedown" | "page_down" | "pgdn" | "next" => Some(VK_NEXT),
        "left" | "arrowleft" => Some(VK_LEFT),
        "right" | "arrowright" => Some(VK_RIGHT),
        "up" | "arrowup" => Some(VK_UP),
        "down" | "arrowdown" => Some(VK_DOWN),
        "shift" | "lshift" | "rshift" | "shift_l" | "shift_r" => Some(VK_SHIFT),
        "ctrl" | "control" | "lctrl" | "rctrl" | "control_l" | "control_r" => Some(VK_CONTROL),
        "alt" | "option" | "menu" | "lalt" | "ralt" | "alt_l" | "alt_r" => Some(VK_MENU),
        "win" | "super" | "meta" | "cmd" | "command" | "lwin" | "super_l" => Some(VK_LWIN),
        "rwin" | "super_r" => Some(VK_RWIN),
        "capslock" | "caps_lock" => Some(VK_CAPITAL),
        "pause" => Some(VK_PAUSE),
        "printscreen" | "print_screen" | "snapshot" => Some(VK_SNAPSHOT),
        "f1" => Some(VK_F1),
        "f2" => Some(VK_F2),
        "f3" => Some(VK_F3),
        "f4" => Some(VK_F4),
        "f5" => Some(VK_F5),
        "f6" => Some(VK_F6),
        "f7" => Some(VK_F7),
        "f8" => Some(VK_F8),
        "f9" => Some(VK_F9),
        "f10" => Some(VK_F10),
        "f11" => Some(VK_F11),
        "f12" => Some(VK_F12),
        _ => None,
    }
}

/// Returns true if a virtual key requires `KEYEVENTF_EXTENDEDKEY` in Win32 `SendInput`.
#[must_use]
pub fn is_extended_vk(vk: u16) -> bool {
    matches!(
        vk,
        VK_INSERT
            | VK_DELETE
            | VK_HOME
            | VK_END
            | VK_PRIOR
            | VK_NEXT
            | VK_LEFT
            | VK_UP
            | VK_RIGHT
            | VK_DOWN
            | VK_LWIN
            | VK_RWIN
            | VK_SNAPSHOT
    )
}

/// Plans a hotkey chord as a sequence of `(vk, is_down)` events: presses all keys in order,
/// then releases them in reverse order so modifier keys are never left stuck.
///
/// # Errors
/// Returns `DESK_TARGET_NOT_FOUND` if the chord is empty or any key name is unknown.
pub fn plan_hotkey_sequence(keys: &[String]) -> Result<Vec<(u16, bool)>, DeskError> {
    if keys.is_empty() {
        return Err(DeskError::protocol(
            ErrorCode::DeskTargetNotFound,
            "key.hotkey requires at least one key",
        ));
    }
    let mut vks = Vec::with_capacity(keys.len());
    for key in keys {
        let vk = key_name_to_vk(key).ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                format!("unsupported Windows virtual key name '{key}'"),
            )
        })?;
        vks.push(vk);
    }
    let mut seq = Vec::with_capacity(vks.len() * 2);
    for &vk in &vks {
        seq.push((vk, true));
    }
    for &vk in vks.iter().rev() {
        seq.push((vk, false));
    }
    Ok(seq)
}

/// Normalizes a virtual-desktop pixel coordinate `(x, y)` across a multi-monitor Windows
/// virtual screen (`SM_XVIRTUALSCREEN`, `SM_YVIRTUALSCREEN`, `SM_CXVIRTUALSCREEN`,
/// `SM_CYVIRTUALSCREEN`) into the `0..=65535` integer range required by `SendInput` with
/// `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`.
///
/// Handles negative-origin secondary monitors (e.g., a monitor positioned to the left of or
/// above the primary display) cleanly and clamps out-of-range coordinates to `0..=65535`.
#[must_use]
pub fn normalize_virtual_desktop_point(
    x: f64,
    y: f64,
    virtual_x: i32,
    virtual_y: i32,
    virtual_width: i32,
    virtual_height: i32,
) -> (i32, i32) {
    let vw = f64::from(virtual_width.max(1));
    let vh = f64::from(virtual_height.max(1));
    let rx = ((x - f64::from(virtual_x)) * 65535.0 / (vw - 1.0).max(1.0))
        .round()
        .clamp(0.0, 65535.0);
    let ry = ((y - f64::from(virtual_y)) * 65535.0 / (vh - 1.0).max(1.0))
        .round()
        .clamp(0.0, 65535.0);
    (rx as i32, ry as i32)
}

/// Mouse button identifiers tracked for emergency release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Default)]
struct HeldState {
    keys: HashSet<u16>,
    buttons: HashSet<MouseButton>,
}

/// Stateful Windows `SendInput` controller with held-key/button tracking and emergency `release_all()`.
#[derive(Debug, Default)]
pub struct WindowsInputController {
    held: Mutex<HeldState>,
}

impl WindowsInputController {
    /// Creates a new input controller.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Moves the pointer to virtual-desktop coordinates `(x, y)`.
    ///
    /// # Errors
    /// Returns `DESK_BACKEND_UNAVAILABLE` on non-Windows hosts or if `SendInput` fails.
    pub fn move_pointer(&self, x: f64, y: f64) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            win32_input::send_mouse_move(x, y)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (x, y);
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }

    /// Performs a primary (left) click at `(x, y)`.
    ///
    /// # Errors
    /// Returns an error if pointer movement or click dispatch fails.
    pub fn click(&self, x: f64, y: f64) -> Result<(), DeskError> {
        self.move_pointer(x, y)?;
        self.button_down(MouseButton::Left)?;
        self.button_up(MouseButton::Left)
    }

    /// Performs a double-click at `(x, y)`.
    ///
    /// # Errors
    /// Returns an error if pointer movement or click dispatch fails.
    pub fn double_click(&self, x: f64, y: f64) -> Result<(), DeskError> {
        self.click(x, y)?;
        self.click(x, y)
    }

    /// Performs a secondary (right) click at `(x, y)`.
    ///
    /// # Errors
    /// Returns an error if pointer movement or click dispatch fails.
    pub fn right_click(&self, x: f64, y: f64) -> Result<(), DeskError> {
        self.move_pointer(x, y)?;
        self.button_down(MouseButton::Right)?;
        self.button_up(MouseButton::Right)
    }

    /// Drags with the primary button from `(from_x, from_y)` to `(to_x, to_y)`.
    ///
    /// # Errors
    /// Returns an error if any step fails; always releases the button on error.
    pub fn drag(&self, from_x: f64, from_y: f64, to_x: f64, to_y: f64) -> Result<(), DeskError> {
        self.move_pointer(from_x, from_y)?;
        self.button_down(MouseButton::Left)?;
        let move_res = self.move_pointer(to_x, to_y);
        let up_res = self.button_up(MouseButton::Left);
        move_res.and(up_res)
    }

    /// Scrolls the mouse wheel vertically by `delta_y` notches (positive = up, negative = down).
    ///
    /// # Errors
    /// Returns an error if `SendInput` fails.
    pub fn scroll(&self, delta_y: i32) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            win32_input::send_mouse_wheel(delta_y)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = delta_y;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }

    /// Presses and releases a single named key.
    ///
    /// # Errors
    /// Returns `DESK_TARGET_NOT_FOUND` for unknown keys or backend error on dispatch failure.
    pub fn key_press(&self, key: &str) -> Result<(), DeskError> {
        let vk = key_name_to_vk(key).ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                format!("unsupported Windows virtual key name '{key}'"),
            )
        })?;
        self.key_down(vk)?;
        self.key_up(vk)
    }

    /// Presses a hotkey chord in order and releases in reverse order.
    ///
    /// # Errors
    /// Returns an error if any key is unsupported or dispatch fails.
    pub fn key_hotkey(&self, keys: &[String]) -> Result<(), DeskError> {
        let seq = plan_hotkey_sequence(keys)?;
        for (vk, is_down) in seq {
            if is_down {
                self.key_down(vk)?;
            } else {
                self.key_up(vk)?;
            }
        }
        Ok(())
    }

    /// Types arbitrary Unicode text via `KEYEVENTF_UNICODE` UTF-16 code units.
    ///
    /// # Errors
    /// Returns an error if `SendInput` fails.
    pub fn type_text(&self, text: &str) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            win32_input::send_unicode_text(text)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = text;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }

    /// Releases all currently held keys and mouse buttons (emergency stop / revocation cleanup).
    ///
    /// # Errors
    /// Returns an error only if releasing tracked state fails on Windows.
    pub fn release_all(&self) -> Result<(), DeskError> {
        let (keys, buttons): (Vec<u16>, Vec<MouseButton>) = {
            let Ok(mut guard) = self.held.lock() else {
                return Ok(());
            };
            (
                guard.keys.drain().collect(),
                guard.buttons.drain().collect(),
            )
        };

        #[cfg(target_os = "windows")]
        {
            for vk in keys {
                let _ = win32_input::send_vk(vk, false);
            }
            for btn in buttons {
                let _ = win32_input::send_mouse_button(btn, false);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (keys, buttons);
        }
        Ok(())
    }

    fn button_down(&self, button: MouseButton) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            win32_input::send_mouse_button(button, true)?;
            if let Ok(mut guard) = self.held.lock() {
                guard.buttons.insert(button);
            }
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = button;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }

    fn button_up(&self, button: MouseButton) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            let res = win32_input::send_mouse_button(button, false);
            if let Ok(mut guard) = self.held.lock() {
                guard.buttons.remove(&button);
            }
            res
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = button;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }

    fn key_down(&self, vk: u16) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            win32_input::send_vk(vk, true)?;
            if let Ok(mut guard) = self.held.lock() {
                guard.keys.insert(vk);
            }
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = vk;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }

    fn key_up(&self, vk: u16) -> Result<(), DeskError> {
        #[cfg(target_os = "windows")]
        {
            let res = win32_input::send_vk(vk, false);
            if let Ok(mut guard) = self.held.lock() {
                guard.keys.remove(&vk);
            }
            res
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = vk;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows SendInput is only available on Windows hosts",
            ))
        }
    }
}

impl Drop for WindowsInputController {
    fn drop(&mut self) {
        let _ = self.release_all();
    }
}

#[cfg(target_os = "windows")]
mod win32_input {
    use std::mem::{size_of, zeroed};

    use vanta_desk_core::DeskError;
    use vanta_desk_protocol::ErrorCode;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
        KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
        MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
        MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
        MOUSEINPUT, SendInput,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN, WHEEL_DELTA,
    };

    use super::{MouseButton, is_extended_vk, normalize_virtual_desktop_point};

    fn dispatch_inputs(inputs: &[INPUT]) -> Result<(), DeskError> {
        if inputs.is_empty() {
            return Ok(());
        }
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                size_of::<INPUT>() as i32,
            )
        };
        if sent as usize != inputs.len() {
            return Err(DeskError::protocol(
                ErrorCode::DeskPermissionMissing,
                format!(
                    "Win32 SendInput dispatched {sent}/{} events (blocked by UIPI or Secure Desktop)",
                    inputs.len()
                ),
            ));
        }
        Ok(())
    }

    pub fn send_mouse_move(x: f64, y: f64) -> Result<(), DeskError> {
        let (vx, vy, vw, vh) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        };
        let (nx, ny) = normalize_virtual_desktop_point(x, y, vx, vy, vw, vh);
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: nx,
                    dy: ny,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        dispatch_inputs(&[input])
    }

    pub fn send_mouse_button(button: MouseButton, is_down: bool) -> Result<(), DeskError> {
        let flag = match (button, is_down) {
            (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
            (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
            (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
            (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
            (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
            (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
        };
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: flag,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        dispatch_inputs(&[input])
    }

    pub fn send_mouse_wheel(delta_y: i32) -> Result<(), DeskError> {
        let wheel_amount = delta_y.saturating_mul(WHEEL_DELTA as i32) as u32;
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: wheel_amount,
                    dwFlags: MOUSEEVENTF_WHEEL,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        dispatch_inputs(&[input])
    }

    pub fn send_vk(vk: u16, is_down: bool) -> Result<(), DeskError> {
        let mut flags = 0u32;
        if !is_down {
            flags |= KEYEVENTF_KEYUP;
        }
        if is_extended_vk(vk) {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        let mut input: INPUT = unsafe { zeroed() };
        input.r#type = INPUT_KEYBOARD;
        input.Anonymous = INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        };
        dispatch_inputs(&[input])
    }

    pub fn send_unicode_text(text: &str) -> Result<(), DeskError> {
        let mut inputs = Vec::new();
        for unit in text.encode_utf16() {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: 0,
                        wScan: unit,
                        dwFlags: KEYEVENTF_UNICODE,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: 0,
                        wScan: unit,
                        dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        dispatch_inputs(&inputs)
    }
}
