//! Pure-Rust opt-in Linux `/dev/uinput` virtual mouse & keyboard injector.
//!
//! Security rule: `uinput` injects kernel input events below the compositor's permission
//! boundary and is **never** enabled silently. Callers must pass `allow_uinput = true`
//! explicitly; otherwise `UinputInjector::open` fails closed with `DESK_PERMISSION_MISSING`.

use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

/// Linux evdev event types (`<linux/input-event-codes.h>`).
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

/// Evdev sync report code.
pub const SYN_REPORT: u16 = 0x00;

/// Evdev pointer buttons.
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

/// Evdev relative scroll axes.
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;

/// Evdev absolute pointer axes and logical axis range.
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const ABS_AXIS_MAX: i32 = 65_535;

/// Evdev modifier keycodes.
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_LEFTMETA: u16 = 125;

/// An evdev keycode plus whether Left Shift must be held to produce the character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvdevKeyStroke {
    pub keycode: u16,
    pub shift: bool,
}

impl EvdevKeyStroke {
    #[must_use]
    pub const fn plain(keycode: u16) -> Self {
        Self {
            keycode,
            shift: false,
        }
    }

    #[must_use]
    pub const fn shifted(keycode: u16) -> Self {
        Self {
            keycode,
            shift: true,
        }
    }
}

/// Enforces the explicit opt-in and writability gate for `/dev/uinput`.
pub fn check_uinput_opt_in(
    allow_uinput: bool,
    device_path: &str,
    writable: bool,
) -> Result<(), DeskError> {
    if !allow_uinput {
        return Err(DeskError::protocol(
            ErrorCode::DeskPermissionMissing,
            "uinput injection is disabled by default; set allow_uinput / wayland.uinput_fallback.enabled = true explicitly to opt in",
        ));
    }
    if !writable {
        return Err(DeskError::protocol(
            ErrorCode::DeskPermissionMissing,
            format!(
                "opt-in uinput is enabled, but '{device_path}' is not readable/writable by the current user"
            ),
        ));
    }
    Ok(())
}

/// Scales a screen coordinate within `[origin, origin + extent)` into the `0..=65535`
/// `uinput` absolute axis range, clamped cleanly to display bounds.
#[must_use]
pub fn scale_to_abs(coord: f64, origin: i32, extent: i32) -> i32 {
    if extent <= 1 {
        return 0;
    }
    let rel = (coord - f64::from(origin)) / f64::from(extent - 1);
    let clamped = rel.clamp(0.0, 1.0);
    (clamped * f64::from(ABS_AXIS_MAX)).round() as i32
}

/// Maps a single ASCII character to an evdev keycode and shift requirement (US QWERTY layout).
#[must_use]
pub const fn char_to_evdev(ch: char) -> Option<EvdevKeyStroke> {
    match ch {
        'a' => Some(EvdevKeyStroke::plain(30)),
        'b' => Some(EvdevKeyStroke::plain(48)),
        'c' => Some(EvdevKeyStroke::plain(46)),
        'd' => Some(EvdevKeyStroke::plain(32)),
        'e' => Some(EvdevKeyStroke::plain(18)),
        'f' => Some(EvdevKeyStroke::plain(33)),
        'g' => Some(EvdevKeyStroke::plain(34)),
        'h' => Some(EvdevKeyStroke::plain(35)),
        'i' => Some(EvdevKeyStroke::plain(23)),
        'j' => Some(EvdevKeyStroke::plain(36)),
        'k' => Some(EvdevKeyStroke::plain(37)),
        'l' => Some(EvdevKeyStroke::plain(38)),
        'm' => Some(EvdevKeyStroke::plain(50)),
        'n' => Some(EvdevKeyStroke::plain(49)),
        'o' => Some(EvdevKeyStroke::plain(24)),
        'p' => Some(EvdevKeyStroke::plain(25)),
        'q' => Some(EvdevKeyStroke::plain(16)),
        'r' => Some(EvdevKeyStroke::plain(19)),
        's' => Some(EvdevKeyStroke::plain(31)),
        't' => Some(EvdevKeyStroke::plain(20)),
        'u' => Some(EvdevKeyStroke::plain(22)),
        'v' => Some(EvdevKeyStroke::plain(47)),
        'w' => Some(EvdevKeyStroke::plain(17)),
        'x' => Some(EvdevKeyStroke::plain(45)),
        'y' => Some(EvdevKeyStroke::plain(21)),
        'z' => Some(EvdevKeyStroke::plain(44)),
        'A' => Some(EvdevKeyStroke::shifted(30)),
        'B' => Some(EvdevKeyStroke::shifted(48)),
        'C' => Some(EvdevKeyStroke::shifted(46)),
        'D' => Some(EvdevKeyStroke::shifted(32)),
        'E' => Some(EvdevKeyStroke::shifted(18)),
        'F' => Some(EvdevKeyStroke::shifted(33)),
        'G' => Some(EvdevKeyStroke::shifted(34)),
        'H' => Some(EvdevKeyStroke::shifted(35)),
        'I' => Some(EvdevKeyStroke::shifted(23)),
        'J' => Some(EvdevKeyStroke::shifted(36)),
        'K' => Some(EvdevKeyStroke::shifted(37)),
        'L' => Some(EvdevKeyStroke::shifted(38)),
        'M' => Some(EvdevKeyStroke::shifted(50)),
        'N' => Some(EvdevKeyStroke::shifted(49)),
        'O' => Some(EvdevKeyStroke::shifted(24)),
        'P' => Some(EvdevKeyStroke::shifted(25)),
        'Q' => Some(EvdevKeyStroke::shifted(16)),
        'R' => Some(EvdevKeyStroke::shifted(19)),
        'S' => Some(EvdevKeyStroke::shifted(31)),
        'T' => Some(EvdevKeyStroke::shifted(20)),
        'U' => Some(EvdevKeyStroke::shifted(22)),
        'V' => Some(EvdevKeyStroke::shifted(47)),
        'W' => Some(EvdevKeyStroke::shifted(17)),
        'X' => Some(EvdevKeyStroke::shifted(45)),
        'Y' => Some(EvdevKeyStroke::shifted(21)),
        'Z' => Some(EvdevKeyStroke::shifted(44)),
        '1' => Some(EvdevKeyStroke::plain(2)),
        '2' => Some(EvdevKeyStroke::plain(3)),
        '3' => Some(EvdevKeyStroke::plain(4)),
        '4' => Some(EvdevKeyStroke::plain(5)),
        '5' => Some(EvdevKeyStroke::plain(6)),
        '6' => Some(EvdevKeyStroke::plain(7)),
        '7' => Some(EvdevKeyStroke::plain(8)),
        '8' => Some(EvdevKeyStroke::plain(9)),
        '9' => Some(EvdevKeyStroke::plain(10)),
        '0' => Some(EvdevKeyStroke::plain(11)),
        '!' => Some(EvdevKeyStroke::shifted(2)),
        '@' => Some(EvdevKeyStroke::shifted(3)),
        '#' => Some(EvdevKeyStroke::shifted(4)),
        '$' => Some(EvdevKeyStroke::shifted(5)),
        '%' => Some(EvdevKeyStroke::shifted(6)),
        '^' => Some(EvdevKeyStroke::shifted(7)),
        '&' => Some(EvdevKeyStroke::shifted(8)),
        '*' => Some(EvdevKeyStroke::shifted(9)),
        '(' => Some(EvdevKeyStroke::shifted(10)),
        ')' => Some(EvdevKeyStroke::shifted(11)),
        '-' => Some(EvdevKeyStroke::plain(12)),
        '_' => Some(EvdevKeyStroke::shifted(12)),
        '=' => Some(EvdevKeyStroke::plain(13)),
        '+' => Some(EvdevKeyStroke::shifted(13)),
        '[' => Some(EvdevKeyStroke::plain(26)),
        '{' => Some(EvdevKeyStroke::shifted(26)),
        ']' => Some(EvdevKeyStroke::plain(27)),
        '}' => Some(EvdevKeyStroke::shifted(27)),
        '\\' => Some(EvdevKeyStroke::plain(43)),
        '|' => Some(EvdevKeyStroke::shifted(43)),
        ';' => Some(EvdevKeyStroke::plain(39)),
        ':' => Some(EvdevKeyStroke::shifted(39)),
        '\'' => Some(EvdevKeyStroke::plain(40)),
        '"' => Some(EvdevKeyStroke::shifted(40)),
        '`' => Some(EvdevKeyStroke::plain(41)),
        '~' => Some(EvdevKeyStroke::shifted(41)),
        ',' => Some(EvdevKeyStroke::plain(51)),
        '<' => Some(EvdevKeyStroke::shifted(51)),
        '.' => Some(EvdevKeyStroke::plain(52)),
        '>' => Some(EvdevKeyStroke::shifted(52)),
        '/' => Some(EvdevKeyStroke::plain(53)),
        '?' => Some(EvdevKeyStroke::shifted(53)),
        ' ' => Some(EvdevKeyStroke::plain(57)),
        '\n' | '\r' => Some(EvdevKeyStroke::plain(28)),
        '\t' => Some(EvdevKeyStroke::plain(15)),
        _ => None,
    }
}

/// Maps a symbolic key name (e.g. `"Return"`, `"Ctrl"`, `"F5"`, `"a"`) to an evdev keystroke.
#[must_use]
pub fn key_name_to_evdev(name: &str) -> Option<EvdevKeyStroke> {
    match name.to_ascii_lowercase().as_str() {
        "escape" | "esc" => Some(EvdevKeyStroke::plain(1)),
        "backspace" => Some(EvdevKeyStroke::plain(14)),
        "tab" => Some(EvdevKeyStroke::plain(15)),
        "return" | "enter" => Some(EvdevKeyStroke::plain(28)),
        "ctrl" | "control" | "control_l" => Some(EvdevKeyStroke::plain(KEY_LEFTCTRL)),
        "shift" | "shift_l" => Some(EvdevKeyStroke::plain(KEY_LEFTSHIFT)),
        "alt" | "alt_l" => Some(EvdevKeyStroke::plain(KEY_LEFTALT)),
        "space" => Some(EvdevKeyStroke::plain(57)),
        "f1" => Some(EvdevKeyStroke::plain(59)),
        "f2" => Some(EvdevKeyStroke::plain(60)),
        "f3" => Some(EvdevKeyStroke::plain(61)),
        "f4" => Some(EvdevKeyStroke::plain(62)),
        "f5" => Some(EvdevKeyStroke::plain(63)),
        "f6" => Some(EvdevKeyStroke::plain(64)),
        "f7" => Some(EvdevKeyStroke::plain(65)),
        "f8" => Some(EvdevKeyStroke::plain(66)),
        "f9" => Some(EvdevKeyStroke::plain(67)),
        "f10" => Some(EvdevKeyStroke::plain(68)),
        "f11" => Some(EvdevKeyStroke::plain(87)),
        "f12" => Some(EvdevKeyStroke::plain(88)),
        "home" => Some(EvdevKeyStroke::plain(102)),
        "up" | "arrowup" => Some(EvdevKeyStroke::plain(103)),
        "pageup" => Some(EvdevKeyStroke::plain(104)),
        "left" | "arrowleft" => Some(EvdevKeyStroke::plain(105)),
        "right" | "arrowright" => Some(EvdevKeyStroke::plain(106)),
        "end" => Some(EvdevKeyStroke::plain(107)),
        "down" | "arrowdown" => Some(EvdevKeyStroke::plain(108)),
        "pagedown" => Some(EvdevKeyStroke::plain(109)),
        "insert" => Some(EvdevKeyStroke::plain(110)),
        "delete" | "del" => Some(EvdevKeyStroke::plain(111)),
        "super" | "meta" | "super_l" => Some(EvdevKeyStroke::plain(KEY_LEFTMETA)),
        _ => {
            let mut chars = name.chars();
            let ch = chars.next()?;
            if chars.next().is_none() {
                char_to_evdev(ch)
            } else {
                None
            }
        }
    }
}

/// Plans an ordered list of `(evdev_keycode, pressed)` events for a hotkey chord
/// (presses modifiers and keys in order, then releases in exact reverse order).
pub fn plan_hotkey_events(keys: &[&str]) -> Result<Vec<(u16, bool)>, DeskError> {
    if keys.is_empty() {
        return Err(DeskError::protocol(
            ErrorCode::DeskTargetNotFound,
            "key.hotkey requires at least one key name",
        ));
    }
    let mut pressed = Vec::with_capacity(keys.len());
    for name in keys {
        let stroke = key_name_to_evdev(name).ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                format!("unrecognized evdev key name: {name}"),
            )
        })?;
        pressed.push(stroke.keycode);
    }
    let mut events = Vec::with_capacity(pressed.len() * 2);
    for &kc in &pressed {
        events.push((kc, true));
    }
    for &kc in pressed.iter().rev() {
        events.push((kc, false));
    }
    Ok(events)
}

/// Live Linux `/dev/uinput` virtual mouse + keyboard device (Linux only).
#[cfg(target_os = "linux")]
pub mod live {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::mem::size_of;
    use std::os::fd::AsRawFd;

    use vanta_desk_core::DeskError;
    use vanta_desk_protocol::{ActionRequest, ActionType, ErrorCode, Rect};

    use super::{
        ABS_AXIS_MAX, ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL,
        EV_SYN, EvdevKeyStroke, KEY_LEFTSHIFT, REL_HWHEEL, REL_WHEEL, SYN_REPORT, char_to_evdev,
        check_uinput_opt_in, key_name_to_evdev, plan_hotkey_events, scale_to_abs,
    };

    // Linux uinput ioctl request codes (<linux/uinput.h>, magic 'U' = 0x55).
    const UI_DEV_CREATE: u64 = 0x0000_5501;
    const UI_DEV_DESTROY: u64 = 0x0000_5502;
    const UI_DEV_SETUP: u64 = 0x405c_5503; // _IOW('U', 3, struct uinput_setup [92 bytes])
    const UI_ABS_SETUP: u64 = 0x401c_5504; // _IOW('U', 4, struct uinput_abs_setup [28 bytes])
    const UI_SET_EVBIT: u64 = 0x4004_5564; // _IOW('U', 100, int)
    const UI_SET_KEYBIT: u64 = 0x4004_5565; // _IOW('U', 101, int)
    const UI_SET_RELBIT: u64 = 0x4004_5566; // _IOW('U', 102, int)
    const UI_SET_ABSBIT: u64 = 0x4004_5567; // _IOW('U', 103, int)

    const BUS_VIRTUAL: u16 = 0x06;

    #[repr(C)]
    struct InputId {
        bustype: u16,
        vendor: u16,
        product: u16,
        version: u16,
    }

    #[repr(C)]
    struct UinputSetup {
        id: InputId,
        name: [u8; 80],
        ff_effects_max: u32,
    }

    #[repr(C)]
    struct InputAbsInfo {
        value: i32,
        minimum: i32,
        maximum: i32,
        fuzz: i32,
        flat: i32,
        resolution: i32,
    }

    #[repr(C)]
    struct UinputAbsSetup {
        code: u16,
        _pad: u16,
        absinfo: InputAbsInfo,
    }

    /// Virtual `/dev/uinput` pointer + keyboard injector.
    /// Automatically releases any held keys/buttons and destroys the virtual device on `Drop`.
    pub struct UinputInjector {
        file: File,
        bounds: Rect,
        pressed_keys: Vec<u16>,
    }

    impl std::fmt::Debug for UinputInjector {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("UinputInjector")
                .field("bounds", &self.bounds)
                .field("pressed_keys", &self.pressed_keys.len())
                .finish()
        }
    }

    impl UinputInjector {
        /// Opens `/dev/uinput` and creates a virtual pointer + keyboard device.
        /// Fails closed with `DESK_PERMISSION_MISSING` if `allow_uinput` is `false`
        /// or the device node cannot be opened for writing.
        pub fn open(
            allow_uinput: bool,
            device_path: Option<&str>,
            bounds: Rect,
        ) -> Result<Self, DeskError> {
            let path = device_path.unwrap_or("/dev/uinput");
            if !allow_uinput {
                check_uinput_opt_in(false, path, false)?;
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskPermissionMissing,
                        format!("failed to open opt-in uinput device '{path}': {e}"),
                    )
                })?;

            let fd = file.as_raw_fd();
            ioctl_int(fd, UI_SET_EVBIT, i32::from(EV_SYN))?;
            ioctl_int(fd, UI_SET_EVBIT, i32::from(EV_KEY))?;
            ioctl_int(fd, UI_SET_EVBIT, i32::from(EV_REL))?;
            ioctl_int(fd, UI_SET_EVBIT, i32::from(EV_ABS))?;

            // Register standard keyboard keys (1..=248) and pointer buttons.
            for kc in 1_i32..=248 {
                ioctl_int(fd, UI_SET_KEYBIT, kc)?;
            }
            for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE] {
                ioctl_int(fd, UI_SET_KEYBIT, i32::from(btn))?;
            }

            // Register scroll wheels and absolute pointer axes.
            ioctl_int(fd, UI_SET_RELBIT, i32::from(REL_WHEEL))?;
            ioctl_int(fd, UI_SET_RELBIT, i32::from(REL_HWHEEL))?;
            ioctl_int(fd, UI_SET_ABSBIT, i32::from(ABS_X))?;
            ioctl_int(fd, UI_SET_ABSBIT, i32::from(ABS_Y))?;

            for axis in [ABS_X, ABS_Y] {
                let abs_setup = UinputAbsSetup {
                    code: axis,
                    _pad: 0,
                    absinfo: InputAbsInfo {
                        value: 0,
                        minimum: 0,
                        maximum: ABS_AXIS_MAX,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                };
                debug_assert_eq!(size_of::<UinputAbsSetup>(), 28);
                ioctl_ptr(fd, UI_ABS_SETUP, &raw const abs_setup)?;
            }

            let mut name = [0u8; 80];
            let label = b"vanta-desk-virtual-input";
            name[..label.len()].copy_from_slice(label);
            let dev_setup = UinputSetup {
                id: InputId {
                    bustype: BUS_VIRTUAL,
                    vendor: 0x1d6b,
                    product: 0x0104,
                    version: 1,
                },
                name,
                ff_effects_max: 0,
            };
            debug_assert_eq!(size_of::<UinputSetup>(), 92);
            ioctl_ptr(fd, UI_DEV_SETUP, &raw const dev_setup)?;
            ioctl_none(fd, UI_DEV_CREATE)?;

            Ok(Self {
                file,
                bounds,
                pressed_keys: Vec::new(),
            })
        }

        /// Updates the display bounding box used to scale absolute pointer coordinates.
        pub fn set_bounds(&mut self, bounds: Rect) {
            self.bounds = bounds;
        }

        fn emit(&mut self, ev_type: u16, code: u16, value: i32) -> Result<(), DeskError> {
            let ev = libc::input_event {
                time: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                type_: ev_type,
                code,
                value,
            };
            // SAFETY: `libc::input_event` is a plain-old-data C struct with no padding invariants
            // violated by reading its byte representation for `write(2)`.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&raw const ev).cast::<u8>(),
                    size_of::<libc::input_event>(),
                )
            };
            self.file.write_all(bytes).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("uinput write failed: {e}"),
                )
            })
        }

        fn sync(&mut self) -> Result<(), DeskError> {
            self.emit(EV_SYN, SYN_REPORT, 0)
        }

        /// Moves the virtual pointer to absolute screen coordinates `(x, y)`.
        pub fn move_pointer_abs(&mut self, x: f64, y: f64) -> Result<(), DeskError> {
            let ax = scale_to_abs(x, self.bounds.x, self.bounds.width);
            let ay = scale_to_abs(y, self.bounds.y, self.bounds.height);
            self.emit(EV_ABS, ABS_X, ax)?;
            self.emit(EV_ABS, ABS_Y, ay)?;
            self.sync()
        }

        /// Presses or releases a key or pointer button, tracking held state for `release_all`.
        pub fn set_key(&mut self, code: u16, pressed: bool) -> Result<(), DeskError> {
            self.emit(EV_KEY, code, i32::from(pressed))?;
            self.sync()?;
            if pressed {
                if !self.pressed_keys.contains(&code) {
                    self.pressed_keys.push(code);
                }
            } else {
                self.pressed_keys.retain(|&k| k != code);
            }
            Ok(())
        }

        /// Clicks a mouse button (`BTN_LEFT`, `BTN_RIGHT`, `BTN_MIDDLE`).
        pub fn click_button(&mut self, button: u16) -> Result<(), DeskError> {
            self.set_key(button, true)?;
            self.set_key(button, false)
        }

        /// Emits relative wheel scroll ticks.
        pub fn scroll(&mut self, delta_x: i64, delta_y: i64) -> Result<(), DeskError> {
            if delta_y != 0 {
                let steps = (-delta_y).clamp(-20, 20) as i32;
                self.emit(EV_REL, REL_WHEEL, steps)?;
                self.sync()?;
            }
            if delta_x != 0 {
                let steps = delta_x.clamp(-20, 20) as i32;
                self.emit(EV_REL, REL_HWHEEL, steps)?;
                self.sync()?;
            }
            Ok(())
        }

        /// Taps one evdev keystroke (holding Left Shift when required).
        pub fn tap_stroke(&mut self, stroke: EvdevKeyStroke) -> Result<(), DeskError> {
            if stroke.shift {
                self.set_key(KEY_LEFTSHIFT, true)?;
            }
            let res = (|| -> Result<(), DeskError> {
                self.set_key(stroke.keycode, true)?;
                self.set_key(stroke.keycode, false)
            })();
            if stroke.shift {
                let _ = self.set_key(KEY_LEFTSHIFT, false);
            }
            res
        }

        /// Types an ASCII string via evdev keycodes.
        pub fn type_text(&mut self, text: &str) -> Result<(), DeskError> {
            for ch in text.chars() {
                let stroke = char_to_evdev(ch).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!("uinput cannot map character '{ch}' to an evdev keycode"),
                    )
                })?;
                self.tap_stroke(stroke)?;
            }
            Ok(())
        }

        /// Dispatches a Vanta Desk computer-plane action through `/dev/uinput`.
        pub fn dispatch_action(
            &mut self,
            req: &ActionRequest,
            resolved_point: Option<(f64, f64)>,
        ) -> Result<(), DeskError> {
            match req.action_type {
                ActionType::PointerMove => {
                    let (x, y) = resolved_point.ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "pointer.move requires a target point or element",
                        )
                    })?;
                    self.move_pointer_abs(x, y)
                }
                ActionType::PointerClick => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer_abs(x, y)?;
                    }
                    self.click_button(BTN_LEFT)
                }
                ActionType::PointerDoubleClick => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer_abs(x, y)?;
                    }
                    self.click_button(BTN_LEFT)?;
                    self.click_button(BTN_LEFT)
                }
                ActionType::PointerRightClick => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer_abs(x, y)?;
                    }
                    self.click_button(BTN_RIGHT)
                }
                ActionType::PointerDrag => {
                    let (x0, y0) = resolved_point.ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "pointer.drag requires a start target",
                        )
                    })?;
                    let x1 = req
                        .args
                        .get("to_x")
                        .and_then(serde_json::Value::as_f64)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "pointer.drag requires numeric args.to_x",
                            )
                        })?;
                    let y1 = req
                        .args
                        .get("to_y")
                        .and_then(serde_json::Value::as_f64)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "pointer.drag requires numeric args.to_y",
                            )
                        })?;
                    self.move_pointer_abs(x0, y0)?;
                    self.set_key(BTN_LEFT, true)?;
                    self.move_pointer_abs(x1, y1)?;
                    self.set_key(BTN_LEFT, false)
                }
                ActionType::PointerScroll => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer_abs(x, y)?;
                    }
                    let dx = req
                        .args
                        .get("delta_x")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(0);
                    let dy = req
                        .args
                        .get("delta_y")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(0);
                    self.scroll(dx, dy)
                }
                ActionType::KeyPress => {
                    let key = req
                        .args
                        .get("key")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "key.press requires string args.key",
                            )
                        })?;
                    let stroke = key_name_to_evdev(key).ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            format!("unrecognized evdev key name: {key}"),
                        )
                    })?;
                    self.tap_stroke(stroke)
                }
                ActionType::KeyHotkey => {
                    let raw = req
                        .args
                        .get("keys")
                        .and_then(serde_json::Value::as_array)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "key.hotkey requires string array args.keys",
                            )
                        })?;
                    let mut names = Vec::with_capacity(raw.len());
                    for val in raw {
                        let s = val.as_str().ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "key.hotkey entries must be strings",
                            )
                        })?;
                        names.push(s);
                    }
                    let plan = plan_hotkey_events(&names)?;
                    for (kc, pressed) in plan {
                        self.set_key(kc, pressed)?;
                    }
                    Ok(())
                }
                ActionType::TextType => {
                    let text = req
                        .args
                        .get("text")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "text.type requires string args.text",
                            )
                        })?;
                    self.type_text(text)
                }
                other => Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("uinput injector does not handle action type {other:?}"),
                )),
            }
        }

        /// Releases any keys or pointer buttons currently held by this virtual device.
        pub fn release_all(&mut self) -> Result<(), DeskError> {
            let held: Vec<u16> = self.pressed_keys.drain(..).rev().collect();
            for kc in held {
                let _ = self.emit(EV_KEY, kc, 0);
            }
            let _ = self.sync();
            Ok(())
        }
    }

    impl Drop for UinputInjector {
        fn drop(&mut self) {
            let _ = self.release_all();
            let _ = ioctl_none(self.file.as_raw_fd(), UI_DEV_DESTROY);
        }
    }

    fn ioctl_none(fd: i32, request: u64) -> Result<(), DeskError> {
        // SAFETY: Valid uinput ioctl without pointer argument on an open /dev/uinput fd.
        let rc = unsafe { libc::ioctl(fd, request as libc::Ioctl) };
        if rc < 0 {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!(
                    "uinput ioctl 0x{request:x} failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }

    fn ioctl_int(fd: i32, request: u64, arg: i32) -> Result<(), DeskError> {
        // SAFETY: Valid uinput integer-arg ioctl on an open /dev/uinput fd.
        let rc = unsafe { libc::ioctl(fd, request as libc::Ioctl, arg) };
        if rc < 0 {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!(
                    "uinput ioctl 0x{request:x}({arg}) failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }

    fn ioctl_ptr<T>(fd: i32, request: u64, arg: *const T) -> Result<(), DeskError> {
        // SAFETY: `arg` points to an initialized `#[repr(C)]` struct matching the kernel ioctl layout.
        let rc = unsafe { libc::ioctl(fd, request as libc::Ioctl, arg) };
        if rc < 0 {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!(
                    "uinput ioctl 0x{request:x} failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ascii_and_named_keys_to_evdev() {
        assert_eq!(char_to_evdev('a'), Some(EvdevKeyStroke::plain(30)));
        assert_eq!(char_to_evdev('A'), Some(EvdevKeyStroke::shifted(30)));
        assert_eq!(char_to_evdev('!'), Some(EvdevKeyStroke::shifted(2)));
        assert_eq!(char_to_evdev('\n'), Some(EvdevKeyStroke::plain(28)));
        assert_eq!(
            key_name_to_evdev("Ctrl"),
            Some(EvdevKeyStroke::plain(KEY_LEFTCTRL))
        );
        assert_eq!(key_name_to_evdev("Return"), Some(EvdevKeyStroke::plain(28)));
        assert_eq!(key_name_to_evdev("F12"), Some(EvdevKeyStroke::plain(88)));
        assert_eq!(
            key_name_to_evdev("Super"),
            Some(EvdevKeyStroke::plain(KEY_LEFTMETA))
        );
        assert_eq!(key_name_to_evdev("NonExistentKey"), None);
    }

    #[test]
    fn scales_absolute_coordinates_clamped_to_axis_range() {
        assert_eq!(scale_to_abs(0.0, 0, 1920), 0);
        assert_eq!(scale_to_abs(1919.0, 0, 1920), ABS_AXIS_MAX);
        assert_eq!(scale_to_abs(-50.0, 0, 1920), 0);
        assert_eq!(scale_to_abs(9999.0, 0, 1920), ABS_AXIS_MAX);
        let mid = scale_to_abs(960.0, 0, 1920);
        assert!((mid - 32_784).abs() <= 20);
    }

    #[test]
    fn plans_hotkey_press_and_reverse_release_sequence() {
        let plan = plan_hotkey_events(&["Ctrl", "Shift", "c"]).unwrap();
        assert_eq!(
            plan,
            vec![
                (KEY_LEFTCTRL, true),
                (KEY_LEFTSHIFT, true),
                (46, true),
                (46, false),
                (KEY_LEFTSHIFT, false),
                (KEY_LEFTCTRL, false),
            ]
        );
    }

    #[test]
    fn uinput_guard_fails_closed_unless_explicitly_enabled_and_writable() {
        let err = check_uinput_opt_in(false, "/dev/uinput", true).unwrap_err();
        assert_eq!(err.code(), ErrorCode::DeskPermissionMissing);

        let err2 = check_uinput_opt_in(true, "/dev/uinput", false).unwrap_err();
        assert_eq!(err2.code(), ErrorCode::DeskPermissionMissing);

        assert!(check_uinput_opt_in(true, "/dev/uinput", true).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_uinput_open_refuses_when_not_opted_in() {
        let bounds = vanta_desk_protocol::Rect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        };
        let err = live::UinputInjector::open(false, None, bounds).unwrap_err();
        assert_eq!(err.code(), ErrorCode::DeskPermissionMissing);
    }
}
