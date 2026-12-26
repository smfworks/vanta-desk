//! Pure-Rust X11 backend (`x11rb`) with RandR display enumeration, `GetImage` screen capture,
//! EWMH window/focus inspection, and `XTest` input synthesis.

use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

/// Converts an X11 32-bit BGRX/BGRA or 24-bit BGR `ZPixmap` image buffer into packed RGBA8.
pub fn zpixmap_to_rgba(
    raw: &[u8],
    width: usize,
    height: usize,
    bits_per_pixel: u8,
) -> Result<Vec<u8>, DeskError> {
    let pixel_count = width.checked_mul(height).ok_or_else(|| {
        DeskError::protocol(ErrorCode::DeskBackendUnavailable, "X11 image size overflow")
    })?;
    let bytes_per_pixel = usize::from(bits_per_pixel / 8);
    if bytes_per_pixel != 4 && bytes_per_pixel != 3 {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("unsupported X11 ZPixmap bpp: {bits_per_pixel}"),
        ));
    }
    let expected = pixel_count.checked_mul(bytes_per_pixel).ok_or_else(|| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "X11 buffer size overflow",
        )
    })?;
    if raw.len() < expected {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "short X11 ZPixmap buffer: expected at least {expected} bytes, got {}",
                raw.len()
            ),
        ));
    }

    let mut rgba = Vec::with_capacity(pixel_count * 4);
    for chunk in raw[..expected].chunks_exact(bytes_per_pixel) {
        // Standard X11 LSBFirst TrueColor layout: B, G, R (, pad)
        rgba.push(chunk[2]); // R
        rgba.push(chunk[1]); // G
        rgba.push(chunk[0]); // B
        rgba.push(255); // A
    }
    Ok(rgba)
}

/// Maps common key names or single ASCII characters to X11 keysyms.
#[must_use]
pub fn key_name_to_keysym(name: &str) -> Option<u32> {
    match name.to_ascii_lowercase().as_str() {
        "return" | "enter" => Some(0xff0d),
        "tab" => Some(0xff09),
        "escape" | "esc" => Some(0xff1b),
        "backspace" => Some(0xff08),
        "delete" | "del" => Some(0xffff),
        "space" => Some(0x0020),
        "left" | "arrowleft" => Some(0xff51),
        "up" | "arrowup" => Some(0xff52),
        "right" | "arrowright" => Some(0xff53),
        "down" | "arrowdown" => Some(0xff54),
        "home" => Some(0xff50),
        "end" => Some(0xff57),
        "pageup" => Some(0xff55),
        "pagedown" => Some(0xff56),
        "shift" | "shift_l" => Some(0xffe1),
        "ctrl" | "control" | "control_l" => Some(0xffe3),
        "alt" | "alt_l" => Some(0xffe9),
        "super" | "meta" | "super_l" => Some(0xffeb),
        "f1" => Some(0xffbe),
        "f2" => Some(0xffbf),
        "f3" => Some(0xffc0),
        "f4" => Some(0xffc1),
        "f5" => Some(0xffc2),
        "f6" => Some(0xffc3),
        "f7" => Some(0xffc4),
        "f8" => Some(0xffc5),
        "f9" => Some(0xffc6),
        "f10" => Some(0xffc7),
        "f11" => Some(0xffc8),
        "f12" => Some(0xffc9),
        _ => {
            let mut chars = name.chars();
            let ch = chars.next()?;
            if chars.next().is_none() && ch.is_ascii() {
                Some(u32::from(ch as u8))
            } else {
                None
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub mod live {
    use base64::Engine;
    use chrono::{Duration, Utc};
    use vanta_desk_core::DeskError;
    use vanta_desk_protocol::{
        ActionRequest, ActionType, AxNode, BackendKind, CoordinateSpace, DisplayInfo, ErrorCode,
        FrameInfo, FrameMediaType, Observation, Plane, Rect, WindowInfo, sha256_hex,
    };
    use x11rb::connection::Connection;
    use x11rb::protocol::randr::ConnectionExt as RandrExt;
    use x11rb::protocol::xproto::{
        Atom, AtomEnum, ClientMessageEvent, ConnectionExt, EventMask, ImageFormat, InputFocus,
        Window,
    };
    use x11rb::protocol::xtest::ConnectionExt as XtestExt;
    use x11rb::rust_connection::RustConnection;

    use crate::sensitive::{
        classify_sensitive_state, is_protected_app_id, redact_rgba_and_encode_png,
    };
    use crate::x11::{key_name_to_keysym, zpixmap_to_rgba};

    /// Pure-Rust live X11 backend using `x11rb`.
    pub struct X11Backend {
        conn: RustConnection,
        screen_num: usize,
        root: Window,
        root_width: u16,
        root_height: u16,
        atom_net_active_window: Atom,
        atom_net_client_list: Atom,
        atom_net_wm_name: Atom,
        atom_utf8_string: Atom,
    }

    impl std::fmt::Debug for X11Backend {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("X11Backend")
                .field("screen_num", &self.screen_num)
                .field("root", &self.root)
                .field("root_width", &self.root_width)
                .field("root_height", &self.root_height)
                .finish()
        }
    }

    impl X11Backend {
        /// Connects to the X11 server specified by `display_name` (or `$DISPLAY` if `None`).
        pub fn connect(display_name: Option<&str>) -> Result<Self, DeskError> {
            let (conn, screen_num) = RustConnection::connect(display_name).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("X11 connect failed: {e}"),
                )
            })?;
            let screen = &conn.setup().roots[screen_num];
            let root = screen.root;
            let root_width = screen.width_in_pixels;
            let root_height = screen.height_in_pixels;

            let intern = |name: &[u8]| -> Result<Atom, DeskError> {
                conn.intern_atom(false, name)
                    .map_err(|e| {
                        DeskError::protocol(
                            ErrorCode::DeskBackendUnavailable,
                            format!("X11 intern_atom send failed: {e}"),
                        )
                    })?
                    .reply()
                    .map(|r| r.atom)
                    .map_err(|e| {
                        DeskError::protocol(
                            ErrorCode::DeskBackendUnavailable,
                            format!("X11 intern_atom reply failed: {e}"),
                        )
                    })
            };

            let atom_net_active_window = intern(b"_NET_ACTIVE_WINDOW")?;
            let atom_net_client_list = intern(b"_NET_CLIENT_LIST")?;
            let atom_net_wm_name = intern(b"_NET_WM_NAME")?;
            let atom_utf8_string = intern(b"UTF8_STRING")?;

            Ok(Self {
                conn,
                screen_num,
                root,
                root_width,
                root_height,
                atom_net_active_window,
                atom_net_client_list,
                atom_net_wm_name,
                atom_utf8_string,
            })
        }

        /// Enumerates monitors via RandR, falling back to the root screen geometry on minimal servers (e.g. Xvfb).
        #[must_use]
        pub fn enumerate_displays(&self) -> Vec<DisplayInfo> {
            let mut displays = Vec::new();
            if let Ok(res_cookie) = self.conn.randr_get_screen_resources_current(self.root) {
                if let Ok(res) = res_cookie.reply() {
                    for (idx, &output) in res.outputs.iter().enumerate() {
                        if let Ok(out_cookie) = self
                            .conn
                            .randr_get_output_info(output, res.config_timestamp)
                        {
                            if let Ok(out_info) = out_cookie.reply() {
                                if out_info.crtc != 0 {
                                    if let Ok(crtc_cookie) = self
                                        .conn
                                        .randr_get_crtc_info(out_info.crtc, res.config_timestamp)
                                    {
                                        if let Ok(crtc) = crtc_cookie.reply() {
                                            if crtc.width > 0 && crtc.height > 0 {
                                                let name = String::from_utf8_lossy(&out_info.name);
                                                displays.push(DisplayInfo {
                                                    display_id: format!("x11:{name}"),
                                                    x: i32::from(crtc.x),
                                                    y: i32::from(crtc.y),
                                                    width: i32::from(crtc.width),
                                                    height: i32::from(crtc.height),
                                                    primary: Some(idx == 0),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if displays.is_empty() {
                displays.push(DisplayInfo {
                    display_id: format!("x11:screen-{}", self.screen_num),
                    x: 0,
                    y: 0,
                    width: i32::from(self.root_width),
                    height: i32::from(self.root_height),
                    primary: Some(true),
                });
            }
            displays
        }

        /// Queries EWMH `_NET_ACTIVE_WINDOW` and `_NET_CLIENT_LIST` (falling back to `query_tree`).
        #[must_use]
        pub fn list_windows_and_focus(&self) -> (Vec<WindowInfo>, Option<String>) {
            let active_win = self.read_window_id_prop(self.root, self.atom_net_active_window);
            let mut client_ids = self.read_window_list_prop(self.root, self.atom_net_client_list);

            if client_ids.is_empty() {
                if let Ok(tree_cookie) = self.conn.query_tree(self.root) {
                    if let Ok(tree) = tree_cookie.reply() {
                        client_ids = tree.children;
                    }
                }
            }

            if let Some(active) = active_win {
                if active != 0 && !client_ids.contains(&active) {
                    client_ids.push(active);
                }
            }

            let mut windows = Vec::new();
            for win_id in client_ids {
                if win_id == 0 {
                    continue;
                }
                if let Some(info) = self.inspect_window(win_id) {
                    windows.push(info);
                }
            }

            let focused_id = active_win
                .filter(|&w| w != 0)
                .map(|w| format!("x11:0x{w:x}"))
                .filter(|id| windows.iter().any(|w| w.window_id == *id))
                .or_else(|| {
                    self.conn
                        .get_input_focus()
                        .ok()
                        .and_then(|c| c.reply().ok())
                        .map(|r| format!("x11:0x{:x}", r.focus))
                        .filter(|id| windows.iter().any(|w| w.window_id == *id))
                });

            (windows, focused_id)
        }

        fn inspect_window(&self, win: Window) -> Option<WindowInfo> {
            let geom = self.conn.get_geometry(win).ok()?.reply().ok()?;
            if geom.width == 0 || geom.height == 0 {
                return None;
            }
            let (abs_x, abs_y) = self
                .conn
                .translate_coordinates(win, self.root, 0, 0)
                .ok()
                .and_then(|c| c.reply().ok())
                .map_or((i32::from(geom.x), i32::from(geom.y)), |r| {
                    (i32::from(r.dst_x), i32::from(r.dst_y))
                });

            let title = self
                .read_string_prop(win, self.atom_net_wm_name, self.atom_utf8_string)
                .or_else(|| {
                    self.read_string_prop(win, AtomEnum::WM_NAME.into(), AtomEnum::STRING.into())
                });

            let app_id = self
                .read_wm_class(win)
                .unwrap_or_else(|| format!("x11-window-0x{win:x}"));
            let protected = is_protected_app_id(&app_id);

            let bounds = Rect {
                x: abs_x,
                y: abs_y,
                width: i32::from(geom.width),
                height: i32::from(geom.height),
            };
            let window_hash = sha256_hex(
                format!(
                    "x11:0x{win:x}:{app_id}:{}:{}:{}:{}:{}",
                    title.as_deref().unwrap_or(""),
                    bounds.x,
                    bounds.y,
                    bounds.width,
                    bounds.height
                )
                .as_bytes(),
            );

            Some(WindowInfo {
                window_id: format!("x11:0x{win:x}"),
                app_id,
                title,
                bounds,
                window_hash,
                minimized: Some(false),
                protected: if protected { Some(true) } else { None },
            })
        }

        fn read_window_id_prop(&self, win: Window, prop: Atom) -> Option<Window> {
            let reply = self
                .conn
                .get_property(false, win, prop, AtomEnum::WINDOW, 0, 1)
                .ok()?
                .reply()
                .ok()?;
            reply.value32()?.next()
        }

        fn read_window_list_prop(&self, win: Window, prop: Atom) -> Vec<Window> {
            self.conn
                .get_property(false, win, prop, AtomEnum::WINDOW, 0, 256)
                .ok()
                .and_then(|c| c.reply().ok())
                .and_then(|r| r.value32().map(Iterator::collect))
                .unwrap_or_default()
        }

        fn read_string_prop(&self, win: Window, prop: Atom, prop_type: Atom) -> Option<String> {
            let reply = self
                .conn
                .get_property(false, win, prop, prop_type, 0, 1024)
                .ok()?
                .reply()
                .ok()?;
            if reply.value.is_empty() {
                return None;
            }
            let s = String::from_utf8_lossy(&reply.value)
                .trim_end_matches('\0')
                .to_string();
            if s.is_empty() { None } else { Some(s) }
        }

        fn read_wm_class(&self, win: Window) -> Option<String> {
            let reply = self
                .conn
                .get_property(false, win, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 256)
                .ok()?
                .reply()
                .ok()?;
            if reply.value.is_empty() {
                return None;
            }
            // WM_CLASS is "instance\0class\0" — prefer class if present.
            let parts: Vec<&str> = reply
                .value
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok())
                .collect();
            parts
                .get(1)
                .or_else(|| parts.first())
                .map(|s| (*s).to_string())
        }

        /// Captures the root window via X11 `GetImage` (ZPixmap) and returns `(width, height, rgba8)`.
        pub fn capture_root_rgba(&self) -> Result<(u32, u32, Vec<u8>), DeskError> {
            let reply = self
                .conn
                .get_image(
                    ImageFormat::Z_PIXMAP,
                    self.root,
                    0,
                    0,
                    self.root_width,
                    self.root_height,
                    u32::MAX,
                )
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 GetImage send failed: {e}"),
                    )
                })?
                .reply()
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 GetImage reply failed: {e}"),
                    )
                })?;

            let bpp = if reply.depth >= 24 {
                let pixel_count = usize::from(self.root_width) * usize::from(self.root_height);
                if pixel_count > 0 && reply.data.len() == pixel_count * 3 {
                    24
                } else {
                    32
                }
            } else {
                reply.depth
            };

            let rgba = zpixmap_to_rgba(
                &reply.data,
                usize::from(self.root_width),
                usize::from(self.root_height),
                bpp,
            )?;
            Ok((
                u32::from(self.root_width),
                u32::from(self.root_height),
                rgba,
            ))
        }

        /// Captures a full redacted `Observation` along with the encoded PNG bytes.
        pub fn observe_with_png(
            &self,
            session_id: &str,
            ax_tree: Option<AxNode>,
            embed_base64: bool,
        ) -> Result<(Observation, Vec<u8>), DeskError> {
            self.capture(session_id, ax_tree, embed_base64, false)
        }
        pub(crate) fn capture(
            &self,
            session_id: &str,
            ax_tree: Option<AxNode>,
            embed_base64: bool,
            approved: bool,
        ) -> Result<(Observation, Vec<u8>), DeskError> {
            let displays = self.enumerate_displays();
            let (windows, focused_window_id) = self.list_windows_and_focus();
            let (sensitive_state, redactions) =
                classify_sensitive_state(&windows, focused_window_id.as_deref(), ax_tree.as_ref());
            if ax_tree.is_none() && !approved {
                return Err(DeskError::protocol(
                    ErrorCode::DeskSensitiveSurface,
                    vanta_desk_core::MISSING_ACCESSIBILITY,
                ));
            }

            let (width, height, mut rgba) = self.capture_root_rgba()?;
            let (png_bytes, screen_hash) =
                redact_rgba_and_encode_png(width, height, &mut rgba, &redactions)?;

            let now = Utc::now();
            let data_base64 = if embed_base64 {
                Some(base64::engine::general_purpose::STANDARD.encode(&png_bytes))
            } else {
                None
            };

            let obs = Observation {
                observation_id: format!("obs_x11_{}", uuid::Uuid::new_v4().simple()),
                session_id: session_id.to_string(),
                plane: Plane::Computer,
                captured_at: now,
                expires_at: Some(now + Duration::seconds(30)),
                coordinate_space: CoordinateSpace::PhysicalPx,
                scale_factor: Some(1.0),
                displays,
                focused_window_id,
                screen_hash: screen_hash.clone(),
                frame: Some(FrameInfo {
                    media_type: Some(FrameMediaType::ImagePng),
                    width: Some(width as i32),
                    height: Some(height as i32),
                    data_base64,
                    artifact_ref: Some(format!("sha256:{screen_hash}")),
                    redactions: Some(redactions),
                }),
                windows,
                accessibility_tree: ax_tree,
                browser: None,
                sensitive_state,
                backend: Some(BackendKind::X11),
            };
            Ok((obs, png_bytes))
        }

        /// Queries the current root pointer position `(x, y)` — useful for testing & verification.
        pub fn query_pointer(&self) -> Result<(i16, i16), DeskError> {
            let reply = self
                .conn
                .query_pointer(self.root)
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 query_pointer send failed: {e}"),
                    )
                })?
                .reply()
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 query_pointer reply failed: {e}"),
                    )
                })?;
            Ok((reply.root_x, reply.root_y))
        }

        /// Dispatches a computer-plane action using the X11 `XTest` extension.
        pub fn dispatch_action(
            &self,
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
                    self.move_pointer(x, y)?;
                }
                ActionType::PointerClick => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer(x, y)?;
                    }
                    self.click_button(1)?;
                }
                ActionType::PointerDoubleClick => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer(x, y)?;
                    }
                    self.click_button(1)?;
                    self.click_button(1)?;
                }
                ActionType::PointerRightClick => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer(x, y)?;
                    }
                    self.click_button(3)?;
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
                    self.move_pointer(x0, y0)?;
                    self.fake_button(1, true)?;
                    self.move_pointer(x1, y1)?;
                    self.fake_button(1, false)?;
                }
                ActionType::PointerScroll => {
                    if let Some((x, y)) = resolved_point {
                        self.move_pointer(x, y)?;
                    }
                    let dy = req
                        .args
                        .get("delta_y")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(0);
                    let dx = req
                        .args
                        .get("delta_x")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(0);
                    let v_btn = if dy < 0 { 4 } else { 5 };
                    for _ in 0..dy.unsigned_abs().min(20) {
                        self.click_button(v_btn)?;
                    }
                    let h_btn = if dx < 0 { 6 } else { 7 };
                    for _ in 0..dx.unsigned_abs().min(20) {
                        self.click_button(h_btn)?;
                    }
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
                    let keysym = key_name_to_keysym(key).ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            format!("unrecognized X11 key name: {key}"),
                        )
                    })?;
                    self.tap_keysym(keysym)?;
                }
                ActionType::KeyHotkey => {
                    let keys = req
                        .args
                        .get("keys")
                        .and_then(serde_json::Value::as_array)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "key.hotkey requires string array args.keys",
                            )
                        })?;
                    let mut pressed = Vec::new();
                    for val in keys {
                        let name = val.as_str().ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "key.hotkey entries must be strings",
                            )
                        })?;
                        let keysym = key_name_to_keysym(name).ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                format!("unrecognized X11 key name: {name}"),
                            )
                        })?;
                        let (kc, _) = self.keysym_to_keycode(keysym)?;
                        self.fake_key(kc, true)?;
                        pressed.push(kc);
                    }
                    for kc in pressed.into_iter().rev() {
                        self.fake_key(kc, false)?;
                    }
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
                    for ch in text.chars() {
                        let keysym = if ch == '\n' {
                            0xff0d
                        } else if ch == '\t' {
                            0xff09
                        } else if ch.is_ascii() {
                            u32::from(ch as u8)
                        } else {
                            0x0100_0000 | (ch as u32)
                        };
                        self.tap_keysym(keysym)?;
                    }
                }
                ActionType::WindowFocus => {
                    let win_str = req
                        .args
                        .get("window_id")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            DeskError::protocol(
                                ErrorCode::DeskTargetNotFound,
                                "window.focus requires string args.window_id",
                            )
                        })?;
                    let hex_part = win_str.strip_prefix("x11:0x").unwrap_or(win_str);
                    let win_id = u32::from_str_radix(hex_part, 16).map_err(|_| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            format!("invalid X11 window_id: {win_str}"),
                        )
                    })?;
                    let event = ClientMessageEvent::new(
                        32,
                        win_id,
                        self.atom_net_active_window,
                        [2, 0, 0, 0, 0],
                    );
                    let _ = self.conn.send_event(
                        false,
                        self.root,
                        EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                        event,
                    );
                    let _ = self.conn.set_input_focus(
                        InputFocus::POINTER_ROOT,
                        win_id,
                        x11rb::CURRENT_TIME,
                    );
                }
                other => {
                    return Err(DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 backend does not support action type {other:?}"),
                    ));
                }
            }

            self.conn.flush().map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("X11 flush failed: {e}"),
                )
            })?;
            Ok(())
        }

        /// Releases common pointer buttons and modifier keys for emergency stop / revocation.
        pub fn release_all(&self) -> Result<(), DeskError> {
            for btn in 1u8..=5u8 {
                let _ = self.fake_button(btn, false);
            }
            for &sym in &[0xffe1u32, 0xffe2, 0xffe3, 0xffe4, 0xffe9, 0xffea, 0xffeb] {
                if let Ok((kc, _)) = self.keysym_to_keycode(sym) {
                    let _ = self.fake_key(kc, false);
                }
            }
            self.conn.flush().map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("X11 release_all flush failed: {e}"),
                )
            })?;
            Ok(())
        }

        fn move_pointer(&self, x: f64, y: f64) -> Result<(), DeskError> {
            let rx = x.round().clamp(0.0, f64::from(i16::MAX)) as i16;
            let ry = y.round().clamp(0.0, f64::from(i16::MAX)) as i16;
            // X11 MotionNotify event type = 6
            self.conn
                .xtest_fake_input(6, 0, x11rb::CURRENT_TIME, self.root, rx, ry, 0)
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("XTest MotionNotify failed: {e}"),
                    )
                })?;
            Ok(())
        }

        fn click_button(&self, button: u8) -> Result<(), DeskError> {
            self.fake_button(button, true)?;
            self.fake_button(button, false)
        }

        fn fake_button(&self, button: u8, press: bool) -> Result<(), DeskError> {
            // X11 ButtonPress = 4, ButtonRelease = 5
            let ev_type = if press { 4 } else { 5 };
            self.conn
                .xtest_fake_input(ev_type, button, x11rb::CURRENT_TIME, self.root, 0, 0, 0)
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("XTest button event failed: {e}"),
                    )
                })?;
            Ok(())
        }

        fn fake_key(&self, keycode: u8, press: bool) -> Result<(), DeskError> {
            // X11 KeyPress = 2, KeyRelease = 3
            let ev_type = if press { 2 } else { 3 };
            self.conn
                .xtest_fake_input(ev_type, keycode, x11rb::CURRENT_TIME, self.root, 0, 0, 0)
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("XTest key event failed: {e}"),
                    )
                })?;
            Ok(())
        }

        fn tap_keysym(&self, keysym: u32) -> Result<(), DeskError> {
            let (kc, needs_shift) = self.keysym_to_keycode(keysym)?;
            let shift_kc = if needs_shift {
                self.keysym_to_keycode(0xffe1).ok().map(|(k, _)| k)
            } else {
                None
            };
            if let Some(sk) = shift_kc {
                self.fake_key(sk, true)?;
            }
            self.fake_key(kc, true)?;
            self.fake_key(kc, false)?;
            if let Some(sk) = shift_kc {
                self.fake_key(sk, false)?;
            }
            Ok(())
        }

        fn keysym_to_keycode(&self, keysym: u32) -> Result<(u8, bool), DeskError> {
            let min_kc = self.conn.setup().min_keycode;
            let max_kc = self.conn.setup().max_keycode;
            let count = max_kc.saturating_sub(min_kc).saturating_add(1);
            let reply = self
                .conn
                .get_keyboard_mapping(min_kc, count)
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 get_keyboard_mapping send failed: {e}"),
                    )
                })?
                .reply()
                .map_err(|e| {
                    DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        format!("X11 get_keyboard_mapping reply failed: {e}"),
                    )
                })?;
            let per_kc = usize::from(reply.keysyms_per_keycode);
            if per_kc == 0 {
                return Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "X11 keyboard mapping returned 0 keysyms per keycode",
                ));
            }
            for (idx, chunk) in reply.keysyms.chunks_exact(per_kc).enumerate() {
                let kc = min_kc.saturating_add(idx as u8);
                if chunk.first() == Some(&keysym) {
                    return Ok((kc, false));
                }
                if chunk.get(1) == Some(&keysym) {
                    return Ok((kc, true));
                }
            }
            Err(DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                format!("no X11 keycode mapped for keysym 0x{keysym:x}"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_32bit_bgrx_zpixmap_to_rgba8() {
        // One pixel: B=10, G=20, R=30, pad=0
        let raw = vec![10u8, 20, 30, 0, 40, 50, 60, 0];
        let rgba = zpixmap_to_rgba(&raw, 2, 1, 32).unwrap();
        assert_eq!(rgba, vec![30, 20, 10, 255, 60, 50, 40, 255]);
    }

    #[test]
    fn maps_common_keys_to_x11_keysyms() {
        assert_eq!(key_name_to_keysym("Enter"), Some(0xff0d));
        assert_eq!(key_name_to_keysym("Escape"), Some(0xff1b));
        assert_eq!(key_name_to_keysym("a"), Some(0x61));
        assert_eq!(key_name_to_keysym("A"), Some(0x41));
        assert_eq!(key_name_to_keysym("UnknownKeyName"), None);
    }
}
