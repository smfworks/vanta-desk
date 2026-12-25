//! Deterministic local RFC 6455 WebSocket + HTTP CDP mock server for offline testing and conformance.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};

use crate::ws::{compute_ws_accept, read_ws_frame, write_ws_frame};

/// Configurable state for `MockCdpServer`.
#[derive(Debug, Clone)]
pub struct MockCdpState {
    pub current_url: String,
    pub include_password_field: bool,
    pub password_canary: String,
    pub recorded_methods: Vec<String>,
}

impl Default for MockCdpState {
    fn default() -> Self {
        Self {
            current_url: "https://example.com/login".to_string(),
            include_password_field: true,
            password_canary: "SUPER_SECRET_CANARY_999".to_string(),
            recorded_methods: Vec::new(),
        }
    }
}

/// Real loopback TCP server speaking HTTP `/json/version`, `/json/list`, and RFC 6455 WebSocket CDP.
pub struct MockCdpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<MockCdpState>>,
    handle: Option<JoinHandle<()>>,
}

impl MockCdpServer {
    /// Starts a mock CDP server bound to `127.0.0.1:0`.
    pub fn start(initial_state: MockCdpState) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(initial_state));

        let stop_clone = Arc::clone(&stop);
        let state_clone = Arc::clone(&state);
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let st = Arc::clone(&state_clone);
                        let stp = Arc::clone(&stop_clone);
                        thread::spawn(move || {
                            handle_connection(stream, addr, st, stp);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            state,
            handle: Some(handle),
        })
    }

    /// Returns the base HTTP URL (e.g. `http://127.0.0.1:12345`).
    #[must_use]
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns a snapshot of the recorded CDP methods.
    #[must_use]
    pub fn recorded_methods(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.recorded_methods.clone())
            .unwrap_or_default()
    }
}

impl Drop for MockCdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    state: Arc<Mutex<MockCdpState>>,
    stop: Arc<AtomicBool>,
) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();

    let mut ws_key: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_string());
            }
        }
    }

    if let Some(key) = ws_key {
        let accept = compute_ws_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if writer.write_all(resp.as_bytes()).is_err() {
            return;
        }
        let _ = writer.flush();

        while !stop.load(Ordering::Relaxed) {
            let Ok((_, opcode, payload)) = read_ws_frame(&mut reader) else {
                break;
            };
            if opcode == 0x8 {
                break;
            }
            if opcode == 0x9 {
                let _ = write_ws_frame(&mut writer, 0xA, &payload, false);
                continue;
            }
            if opcode != 0x1 {
                continue;
            }
            let Ok(text) = String::from_utf8(payload) else {
                continue;
            };
            let Ok(msg) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
            let method = msg
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let params = msg.get("params").cloned().unwrap_or(Value::Null);

            let result = handle_cdp_method(&method, &params, &state);
            let reply = json!({ "id": id, "result": result }).to_string();
            if write_ws_frame(&mut writer, 0x1, reply.as_bytes(), false).is_err() {
                break;
            }
        }
        return;
    }

    let ws_url = format!("ws://{addr}/devtools/page/mock_target_1");
    let body = match path.as_str() {
        "/json/version" => json!({
            "Browser": "MockChromium/130.0.0.0",
            "Protocol-Version": "1.3",
            "webSocketDebuggerUrl": ws_url,
        })
        .to_string(),
        "/json/list" => {
            let url = state
                .lock()
                .map(|s| s.current_url.clone())
                .unwrap_or_else(|_| "https://example.com".to_string());
            json!([{
                "id": "mock_target_1",
                "type": "page",
                "title": "Mock Page",
                "url": url,
                "webSocketDebuggerUrl": ws_url,
            }])
            .to_string()
        }
        _ => "{}".to_string(),
    };

    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = writer.write_all(resp.as_bytes());
    let _ = writer.flush();
}

fn handle_cdp_method(method: &str, params: &Value, state: &Arc<Mutex<MockCdpState>>) -> Value {
    let mut st = state.lock().expect("mock state lock");
    st.recorded_methods.push(method.to_string());

    match method {
        "Page.navigate" => {
            if let Some(url) = params.get("url").and_then(Value::as_str) {
                st.current_url = url.to_string();
            }
            json!({ "frameId": "frame_0" })
        }
        "Page.captureScreenshot" => {
            let png_bytes = sample_test_png();
            json!({ "data": BASE64.encode(png_bytes) })
        }
        "DOM.getDocument" => {
            let mut children = vec![json!({
                "nodeId": 2,
                "nodeName": "INPUT",
                "attributes": ["type", "text", "name", "username", "value", "demo_user"],
                "bounds": { "x": 4, "y": 4, "width": 8, "height": 4 },
            })];
            if st.include_password_field {
                children.push(json!({
                    "nodeId": 3,
                    "nodeName": "INPUT",
                    "attributes": [
                        "type", "password",
                        "autocomplete", "current-password",
                        "name", "password",
                        "value", st.password_canary,
                    ],
                    "bounds": { "x": 4, "y": 10, "width": 8, "height": 4 },
                }));
            }
            json!({
                "root": {
                    "nodeId": 1,
                    "nodeName": "#document",
                    "children": children,
                }
            })
        }
        "Accessibility.getFullAXTree" => {
            let mut nodes = vec![json!({
                "nodeId": "ax_user",
                "role": { "value": "textbox" },
                "name": { "value": "Username" },
                "bounds": { "x": 4, "y": 4, "width": 8, "height": 4 },
            })];
            if st.include_password_field {
                nodes.push(json!({
                    "nodeId": "ax_pwd",
                    "role": { "value": "passwordText" },
                    "name": { "value": st.password_canary },
                    "bounds": { "x": 4, "y": 10, "width": 8, "height": 4 },
                }));
            }
            json!({ "nodes": nodes })
        }
        "Runtime.evaluate" => json!({ "result": { "type": "number", "value": 42 } }),
        _ => json!({}),
    }
}

/// Generates a valid 16x16 white RGBA PNG for deterministic screenshot redaction tests.
#[must_use]
pub fn sample_test_png() -> Vec<u8> {
    let width = 16u32;
    let height = 16u32;
    let rgba = vec![255u8; (width * height * 4) as usize];
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("png header");
        writer.write_image_data(&rgba).expect("png data");
    }
    out
}
