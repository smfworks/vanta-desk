//! Minimal pure-Rust HTTP/1.1 GET and RFC 6455 WebSocket client/server helpers over `TcpStream`.
//!
//! Zero OpenSSL or C-toolchain dependencies so cross-builds succeed cleanly on all 6 OS/arch targets.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use crate::policy::{BrowserError, ParsedEndpoint};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for `client_key`.
#[must_use]
pub fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_fips180(&input);
    BASE64.encode(digest)
}

/// Pure-Rust FIPS 180-4 SHA-1 used exclusively for RFC 6455 WebSocket handshake framing.
#[must_use]
pub fn sha1_fips180(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Performs a bounded HTTP/1.1 GET request over TCP and returns the response body as UTF-8.
pub fn http_get_json(
    endpoint: &ParsedEndpoint,
    path: &str,
    timeout: Duration,
) -> Result<String, BrowserError> {
    let mut stream = TcpStream::connect(endpoint.socket_addr())
        .map_err(|e| BrowserError::Transport(format!("HTTP connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        endpoint.host_header()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| BrowserError::Transport(format!("HTTP write failed: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| BrowserError::Transport(format!("HTTP status read failed: {e}")))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(BrowserError::Transport(format!(
            "HTTP GET {path} returned status {status_code}"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| BrowserError::Transport(format!("HTTP header read failed: {e}")))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_bytes = if chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(BrowserError::Transport(
                "HTTP response exceeded size cap".to_string(),
            ));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| BrowserError::Transport(format!("HTTP body read failed: {e}")))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take(MAX_HTTP_BODY_BYTES as u64)
            .read_to_end(&mut buf)
            .map_err(|e| BrowserError::Transport(format!("HTTP body read failed: {e}")))?;
        buf
    };

    String::from_utf8(body_bytes)
        .map_err(|e| BrowserError::Transport(format!("HTTP response was not valid UTF-8: {e}")))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, BrowserError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader
            .read_line(&mut size_line)
            .map_err(|e| BrowserError::Transport(format!("chunk size read failed: {e}")))?;
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|e| {
            BrowserError::Transport(format!("invalid chunk size '{size_str}': {e}"))
        })?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_HTTP_BODY_BYTES {
            return Err(BrowserError::Transport(
                "chunked body exceeded size cap".to_string(),
            ));
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| BrowserError::Transport(format!("chunk data read failed: {e}")))?;
        out.extend_from_slice(&chunk);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}

/// Minimal RFC 6455 WebSocket client over `TcpStream`.
pub struct WsClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl WsClient {
    /// Connects to a `ws://` endpoint and performs the RFC 6455 upgrade handshake.
    pub fn connect(endpoint: &ParsedEndpoint, timeout: Duration) -> Result<Self, BrowserError> {
        let stream = TcpStream::connect(endpoint.socket_addr())
            .map_err(|e| BrowserError::Transport(format!("WebSocket connect failed: {e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut writer = stream
            .try_clone()
            .map_err(|e| BrowserError::Transport(format!("WebSocket stream clone failed: {e}")))?;
        let mut reader = BufReader::new(stream);

        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| BrowserError::Transport(format!("CSPRNG unavailable: {e}")))?;
        let key = BASE64.encode(nonce);
        let expected_accept = compute_ws_accept(&key);

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path,
            endpoint.host_header()
        );
        writer.write_all(req.as_bytes()).map_err(|e| {
            BrowserError::Transport(format!("WebSocket handshake write failed: {e}"))
        })?;

        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|e| {
            BrowserError::Transport(format!("WebSocket handshake read failed: {e}"))
        })?;
        if !status_line.contains(" 101 ") {
            return Err(BrowserError::Transport(format!(
                "WebSocket upgrade rejected: {}",
                status_line.trim()
            )));
        }

        let mut accept_ok = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| {
                BrowserError::Transport(format!("WebSocket header read failed: {e}"))
            })?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected_accept {
                    accept_ok = true;
                }
            }
        }
        if !accept_ok {
            return Err(BrowserError::Transport(
                "WebSocket handshake missing or invalid Sec-WebSocket-Accept".to_string(),
            ));
        }

        Ok(Self { reader, writer })
    }

    /// Sends a masked RFC 6455 text frame.
    pub fn send_text(&mut self, text: &str) -> Result<(), BrowserError> {
        write_ws_frame(&mut self.writer, 0x1, text.as_bytes(), true)
    }

    /// Reads the next text frame (automatically responding to Ping frames with Pong).
    pub fn recv_text(&mut self) -> Result<String, BrowserError> {
        let mut message = Vec::new();
        loop {
            let (fin, opcode, payload) = read_ws_frame(&mut self.reader)?;
            match opcode {
                0x1 | 0x0 => {
                    message.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(message).map_err(|e| {
                            BrowserError::Transport(format!("WebSocket text not UTF-8: {e}"))
                        });
                    }
                }
                0x9 => {
                    // Ping -> respond with Pong
                    write_ws_frame(&mut self.writer, 0xA, &payload, true)?;
                }
                0x8 => {
                    return Err(BrowserError::Transport(
                        "WebSocket peer closed connection".to_string(),
                    ));
                }
                _ => {}
            }
        }
    }
}

/// Writes a single RFC 6455 frame. Clients MUST set `mask = true`; servers set `mask = false`.
pub fn write_ws_frame<W: Write>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    mask: bool,
) -> Result<(), BrowserError> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask { 0x80 } else { 0x00 };
    let len = payload.len();
    if len < 126 {
        header.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if mask {
        let mut mask_key = [0u8; 4];
        getrandom::getrandom(&mut mask_key)
            .map_err(|e| BrowserError::Transport(format!("CSPRNG unavailable: {e}")))?;
        header.extend_from_slice(&mask_key);
        writer
            .write_all(&header)
            .map_err(|e| BrowserError::Transport(format!("WS frame header write failed: {e}")))?;
        let masked: Vec<u8> = payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask_key[i % 4])
            .collect();
        writer
            .write_all(&masked)
            .map_err(|e| BrowserError::Transport(format!("WS frame payload write failed: {e}")))?;
    } else {
        writer
            .write_all(&header)
            .map_err(|e| BrowserError::Transport(format!("WS frame header write failed: {e}")))?;
        writer
            .write_all(payload)
            .map_err(|e| BrowserError::Transport(format!("WS frame payload write failed: {e}")))?;
    }
    writer
        .flush()
        .map_err(|e| BrowserError::Transport(format!("WS flush failed: {e}")))?;
    Ok(())
}

/// Reads a single RFC 6455 frame and returns `(fin, opcode, unmasked_payload)`.
pub fn read_ws_frame<R: Read>(reader: &mut R) -> Result<(bool, u8, Vec<u8>), BrowserError> {
    let mut head = [0u8; 2];
    reader
        .read_exact(&mut head)
        .map_err(|e| BrowserError::Transport(format!("WS frame read failed: {e}")))?;
    let fin = (head[0] & 0x80) != 0;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len_byte = head[1] & 0x7F;

    let payload_len: usize = if len_byte < 126 {
        usize::from(len_byte)
    } else if len_byte == 126 {
        let mut ext = [0u8; 2];
        reader
            .read_exact(&mut ext)
            .map_err(|e| BrowserError::Transport(format!("WS ext16 read failed: {e}")))?;
        usize::from(u16::from_be_bytes(ext))
    } else {
        let mut ext = [0u8; 8];
        reader
            .read_exact(&mut ext)
            .map_err(|e| BrowserError::Transport(format!("WS ext64 read failed: {e}")))?;
        usize::try_from(u64::from_be_bytes(ext))
            .map_err(|_| BrowserError::Transport("WS payload length overflow".to_string()))?
    };

    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(BrowserError::Transport(
            "WS frame exceeded maximum allowed size".to_string(),
        ));
    }

    let mask_key = if masked {
        let mut key = [0u8; 4];
        reader
            .read_exact(&mut key)
            .map_err(|e| BrowserError::Transport(format!("WS mask read failed: {e}")))?;
        Some(key)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| BrowserError::Transport(format!("WS payload read failed: {e}")))?;

    if let Some(key) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }

    Ok((fin, opcode, payload))
}
