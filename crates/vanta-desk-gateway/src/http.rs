//! Minimal, strict pure-Rust HTTP/1.1 request parser and response writer for loopback gateway.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;

/// Maximum allowed size for request line + headers (16 KiB).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum allowed size for a JSON-RPC request body (2 MiB).
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Parsed HTTP/1.1 request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Errors returned while parsing an incoming HTTP request.
#[derive(Debug)]
pub enum HttpParseError {
    Eof,
    BadRequest(&'static str),
    PayloadTooLarge,
    Io(io::Error),
}

impl From<io::Error> for HttpParseError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Reads a single HTTP/1.1 request from `stream`.
pub fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpParseError> {
    let mut reader = BufReader::new(stream);
    let mut total_header_bytes = 0usize;

    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Err(HttpParseError::Eof);
    }
    total_header_bytes += n;
    if total_header_bytes > MAX_HEADER_BYTES {
        return Err(HttpParseError::PayloadTooLarge);
    }

    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpParseError::BadRequest("missing HTTP method"))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or(HttpParseError::BadRequest("missing request target"))?;
    let _version = parts
        .next()
        .ok_or(HttpParseError::BadRequest("missing HTTP version"))?;

    // Strip any query string from the path (auth tokens must never be passed in query params).
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            return Err(HttpParseError::BadRequest("unexpected EOF in headers"));
        }
        total_header_bytes += bytes;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }
        let line_trimmed = line.trim_end_matches(['\r', '\n']);
        if line_trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = line_trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        } else {
            return Err(HttpParseError::BadRequest("malformed header line"));
        }
    }

    let content_length = match headers.get("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| HttpParseError::BadRequest("invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(HttpParseError::PayloadTooLarge);
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

/// Writes an HTTP/1.1 response with safe default security headers.
pub fn write_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status_code} {reason}\r\n         Content-Type: {content_type}\r\n         Content-Length: {}\r\n         Cache-Control: no-store\r\n         X-Content-Type-Options: nosniff\r\n         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Writes HTTP/1.1 response headers for a Server-Sent Events (SSE) stream.
pub fn write_sse_headers(stream: &mut TcpStream) -> io::Result<()> {
    let header = "HTTP/1.1 200 OK\r\n        Content-Type: text/event-stream; charset=utf-8\r\n        Cache-Control: no-store\r\n        X-Content-Type-Options: nosniff\r\n        Connection: keep-alive\r\n\r\n";
    stream.write_all(header.as_bytes())?;
    stream.flush()
}

/// Writes a single SSE event frame.
pub fn write_sse_frame(
    stream: &mut TcpStream,
    event_id: u64,
    event_type: &str,
    data_json: &str,
) -> io::Result<()> {
    let frame = format!("id: {event_id}\nevent: {event_type}\ndata: {data_json}\n\n");
    stream.write_all(frame.as_bytes())?;
    stream.flush()
}
