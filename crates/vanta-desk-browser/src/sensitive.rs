//! Sensitive-surface detection and PNG pixel redaction for the Browser plane.

use std::io::Cursor;

use serde::{Deserialize, Serialize};
use vanta_desk_protocol::{AxNode, Rect};

use crate::policy::BrowserError;

/// Redaction placeholder replacing sensitive input values in DOM/AX snapshots.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Sensitive HTML `autocomplete` attribute tokens that trigger redaction.
const SENSITIVE_AUTOCOMPLETE_TOKENS: &[&str] = &[
    "current-password",
    "new-password",
    "cc-number",
    "cc-csc",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "one-time-code",
];

/// Lightweight DOM element snapshot returned alongside browser observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomNodeSnapshot {
    pub node_id: String,
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autocomplete: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<Rect>,
    pub is_sensitive: bool,
}

/// Returns true if a DOM node represents a password, OTP, or payment credential input.
#[must_use]
pub fn is_sensitive_dom_node(node: &DomNodeSnapshot) -> bool {
    if node.is_sensitive {
        return true;
    }
    if node
        .input_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("password"))
    {
        return true;
    }
    if let Some(ac) = node.autocomplete.as_deref() {
        for token in ac.split_whitespace() {
            if SENSITIVE_AUTOCOMPLETE_TOKENS
                .iter()
                .any(|s| s.eq_ignore_ascii_case(token))
            {
                return true;
            }
        }
    }
    false
}

/// Strips values from sensitive DOM nodes and returns their bounding boxes for PNG redaction.
pub fn sanitize_dom_nodes(nodes: &mut [DomNodeSnapshot]) -> Vec<Rect> {
    let mut regions = Vec::new();
    for node in nodes {
        if is_sensitive_dom_node(node) {
            node.is_sensitive = true;
            if node.value.is_some() {
                node.value = Some(REDACTED_VALUE.to_string());
            }
            if let Some(bounds) = node.bounds {
                if bounds.width > 0 && bounds.height > 0 {
                    regions.push(bounds);
                }
            }
        }
    }
    regions
}

/// Strips sensitive names/values from an accessibility tree and collects their bounding boxes.
pub fn sanitize_ax_tree(node: &mut AxNode) -> Vec<Rect> {
    let mut regions = Vec::new();
    sanitize_ax_recursive(node, &mut regions);
    regions
}

fn sanitize_ax_recursive(node: &mut AxNode, regions: &mut Vec<Rect>) {
    let role_lower = node.role.to_ascii_lowercase();
    let is_pwd = node.is_password.unwrap_or(false)
        || role_lower.contains("password")
        || role_lower == "passwordtext";
    if is_pwd {
        node.is_password = Some(true);
        node.name = Some(REDACTED_VALUE.to_string());
        if node.value.is_some() {
            node.value = Some(REDACTED_VALUE.to_string());
        }
        if let Some(bounds) = node.bounds {
            if bounds.width > 0 && bounds.height > 0 {
                regions.push(bounds);
            }
        }
    }
    if let Some(children) = node.children.as_mut() {
        for child in children {
            sanitize_ax_recursive(child, regions);
        }
    }
}

/// Paints opaque black redaction rectangles over all `regions` in a PNG image and re-encodes it.
///
/// Always run this BEFORE computing `screen_hash` or `evidence_sha256`.
pub fn redact_png_regions(png_bytes: &[u8], regions: &[Rect]) -> Result<Vec<u8>, BrowserError> {
    if regions.is_empty() {
        return Ok(png_bytes.to_vec());
    }

    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder
        .read_info()
        .map_err(|e| BrowserError::Image(format!("failed to decode PNG header: {e}")))?;

    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| BrowserError::Image(format!("failed to decode PNG frame: {e}")))?;
    let width = info.width as usize;
    let height = info.height as usize;

    let mut rgba = match info.color_type {
        png::ColorType::Rgba => buf[..info.buffer_size()].to_vec(),
        png::ColorType::Rgb => {
            let src = &buf[..info.buffer_size()];
            let mut out = Vec::with_capacity(width * height * 4);
            for chunk in src.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let src = &buf[..info.buffer_size()];
            let mut out = Vec::with_capacity(width * height * 4);
            for chunk in src.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let src = &buf[..info.buffer_size()];
            let mut out = Vec::with_capacity(width * height * 4);
            for &g in src {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => {
            return Err(BrowserError::Image(format!(
                "unsupported PNG color type after expansion: {other:?}"
            )));
        }
    };

    for rect in regions {
        let x0 = rect.x.max(0) as usize;
        let y0 = rect.y.max(0) as usize;
        let x1 = (rect.x.saturating_add(rect.width).max(0) as usize).min(width);
        let y1 = (rect.y.saturating_add(rect.height).max(0) as usize).min(height);
        for y in y0..y1 {
            for x in x0..x1 {
                let idx = (y * width + x) * 4;
                rgba[idx] = 0;
                rgba[idx + 1] = 0;
                rgba[idx + 2] = 0;
                rgba[idx + 3] = 255;
            }
        }
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| BrowserError::Image(format!("failed to write PNG header: {e}")))?;
        writer
            .write_image_data(&rgba)
            .map_err(|e| BrowserError::Image(format!("failed to encode redacted PNG: {e}")))?;
    }

    Ok(out)
}
