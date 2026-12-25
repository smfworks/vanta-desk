//! Fail-closed URL, scheme, loopback, and domain guardrails for the Browser CDP plane.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vanta_desk_protocol::ErrorCode;

/// Errors produced by the Browser CDP plane.
#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("non-loopback CDP endpoint refused by default: {endpoint}")]
    NonLoopbackRefused { endpoint: String },

    #[error("invalid endpoint URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("unsafe URL scheme '{scheme}' blocked by browser policy")]
    UnsafeScheme { scheme: String },

    #[error("domain '{domain}' not allowed by browser policy: {reason}")]
    DomainNotAllowed { domain: String, reason: String },

    #[error("eval action disabled by browser policy")]
    EvalDisabled,

    #[error("CDP transport error: {0}")]
    Transport(String),

    #[error("CDP protocol error ({code}): {message}")]
    CdpProtocol { code: i64, message: String },

    #[error("PNG redaction error: {0}")]
    Image(String),
}

impl BrowserError {
    /// Maps a browser error to the normative `vanta.desk/v1` error code.
    #[must_use]
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::NonLoopbackRefused { .. }
            | Self::InvalidUrl { .. }
            | Self::UnsafeScheme { .. }
            | Self::DomainNotAllowed { .. } => ErrorCode::DeskDomainNotAllowed,
            Self::EvalDisabled => ErrorCode::DeskScopeDenied,
            Self::Transport(_) | Self::CdpProtocol { .. } | Self::Image(_) => {
                ErrorCode::DeskBackendUnavailable
            }
        }
    }
}

/// Parsed HTTP or WebSocket endpoint for a CDP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedEndpoint {
    /// Returns `host:port` suitable for `TcpStream::connect`.
    #[must_use]
    pub fn socket_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns the HTTP Host header value.
    #[must_use]
    pub fn host_header(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Browser URL, domain, and CDP endpoint policy (fail-closed by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPolicy {
    /// Allow connecting to non-loopback CDP endpoints. Default: `false`.
    pub allow_non_loopback: bool,
    /// Permitted navigation URL schemes. Default: `["http", "https"]`.
    pub allowed_schemes: Vec<String>,
    /// Optional domain allowlist (exact match or `*.example.com`).
    /// When non-empty, all domains outside this list are blocked.
    pub domain_allowlist: Vec<String>,
    /// Explicit domain denylist (always blocked even if allowlist is empty).
    pub domain_denylist: Vec<String>,
    /// Domains classified as sensitive (auth, banking, password managers).
    pub sensitive_domains: Vec<String>,
    /// Allow `Runtime.evaluate` actions. Default: `false`.
    pub allow_eval: bool,
}

impl Default for BrowserPolicy {
    fn default() -> Self {
        Self {
            allow_non_loopback: false,
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            domain_allowlist: Vec::new(),
            domain_denylist: Vec::new(),
            sensitive_domains: default_sensitive_domains(),
            allow_eval: false,
        }
    }
}

/// Default protected auth, banking, and password-manager domains.
#[must_use]
pub fn default_sensitive_domains() -> Vec<String> {
    [
        "1password.com",
        "bitwarden.com",
        "lastpass.com",
        "dashlane.com",
        "keepass.info",
        "accounts.google.com",
        "login.microsoftonline.com",
        "appleid.apple.com",
        "id.apple.com",
        "chase.com",
        "bankofamerica.com",
        "wellsfargo.com",
        "citibank.com",
        "paypal.com",
        "stripe.com",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Result of validating a navigation URL against `BrowserPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlCheckResult {
    pub scheme: String,
    pub domain: String,
    pub is_sensitive: bool,
}

/// Returns true when `host` is a loopback address (`127.0.0.1`, `localhost`, `::1`, `[::1]`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    normalized == "localhost" || normalized == "127.0.0.1" || normalized == "::1"
}

/// Parses a CDP HTTP/WS endpoint URL and enforces the loopback-only default guard.
pub fn validate_cdp_endpoint(
    url: &str,
    allow_non_loopback: bool,
) -> Result<ParsedEndpoint, BrowserError> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: "missing scheme (expected http:// or ws://)".to_string(),
        })?;

    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "http" | "ws" => 80u16,
        "https" | "wss" => 443u16,
        _ => {
            return Err(BrowserError::InvalidUrl {
                url: trimmed.to_string(),
                reason: format!("unsupported CDP scheme '{scheme_lower}'"),
            });
        }
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: "empty host".to_string(),
        });
    }

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end_bracket = stripped.find(']').ok_or_else(|| BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: "unclosed IPv6 bracket".to_string(),
        })?;
        let ipv6_host = format!("[{}]", &stripped[..end_bracket]);
        let after = &stripped[end_bracket + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| BrowserError::InvalidUrl {
                    url: trimmed.to_string(),
                    reason: format!("invalid port '{port_str}'"),
                })?
        } else {
            default_port
        };
        (ipv6_host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: format!("invalid port '{p}'"),
        })?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    if !allow_non_loopback && !is_loopback_host(&host) {
        return Err(BrowserError::NonLoopbackRefused {
            endpoint: trimmed.to_string(),
        });
    }

    Ok(ParsedEndpoint {
        scheme: scheme_lower,
        host,
        port,
        path,
    })
}

/// Validates a browser navigation URL against `policy` (fail-closed).
pub fn validate_navigation_url(
    url: &str,
    policy: &BrowserPolicy,
) -> Result<UrlCheckResult, BrowserError> {
    let trimmed = url.trim();
    let Some((scheme_raw, rest)) = trimmed.split_once(':') else {
        return Err(BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: "missing URL scheme".to_string(),
        });
    };

    let scheme = scheme_raw.to_ascii_lowercase();
    let unsafe_schemes = [
        "file",
        "chrome",
        "chrome-extension",
        "javascript",
        "data",
        "about",
        "blob",
        "vbscript",
    ];
    if unsafe_schemes.contains(&scheme.as_str())
        || !policy
            .allowed_schemes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&scheme))
    {
        return Err(BrowserError::UnsafeScheme { scheme });
    }

    let after_slashes = rest
        .strip_prefix("//")
        .ok_or_else(|| BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: "expected '//' after scheme".to_string(),
        })?;

    let authority = after_slashes
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped
            .split(']')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    };

    if host.is_empty() {
        return Err(BrowserError::InvalidUrl {
            url: trimmed.to_string(),
            reason: "missing domain/host".to_string(),
        });
    }

    for denied in &policy.domain_denylist {
        if domain_matches(&host, denied) {
            return Err(BrowserError::DomainNotAllowed {
                domain: host,
                reason: format!("matched denylist rule '{denied}'"),
            });
        }
    }

    if !policy.domain_allowlist.is_empty()
        && !policy
            .domain_allowlist
            .iter()
            .any(|allowed| domain_matches(&host, allowed))
    {
        return Err(BrowserError::DomainNotAllowed {
            domain: host,
            reason: "not in session domain allowlist".to_string(),
        });
    }

    let is_sensitive = policy
        .sensitive_domains
        .iter()
        .any(|sensitive| domain_matches(&host, sensitive));

    Ok(UrlCheckResult {
        scheme,
        domain: host,
        is_sensitive,
    })
}

/// Checks if `host` matches a domain rule (`example.com` matches `example.com` and `sub.example.com`;
/// `*.example.com` matches `sub.example.com` and `a.b.example.com`).
#[must_use]
pub fn domain_matches(host: &str, rule: &str) -> bool {
    let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let rule_norm = rule.trim().trim_end_matches('.').to_ascii_lowercase();
    if rule_norm.is_empty() {
        return false;
    }
    if let Some(suffix) = rule_norm.strip_prefix("*.") {
        host_norm.ends_with(&format!(".{suffix}"))
    } else {
        host_norm == rule_norm || host_norm.ends_with(&format!(".{rule_norm}"))
    }
}
