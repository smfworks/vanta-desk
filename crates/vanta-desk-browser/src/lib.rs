//! Pure-Rust CDP Browser plane adapter, URL/domain guardrails, and sensitive-surface redaction.

pub mod cdp;
pub mod mock_server;
pub mod policy;
pub mod sensitive;
pub mod ws;

pub use cdp::{
    BrowserAction, BrowserPlane, BrowserProbeResult, BrowserSnapshot, BrowserTargetInfo, CdpClient,
    CdpConfig, probe_cdp_endpoint,
};
pub use mock_server::{MockCdpServer, MockCdpState, sample_test_png};
pub use policy::{
    BrowserError, BrowserPolicy, ParsedEndpoint, UrlCheckResult, default_sensitive_domains,
    domain_matches, is_loopback_host, validate_cdp_endpoint, validate_navigation_url,
};
pub use sensitive::{
    DomNodeSnapshot, REDACTED_VALUE, is_sensitive_dom_node, redact_png_regions, sanitize_ax_tree,
    sanitize_dom_nodes,
};

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use vanta_desk_protocol::SensitiveState;

    use super::*;
    use crate::ws::compute_ws_accept;

    #[test]
    fn rfc6455_websocket_accept_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn loopback_guard_refuses_remote_cdp_by_default() {
        assert!(validate_cdp_endpoint("http://127.0.0.1:9222", false).is_ok());
        assert!(validate_cdp_endpoint("http://localhost:9222", false).is_ok());
        assert!(validate_cdp_endpoint("ws://[::1]:9222/devtools/page/1", false).is_ok());
        assert!(matches!(
            validate_cdp_endpoint("http://192.168.1.50:9222", false),
            Err(BrowserError::NonLoopbackRefused { .. })
        ));
        assert!(validate_cdp_endpoint("http://192.168.1.50:9222", true).is_ok());
    }

    #[test]
    fn url_and_domain_guardrails_fail_closed() {
        let policy = BrowserPolicy {
            domain_allowlist: vec!["example.com".to_string(), "*.docs.example.org".to_string()],
            domain_denylist: vec!["evil.example.com".to_string()],
            ..Default::default()
        };

        for bad in [
            "file:///etc/passwd",
            "chrome://settings",
            "chrome-extension://abcdef/popup.html",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
        ] {
            assert!(
                matches!(
                    validate_navigation_url(bad, &policy),
                    Err(BrowserError::UnsafeScheme { .. })
                ),
                "expected UnsafeScheme for {bad}"
            );
        }

        assert!(validate_navigation_url("https://example.com/app", &policy).is_ok());
        assert!(validate_navigation_url("https://api.docs.example.org/v1", &policy).is_ok());
        assert!(matches!(
            validate_navigation_url("https://evil.example.com", &policy),
            Err(BrowserError::DomainNotAllowed { .. })
        ));
        assert!(matches!(
            validate_navigation_url("https://other.net", &policy),
            Err(BrowserError::DomainNotAllowed { .. })
        ));

        let open_policy = BrowserPolicy::default();
        let auth_check =
            validate_navigation_url("https://accounts.google.com/signin", &open_policy).unwrap();
        assert!(auth_check.is_sensitive);
    }

    #[test]
    fn mock_cdp_roundtrip_redacts_password_values_and_png_pixels() {
        let server = MockCdpServer::start(MockCdpState::default()).expect("start mock cdp");
        let cfg = CdpConfig {
            endpoint: server.endpoint(),
            timeout: Duration::from_secs(5),
            policy: BrowserPolicy::default(),
            embed_frame_base64: true,
        };

        let plane = BrowserPlane::connect(cfg).expect("connect mock cdp");
        let snap = plane.capture_snapshot("ses_test").expect("capture");

        // Password canary must NEVER appear in DOM or AX snapshots
        let dom_json = serde_json::to_string(&snap.dom_nodes).unwrap();
        assert!(!dom_json.contains("SUPER_SECRET_CANARY_999"));
        assert!(dom_json.contains(REDACTED_VALUE));
        let ax_json = serde_json::to_string(&snap.observation.accessibility_tree).unwrap();
        assert!(!ax_json.contains("SUPER_SECRET_CANARY_999"));
        assert_eq!(
            snap.observation.sensitive_state,
            SensitiveState::PasswordFieldFocused
        );

        // Redacted PNG must differ from unredacted PNG and have black pixels at (4, 10)
        let raw_png = sample_test_png();
        assert_ne!(snap.redacted_png, raw_png);
        let decoder = png::Decoder::new(Cursor::new(&snap.redacted_png));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0u8; reader.output_buffer_size()];
        reader.next_frame(&mut buf).unwrap();
        let idx = (10 * 16 + 4) * 4;
        assert_eq!(&buf[idx..idx + 4], &[0, 0, 0, 255]);

        // Eval disabled by default
        assert!(matches!(
            plane.execute_action(&BrowserAction::Eval {
                expression: "1+1".to_string()
            }),
            Err(BrowserError::EvalDisabled)
        ));

        // Navigation + click + type + scroll over WebSocket JSON-RPC
        plane
            .execute_action(&BrowserAction::Navigate {
                url: "https://example.com/dashboard".to_string(),
            })
            .expect("navigate");
        plane
            .execute_action(&BrowserAction::Click { x: 10.0, y: 10.0 })
            .expect("click");
        plane
            .execute_action(&BrowserAction::Type {
                text: "hi".to_string(),
            })
            .expect("type");
        plane
            .execute_action(&BrowserAction::Scroll {
                delta_x: 0.0,
                delta_y: 100.0,
            })
            .expect("scroll");

        let methods = server.recorded_methods();
        assert!(methods.contains(&"DOM.getDocument".to_string()));
        assert!(methods.contains(&"Accessibility.getFullAXTree".to_string()));
        assert!(methods.contains(&"Page.captureScreenshot".to_string()));
        assert!(methods.contains(&"Page.navigate".to_string()));
        assert!(methods.contains(&"Input.dispatchMouseEvent".to_string()));
        assert!(methods.contains(&"Input.dispatchKeyEvent".to_string()));
    }
}
