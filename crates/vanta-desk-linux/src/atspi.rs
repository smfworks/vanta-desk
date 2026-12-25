//! Pure-Rust AT-SPI2 accessibility client over D-Bus (`zbus`).
//!
//! Queries `org.a11y.Bus` -> `org.a11y.atspi.Registry` to produce bounded `AxNode` trees
//! with deterministic `element_ref` hashes and password-field flags.

use vanta_desk_protocol::{AxNode, Rect, sha256_hex};

use crate::probe::AtSpiStatus;
use crate::sensitive::is_password_role;

/// Limits for AT-SPI2 tree traversal so large desktop trees stay bounded and fast.
#[derive(Debug, Clone, Copy)]
pub struct AtSpiWalkBudget {
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for AtSpiWalkBudget {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_nodes: 256,
        }
    }
}

/// Computes a deterministic, stable element reference for an accessibility node.
#[must_use]
pub fn stable_element_ref(
    app_name: &str,
    role: &str,
    name: Option<&str>,
    path_key: &str,
) -> String {
    let raw = format!("atspi:{app_name}:{role}:{}:{path_key}", name.unwrap_or(""));
    let digest = sha256_hex(raw.as_bytes());
    format!("ax_{}", &digest[..12])
}

/// Finds an `AxNode` by `element_ref` inside an accessibility tree.
#[must_use]
pub fn find_node_by_ref<'a>(root: &'a AxNode, element_ref: &str) -> Option<&'a AxNode> {
    if root.element_ref == element_ref {
        return Some(root);
    }
    if let Some(children) = &root.children {
        for child in children {
            if let Some(found) = find_node_by_ref(child, element_ref) {
                return Some(found);
            }
        }
    }
    None
}

/// Finds the deepest (most specific) `AxNode` whose `bounds` contain point `(x, y)`.
#[must_use]
pub fn hit_test_point(root: &AxNode, x: i32, y: i32) -> Option<&AxNode> {
    let mut best: Option<&AxNode> = None;
    if let Some(b) = &root.bounds {
        if b.width > 0
            && b.height > 0
            && x >= b.x
            && y >= b.y
            && x < b.x.saturating_add(b.width)
            && y < b.y.saturating_add(b.height)
        {
            best = Some(root);
        }
    }
    if let Some(children) = &root.children {
        for child in children {
            if let Some(hit) = hit_test_point(child, x, y) {
                best = Some(hit);
            }
        }
    }
    best
}

/// Computes the center `(x, y)` of a `Rect`.
#[must_use]
pub fn rect_center(rect: &Rect) -> (f64, f64) {
    (
        f64::from(rect.x) + f64::from(rect.width) / 2.0,
        f64::from(rect.y) + f64::from(rect.height) / 2.0,
    )
}

/// Probes whether the AT-SPI2 accessibility bus is reachable and enabled on Linux.
#[cfg(target_os = "linux")]
#[must_use]
pub fn probe_atspi_status() -> AtSpiStatus {
    let conn = match zbus::blocking::Connection::session() {
        Ok(c) => c,
        Err(e) => {
            return AtSpiStatus {
                probe_error: Some(format!("D-Bus session bus unavailable: {e}")),
                ..Default::default()
            };
        }
    };

    let bus_proxy =
        match zbus::blocking::Proxy::new(&conn, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus") {
            Ok(p) => p,
            Err(e) => {
                return AtSpiStatus {
                    probe_error: Some(format!("AT-SPI2 proxy init failed: {e}")),
                    ..Default::default()
                };
            }
        };

    let address: String = match bus_proxy.call("GetAddress", &()) {
        Ok(addr) => addr,
        Err(e) => {
            return AtSpiStatus {
                probe_error: Some(format!("org.a11y.Bus.GetAddress failed: {e}")),
                ..Default::default()
            };
        }
    };

    let (is_enabled, screen_reader_enabled) =
        zbus::blocking::Proxy::new(&conn, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Status")
            .ok()
            .map_or((None, None), |status_proxy| {
                let enabled = status_proxy.get_property::<bool>("IsEnabled").ok();
                let sr = status_proxy
                    .get_property::<bool>("ScreenReaderEnabled")
                    .ok();
                (enabled, sr)
            });

    AtSpiStatus {
        a11y_bus_present: !address.is_empty(),
        a11y_bus_address: Some(address),
        is_enabled,
        screen_reader_enabled,
        probe_error: None,
    }
}

/// Captures a bounded AT-SPI2 desktop accessibility tree on Linux.
/// Returns `None` cleanly when the accessibility bus is not running (e.g. headless/Xvfb).
#[cfg(target_os = "linux")]
#[must_use]
pub fn capture_accessibility_tree(budget: AtSpiWalkBudget) -> Option<AxNode> {
    let status = probe_atspi_status();
    let addr = status.a11y_bus_address?;
    let a11y_conn = zbus::blocking::connection::Builder::address(addr.as_str())
        .ok()?
        .build()
        .ok()?;

    let mut remaining = budget.max_nodes;
    read_accessible_node(
        &a11y_conn,
        "org.a11y.atspi.Registry",
        "/org/a11y/atspi/accessible/root",
        "desktop",
        "0",
        0,
        budget.max_depth,
        &mut remaining,
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn read_accessible_node(
    conn: &zbus::blocking::Connection,
    bus_name: &str,
    obj_path: &str,
    app_name: &str,
    path_key: &str,
    depth: usize,
    max_depth: usize,
    remaining: &mut usize,
) -> Option<AxNode> {
    if *remaining == 0 {
        return None;
    }
    *remaining -= 1;

    let acc =
        zbus::blocking::Proxy::new(conn, bus_name, obj_path, "org.a11y.atspi.Accessible").ok()?;

    let name = acc
        .get_property::<String>("Name")
        .ok()
        .filter(|s| !s.is_empty());
    let role = acc
        .call::<_, _, String>("GetRoleName", &())
        .unwrap_or_else(|_| "unknown".to_string());

    // AT-SPI2 GetState returns two u32 bitmasks; decode the key states we rely on.
    let states = acc
        .call::<_, _, Vec<u32>>("GetState", &())
        .ok()
        .map(|bits| decode_atspi_states(&bits))
        .filter(|v| !v.is_empty());

    // Query Component.GetExtents(0 = ATSPI_COORD_TYPE_SCREEN) -> (x, y, width, height)
    let bounds = zbus::blocking::Proxy::new(conn, bus_name, obj_path, "org.a11y.atspi.Component")
        .ok()
        .and_then(|comp| {
            comp.call::<_, _, (i32, i32, i32, i32)>("GetExtents", &(0u32,))
                .ok()
        })
        .and_then(|(x, y, width, height)| {
            if width > 0 && height > 0 {
                Some(Rect {
                    x,
                    y,
                    width,
                    height,
                })
            } else {
                None
            }
        });

    let is_pwd = is_password_role(&role);
    let current_app = if depth == 1 {
        name.as_deref().unwrap_or(app_name)
    } else {
        app_name
    };

    let mut children_vec = Vec::new();
    if depth < max_depth && *remaining > 0 {
        if let Ok(child_count) = acc.get_property::<i32>("ChildCount") {
            let capped = child_count.clamp(0, 64);
            for idx in 0..capped {
                if *remaining == 0 {
                    break;
                }
                if let Ok((child_bus, child_path)) = acc
                    .call::<_, _, (String, zbus::zvariant::OwnedObjectPath)>(
                        "GetChildAtIndex",
                        &(idx,),
                    )
                {
                    let child_key = format!("{path_key}.{idx}");
                    if let Some(child_node) = read_accessible_node(
                        conn,
                        &child_bus,
                        child_path.as_str(),
                        current_app,
                        &child_key,
                        depth + 1,
                        max_depth,
                        remaining,
                    ) {
                        children_vec.push(child_node);
                    }
                }
            }
        }
    }

    Some(AxNode {
        element_ref: stable_element_ref(current_app, &role, name.as_deref(), path_key),
        role,
        name,
        value: None,
        states,
        bounds,
        actions: None,
        is_password: if is_pwd { Some(true) } else { None },
        children: if children_vec.is_empty() {
            None
        } else {
            Some(children_vec)
        },
    })
}

/// Decodes key AT-SPI2 `AtspiStateType` bit indices into readable state names.
#[must_use]
pub fn decode_atspi_states(bits: &[u32]) -> Vec<String> {
    // Standard AtspiStateType bit indices:
    // 1 = Active, 7 = Editable, 8 = Enabled, 11 = Focusable, 12 = Focused,
    // 25 = Sensitive, 26 = Showing, 31 = Visible
    const TABLE: &[(usize, &str)] = &[
        (1, "active"),
        (7, "editable"),
        (8, "enabled"),
        (11, "focusable"),
        (12, "focused"),
        (25, "sensitive"),
        (26, "showing"),
        (31, "visible"),
    ];
    let mut out = Vec::new();
    for &(bit, label) in TABLE {
        let word = bit / 32;
        let offset = bit % 32;
        if bits.get(word).is_some_and(|w| (w & (1u32 << offset)) != 0) {
            out.push(label.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_ref_and_hit_testing_work() {
        let btn_ref = stable_element_ref("Editor", "push button", Some("Save"), "0.1.0");
        assert!(btn_ref.starts_with("ax_"));
        assert_eq!(btn_ref.len(), 15);

        let tree = AxNode {
            element_ref: "ax_root00000000".to_string(),
            role: "desktop frame".to_string(),
            name: Some("desktop".to_string()),
            value: None,
            states: Some(vec!["visible".to_string()]),
            bounds: Some(Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            }),
            actions: None,
            is_password: None,
            children: Some(vec![AxNode {
                element_ref: btn_ref.clone(),
                role: "push button".to_string(),
                name: Some("Save".to_string()),
                value: None,
                states: Some(vec!["enabled".to_string(), "focused".to_string()]),
                bounds: Some(Rect {
                    x: 100,
                    y: 200,
                    width: 80,
                    height: 30,
                }),
                actions: Some(vec!["click".to_string()]),
                is_password: None,
                children: None,
            }]),
        };

        let found = find_node_by_ref(&tree, &btn_ref).expect("should find button");
        assert_eq!(found.name.as_deref(), Some("Save"));
        assert_eq!(rect_center(found.bounds.as_ref().unwrap()), (140.0, 215.0));

        let hit = hit_test_point(&tree, 120, 210).expect("should hit button");
        assert_eq!(hit.element_ref, btn_ref);
    }

    #[test]
    fn decodes_focused_and_visible_atspi_states() {
        let mask = (1u32 << 12) | (1u32 << 31);
        let decoded = decode_atspi_states(&[mask, 0]);
        assert!(decoded.contains(&"focused".to_string()));
        assert!(decoded.contains(&"visible".to_string()));
    }
}
