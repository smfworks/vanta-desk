//! macOS Accessibility (AXUIElement) tree traversal, stable element references,
//! hit-testing, and AXSecureTextField guardrails.

use vanta_desk_core::DeskError;
use vanta_desk_protocol::{AxNode, Rect, sha256_hex};

use crate::sensitive::is_secure_text_field;

/// Bounded traversal settings for AXUIElement tree collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxWalkConfig {
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for AxWalkConfig {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_nodes: 256,
        }
    }
}

/// Computes a deterministic ax_<12-hex> element reference from role, name, and bounds.
#[must_use]
pub fn stable_element_ref(role: &str, name: Option<&str>, bounds: Option<Rect>) -> String {
    let b = bounds.map_or_else(
        || "none".to_string(),
        |r| format!("{},{},{}x{}", r.x, r.y, r.width, r.height),
    );
    let payload = format!("macos-ax|{role}|{}|{b}", name.unwrap_or(""));
    let digest = sha256_hex(payload.as_bytes());
    format!("ax_{}", &digest[..12])
}

/// Recursively finds an accessibility node by element_ref.
#[must_use]
pub fn find_node_by_ref<'a>(root: &'a AxNode, element_ref: &str) -> Option<&'a AxNode> {
    root.find_by_ref(element_ref)
}

/// Returns the deepest accessibility node whose bounds contain logical point (x, y).
#[must_use]
pub fn hit_test_point(root: &AxNode, x: f64, y: f64) -> Option<&AxNode> {
    if let Some(children) = &root.children {
        for child in children.iter().rev() {
            if let Some(hit) = hit_test_point(child, x, y) {
                return Some(hit);
            }
        }
    }
    if root.bounds.is_some_and(|b| b.contains(x, y)) {
        return Some(root);
    }
    None
}

/// Returns the logical center point of a rectangle.
#[must_use]
pub fn rect_center(rect: Rect) -> (f64, f64) {
    (
        f64::from(rect.x) + f64::from(rect.width) / 2.0,
        f64::from(rect.y) + f64::from(rect.height) / 2.0,
    )
}

/// Builds a normalized AxNode while strictly enforcing that AXSecureTextField
/// elements never expose a text value.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_ax_node(
    role: String,
    subrole: Option<&str>,
    name: Option<String>,
    raw_value: Option<String>,
    states: Vec<String>,
    bounds: Option<Rect>,
    actions: Vec<String>,
    children: Vec<AxNode>,
) -> AxNode {
    let is_password = is_secure_text_field(&role, subrole);
    let element_ref = stable_element_ref(&role, name.as_deref(), bounds);
    AxNode {
        element_ref,
        role,
        name,
        // Hard guardrail: NEVER retain or expose AXValue for password / AXSecureTextField nodes.
        value: if is_password { None } else { raw_value },
        states: if states.is_empty() {
            None
        } else {
            Some(states)
        },
        bounds,
        actions: if actions.is_empty() {
            None
        } else {
            Some(actions)
        },
        is_password: if is_password { Some(true) } else { None },
        children: if children.is_empty() {
            None
        } else {
            Some(children)
        },
    }
}

/// Collects a bounded Accessibility tree for the currently focused macOS application/window.
///
/// Returns Ok(None) if Accessibility TCC permission is not granted or no focused window
/// is exposed, so screen capture can still proceed when only Screen Recording is granted.
pub fn collect_focused_ax_tree(cfg: &AxWalkConfig) -> Result<Option<AxNode>, DeskError> {
    #[cfg(target_os = "macos")]
    {
        use crate::cf::{AXIsProcessTrusted, AXUIElementCreateSystemWide, CfOwned, ax_copy_attr};

        if unsafe { AXIsProcessTrusted() == 0 } {
            return Ok(None);
        }

        let Some(system_wide) = CfOwned::from_ptr(unsafe { AXUIElementCreateSystemWide() }) else {
            return Ok(None);
        };
        let Some(focused_app) = ax_copy_attr(system_wide.as_ptr(), "AXFocusedApplication") else {
            return Ok(None);
        };

        let root_elem =
            ax_copy_attr(focused_app.as_ptr(), "AXFocusedWindow").unwrap_or(focused_app);
        let mut remaining = cfg.max_nodes.max(1);
        let tree = walk_ax_element(root_elem.as_ptr(), 0, cfg.max_depth, &mut remaining);
        Ok(tree)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cfg;
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
fn walk_ax_element(
    element: *const core::ffi::c_void,
    depth: usize,
    max_depth: usize,
    remaining: &mut usize,
) -> Option<AxNode> {
    use core::ffi::c_void;
    use std::ptr;

    use crate::cf::{
        AXUIElementCopyActionNames, CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex,
        CFGetTypeID, CfOwned, K_AX_ERROR_SUCCESS, ax_attr_point, ax_attr_size, ax_copy_attr,
        cf_to_bool, cf_to_string,
    };

    if element.is_null() || *remaining == 0 {
        return None;
    }
    *remaining -= 1;

    let role = ax_copy_attr(element, "AXRole")
        .and_then(|v| cf_to_string(v.as_ptr()))
        .unwrap_or_else(|| "AXUnknown".to_string());
    let subrole = ax_copy_attr(element, "AXSubrole").and_then(|v| cf_to_string(v.as_ptr()));
    let is_pwd = is_secure_text_field(&role, subrole.as_deref());

    let title = ax_copy_attr(element, "AXTitle")
        .and_then(|v| cf_to_string(v.as_ptr()))
        .filter(|s| !s.is_empty());
    let desc = ax_copy_attr(element, "AXDescription")
        .and_then(|v| cf_to_string(v.as_ptr()))
        .filter(|s| !s.is_empty());
    let name = title.or(desc);

    // Never query AXValue on AXSecureTextField!
    let raw_value = if is_pwd {
        None
    } else {
        ax_copy_attr(element, "AXValue")
            .and_then(|v| cf_to_string(v.as_ptr()))
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.len() > 256 {
                    s.chars().take(256).collect()
                } else {
                    s
                }
            })
    };

    let bounds = match (
        ax_attr_point(element, "AXPosition"),
        ax_attr_size(element, "AXSize"),
    ) {
        (Some(pos), Some(sz)) => Some(Rect {
            x: pos.x.round() as i32,
            y: pos.y.round() as i32,
            width: sz.width.round() as i32,
            height: sz.height.round() as i32,
        }),
        _ => None,
    };

    let mut states = Vec::new();
    if ax_copy_attr(element, "AXFocused")
        .and_then(|v| cf_to_bool(v.as_ptr()))
        .unwrap_or(false)
    {
        states.push("focused".to_string());
    }
    if ax_copy_attr(element, "AXEnabled")
        .and_then(|v| cf_to_bool(v.as_ptr()))
        .unwrap_or(true)
    {
        states.push("enabled".to_string());
    }

    let mut actions = Vec::new();
    let mut actions_ptr: *const c_void = ptr::null();
    let err = unsafe { AXUIElementCopyActionNames(element, &raw mut actions_ptr) };
    if err == K_AX_ERROR_SUCCESS {
        if let Some(arr) = CfOwned::from_ptr(actions_ptr) {
            unsafe {
                if CFGetTypeID(arr.as_ptr()) == CFArrayGetTypeID() {
                    let count = CFArrayGetCount(arr.as_ptr());
                    for i in 0..count {
                        let item = CFArrayGetValueAtIndex(arr.as_ptr(), i);
                        if let Some(act) = cf_to_string(item) {
                            actions.push(act);
                        }
                    }
                }
            }
        }
    }

    let mut children = Vec::new();
    if depth < max_depth && *remaining > 0 {
        if let Some(child_arr) = ax_copy_attr(element, "AXChildren") {
            unsafe {
                if CFGetTypeID(child_arr.as_ptr()) == CFArrayGetTypeID() {
                    let count = CFArrayGetCount(child_arr.as_ptr());
                    for i in 0..count {
                        if *remaining == 0 {
                            break;
                        }
                        let child_ptr = CFArrayGetValueAtIndex(child_arr.as_ptr(), i);
                        if let Some(node) =
                            walk_ax_element(child_ptr, depth + 1, max_depth, remaining)
                        {
                            children.push(node);
                        }
                    }
                }
            }
        }
    }

    Some(build_ax_node(
        role,
        subrole.as_deref(),
        name,
        raw_value,
        states,
        bounds,
        actions,
        children,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_text_field_never_exposes_value() {
        let node = build_ax_node(
            "AXSecureTextField".to_string(),
            None,
            Some("Password".to_string()),
            Some("super-secret".to_string()),
            vec!["focused".to_string()],
            Some(Rect {
                x: 100,
                y: 200,
                width: 240,
                height: 32,
            }),
            vec!["AXConfirm".to_string()],
            vec![],
        );
        assert_eq!(node.is_password, Some(true));
        assert_eq!(node.value, None);
        assert!(node.element_ref.starts_with("ax_"));
        assert_eq!(node.element_ref.len(), 15);
    }

    #[test]
    fn ax_tree_lookup_and_hit_test() {
        let child = build_ax_node(
            "AXButton".to_string(),
            None,
            Some("Submit".to_string()),
            None,
            vec!["enabled".to_string()],
            Some(Rect {
                x: 20,
                y: 30,
                width: 80,
                height: 24,
            }),
            vec!["AXPress".to_string()],
            vec![],
        );
        let child_ref = child.element_ref.clone();
        let root = build_ax_node(
            "AXWindow".to_string(),
            None,
            Some("Settings".to_string()),
            None,
            vec![],
            Some(Rect {
                x: 0,
                y: 0,
                width: 400,
                height: 300,
            }),
            vec![],
            vec![child],
        );

        assert!(find_node_by_ref(&root, &child_ref).is_some());
        let hit = hit_test_point(&root, 40.0, 40.0).expect("hit button");
        assert_eq!(hit.element_ref, child_ref);
        assert_eq!(rect_center(hit.bounds.expect("bounds")), (60.0, 42.0));
    }
}
