//! Windows UI Automation (COM `IUIAutomation`) accessibility tree traversal and password-field guardrails.

use vanta_desk_protocol::{AxNode, Rect};

/// Win32 Edit control password style flag (`ES_PASSWORD`).
pub const ES_PASSWORD: u32 = 0x0020;

/// Standard Windows UI Automation control type IDs.
pub const UIA_BUTTON_CONTROL_TYPE_ID: i32 = 50000;
pub const UIA_CALENDAR_CONTROL_TYPE_ID: i32 = 50001;
pub const UIA_CHECKBOX_CONTROL_TYPE_ID: i32 = 50002;
pub const UIA_COMBOBOX_CONTROL_TYPE_ID: i32 = 50003;
pub const UIA_EDIT_CONTROL_TYPE_ID: i32 = 50004;
pub const UIA_HYPERLINK_CONTROL_TYPE_ID: i32 = 50005;
pub const UIA_IMAGE_CONTROL_TYPE_ID: i32 = 50006;
pub const UIA_LISTITEM_CONTROL_TYPE_ID: i32 = 50007;
pub const UIA_LIST_CONTROL_TYPE_ID: i32 = 50008;
pub const UIA_MENU_CONTROL_TYPE_ID: i32 = 50009;
pub const UIA_MENUBAR_CONTROL_TYPE_ID: i32 = 50010;
pub const UIA_MENUITEM_CONTROL_TYPE_ID: i32 = 50011;
pub const UIA_PROGRESSBAR_CONTROL_TYPE_ID: i32 = 50012;
pub const UIA_RADIOBUTTON_CONTROL_TYPE_ID: i32 = 50013;
pub const UIA_SCROLLBAR_CONTROL_TYPE_ID: i32 = 50014;
pub const UIA_SLIDER_CONTROL_TYPE_ID: i32 = 50015;
pub const UIA_SPINNER_CONTROL_TYPE_ID: i32 = 50016;
pub const UIA_STATUSBAR_CONTROL_TYPE_ID: i32 = 50017;
pub const UIA_TAB_CONTROL_TYPE_ID: i32 = 50018;
pub const UIA_TABITEM_CONTROL_TYPE_ID: i32 = 50019;
pub const UIA_TEXT_CONTROL_TYPE_ID: i32 = 50020;
pub const UIA_TOOLBAR_CONTROL_TYPE_ID: i32 = 50021;
pub const UIA_TOOLTIP_CONTROL_TYPE_ID: i32 = 50022;
pub const UIA_TREE_CONTROL_TYPE_ID: i32 = 50023;
pub const UIA_TREEITEM_CONTROL_TYPE_ID: i32 = 50024;
pub const UIA_CUSTOM_CONTROL_TYPE_ID: i32 = 50025;
pub const UIA_GROUP_CONTROL_TYPE_ID: i32 = 50026;
pub const UIA_DATAGRID_CONTROL_TYPE_ID: i32 = 50028;
pub const UIA_DATAITEM_CONTROL_TYPE_ID: i32 = 50029;
pub const UIA_DOCUMENT_CONTROL_TYPE_ID: i32 = 50030;
pub const UIA_SPLITBUTTON_CONTROL_TYPE_ID: i32 = 50031;
pub const UIA_WINDOW_CONTROL_TYPE_ID: i32 = 50032;
pub const UIA_PANE_CONTROL_TYPE_ID: i32 = 50033;
pub const UIA_TABLE_CONTROL_TYPE_ID: i32 = 50036;
pub const UIA_TITLEBAR_CONTROL_TYPE_ID: i32 = 50037;

/// Maps a Windows UIA `CONTROLTYPEID` into a normalized Vanta Desk role string.
#[must_use]
pub fn control_type_to_role(control_type_id: i32) -> &'static str {
    match control_type_id {
        UIA_BUTTON_CONTROL_TYPE_ID | UIA_SPLITBUTTON_CONTROL_TYPE_ID => "button",
        UIA_CALENDAR_CONTROL_TYPE_ID => "calendar",
        UIA_CHECKBOX_CONTROL_TYPE_ID => "checkbox",
        UIA_COMBOBOX_CONTROL_TYPE_ID => "combobox",
        UIA_EDIT_CONTROL_TYPE_ID => "edit",
        UIA_HYPERLINK_CONTROL_TYPE_ID => "link",
        UIA_IMAGE_CONTROL_TYPE_ID => "image",
        UIA_LISTITEM_CONTROL_TYPE_ID => "listitem",
        UIA_LIST_CONTROL_TYPE_ID => "list",
        UIA_MENU_CONTROL_TYPE_ID => "menu",
        UIA_MENUBAR_CONTROL_TYPE_ID => "menubar",
        UIA_MENUITEM_CONTROL_TYPE_ID => "menuitem",
        UIA_PROGRESSBAR_CONTROL_TYPE_ID => "progressbar",
        UIA_RADIOBUTTON_CONTROL_TYPE_ID => "radio",
        UIA_SCROLLBAR_CONTROL_TYPE_ID => "scrollbar",
        UIA_SLIDER_CONTROL_TYPE_ID => "slider",
        UIA_SPINNER_CONTROL_TYPE_ID => "spinbutton",
        UIA_STATUSBAR_CONTROL_TYPE_ID => "statusbar",
        UIA_TAB_CONTROL_TYPE_ID => "tablist",
        UIA_TABITEM_CONTROL_TYPE_ID => "tab",
        UIA_TEXT_CONTROL_TYPE_ID => "text",
        UIA_TOOLBAR_CONTROL_TYPE_ID => "toolbar",
        UIA_TOOLTIP_CONTROL_TYPE_ID => "tooltip",
        UIA_TREE_CONTROL_TYPE_ID => "tree",
        UIA_TREEITEM_CONTROL_TYPE_ID => "treeitem",
        UIA_GROUP_CONTROL_TYPE_ID => "group",
        UIA_DATAGRID_CONTROL_TYPE_ID | UIA_TABLE_CONTROL_TYPE_ID => "table",
        UIA_DATAITEM_CONTROL_TYPE_ID => "cell",
        UIA_DOCUMENT_CONTROL_TYPE_ID => "document",
        UIA_WINDOW_CONTROL_TYPE_ID => "window",
        UIA_PANE_CONTROL_TYPE_ID => "pane",
        UIA_TITLEBAR_CONTROL_TYPE_ID => "titlebar",
        UIA_CUSTOM_CONTROL_TYPE_ID => "custom",
        _ => "unknown",
    }
}

/// Returns true if a Win32 `GWL_STYLE` bitmask contains `ES_PASSWORD` (`0x0020`).
#[must_use]
pub fn is_win32_password_edit_style(window_style: u32) -> bool {
    (window_style & ES_PASSWORD) != 0
}

/// Intermediate snapshot of a UIA element used to build an `AxNode` deterministically.
#[derive(Debug, Clone)]
pub struct UiaElementSnapshot {
    pub element_ref: String,
    pub control_type_id: i32,
    pub name: Option<String>,
    pub automation_id: Option<String>,
    pub value: Option<String>,
    pub bounds: Option<Rect>,
    pub is_enabled: bool,
    pub has_keyboard_focus: bool,
    pub is_offscreen: bool,
    pub is_password: bool,
}

/// Converts a `UiaElementSnapshot` into a protocol `AxNode`.
///
/// Security invariant: whenever `is_password` is true, `value` is unconditionally stripped
/// (`None`) and `is_password` is set to `Some(true)` so password contents never enter
/// observations or audit logs.
#[must_use]
pub fn build_ax_node(snap: UiaElementSnapshot, children: Vec<AxNode>) -> AxNode {
    let mut states = Vec::new();
    if snap.is_enabled {
        states.push("enabled".to_string());
    } else {
        states.push("disabled".to_string());
    }
    if snap.has_keyboard_focus {
        states.push("focused".to_string());
    }
    if snap.is_offscreen {
        states.push("offscreen".to_string());
    }
    if let Some(auto_id) = snap.automation_id {
        if !auto_id.trim().is_empty() {
            states.push(format!("automation_id:{auto_id}"));
        }
    }

    let role = if snap.is_password {
        "password".to_string()
    } else {
        control_type_to_role(snap.control_type_id).to_string()
    };

    // Never expose values on password controls.
    let safe_value = if snap.is_password { None } else { snap.value };

    AxNode {
        element_ref: snap.element_ref,
        role,
        name: snap.name.filter(|s| !s.trim().is_empty()),
        value: safe_value,
        states: if states.is_empty() {
            None
        } else {
            Some(states)
        },
        bounds: snap.bounds,
        actions: None,
        is_password: if snap.is_password { Some(true) } else { None },
        children: if children.is_empty() {
            None
        } else {
            Some(children)
        },
    }
}

/// Looks up an `AxNode` by `element_ref`.
#[must_use]
pub fn find_node_by_ref<'a>(root: &'a AxNode, element_ref: &str) -> Option<&'a AxNode> {
    root.find_by_ref(element_ref)
}

/// Finds the deepest `AxNode` whose bounding rectangle contains `(px, py)`.
#[must_use]
pub fn hit_test_point(root: &AxNode, px: f64, py: f64) -> Option<&AxNode> {
    root.find_at_point(px, py)
}

/// Computes the center point of a bounding rectangle.
#[must_use]
pub fn rect_center(rect: Rect) -> (f64, f64) {
    (
        f64::from(rect.x) + f64::from(rect.width) / 2.0,
        f64::from(rect.y) + f64::from(rect.height) / 2.0,
    )
}

/// Probes whether Windows UI Automation COM (`CUIAutomation`) can be instantiated.
#[must_use]
pub fn probe_uia_available() -> bool {
    #[cfg(target_os = "windows")]
    {
        win32_uia::probe_uia_available()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Captures a bounded UI Automation accessibility tree rooted at the foreground window.
#[must_use]
pub fn capture_foreground_uia_tree(max_depth: usize, max_nodes: usize) -> Option<AxNode> {
    #[cfg(target_os = "windows")]
    {
        win32_uia::capture_foreground_uia_tree(max_depth, max_nodes)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (max_depth, max_nodes);
        None
    }
}

#[cfg(target_os = "windows")]
mod win32_uia {
    use vanta_desk_protocol::{AxNode, Rect};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::Win32::UI::Accessibility::{
        CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationTreeWalker,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    use super::{UiaElementSnapshot, build_ax_node};

    struct ComGuard {
        should_uninit: bool,
    }

    impl ComGuard {
        fn init_mta() -> Self {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            // S_OK (0) or S_FALSE (1) means COM initialized on this thread and must be balanced.
            Self {
                should_uninit: hr.is_ok(),
            }
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    pub fn probe_uia_available() -> bool {
        let _com = ComGuard::init_mta();
        let uia: Result<IUIAutomation, _> =
            unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) };
        uia.is_ok()
    }

    pub fn capture_foreground_uia_tree(max_depth: usize, max_nodes: usize) -> Option<AxNode> {
        let _com = ComGuard::init_mta();
        let uia: IUIAutomation =
            unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }.ok()?;
        let walker: IUIAutomationTreeWalker = unsafe { uia.ControlViewWalker() }.ok()?;

        let fg = unsafe { GetForegroundWindow() };
        let root_el: IUIAutomationElement = if !fg.is_null() {
            unsafe { uia.ElementFromHandle(HWND(fg)) }
                .or_else(|_| unsafe { uia.GetFocusedElement() })
                .ok()?
        } else {
            unsafe { uia.GetFocusedElement() }.ok()?
        };

        let mut counter: usize = 0;
        walk_element(&walker, &root_el, 0, max_depth, max_nodes, &mut counter)
    }

    fn walk_element(
        walker: &IUIAutomationTreeWalker,
        el: &IUIAutomationElement,
        depth: usize,
        max_depth: usize,
        max_nodes: usize,
        counter: &mut usize,
    ) -> Option<AxNode> {
        if *counter >= max_nodes {
            return None;
        }
        *counter += 1;
        let idx = *counter;

        let control_type_id = unsafe { el.CurrentControlType() }.map(|c| c.0).unwrap_or(0);
        let name = unsafe { el.CurrentName() }
            .ok()
            .map(|b| b.to_string())
            .filter(|s| !s.is_empty());
        let automation_id = unsafe { el.CurrentAutomationId() }
            .ok()
            .map(|b| b.to_string())
            .filter(|s| !s.is_empty());
        let bounds = unsafe { el.CurrentBoundingRectangle() }.ok().and_then(|r| {
            let w = r.right - r.left;
            let h = r.bottom - r.top;
            if w > 0 && h > 0 {
                Some(Rect {
                    x: r.left,
                    y: r.top,
                    width: w,
                    height: h,
                })
            } else {
                None
            }
        });
        let is_enabled = unsafe { el.CurrentIsEnabled() }
            .map(|b| b.as_bool())
            .unwrap_or(true);
        let has_keyboard_focus = unsafe { el.CurrentHasKeyboardFocus() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        let is_offscreen = unsafe { el.CurrentIsOffscreen() }
            .map(|b| b.as_bool())
            .unwrap_or(false);
        let is_password = unsafe { el.CurrentIsPassword() }
            .map(|b| b.as_bool())
            .unwrap_or(false);

        let mut children = Vec::new();
        if depth < max_depth && *counter < max_nodes {
            if let Ok(mut child) = unsafe { walker.GetFirstChildElement(el) } {
                loop {
                    if *counter >= max_nodes {
                        break;
                    }
                    if let Some(node) =
                        walk_element(walker, &child, depth + 1, max_depth, max_nodes, counter)
                    {
                        children.push(node);
                    }
                    match unsafe { walker.GetNextSiblingElement(&child) } {
                        Ok(next) => child = next,
                        Err(_) => break,
                    }
                }
            }
        }

        Some(build_ax_node(
            UiaElementSnapshot {
                element_ref: format!("uia:{idx}"),
                control_type_id,
                name,
                automation_id,
                value: None, // Never read value patterns directly during tree capture.
                bounds,
                is_enabled,
                has_keyboard_focus,
                is_offscreen,
                is_password,
            },
            children,
        ))
    }
}
