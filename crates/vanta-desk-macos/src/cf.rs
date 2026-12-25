//! Direct C-ABI bindings to macOS CoreFoundation, CoreGraphics, and ApplicationServices.
//!
//! Keeping these minimal externs in one audited module avoids heavy or fragile ObjC binding
//! crates across macOS SDK versions and works identically on x86_64 and aarch64.

#![cfg(target_os = "macos")]
#![allow(dead_code)]

use core::ffi::{c_char, c_void};
use std::ptr;

pub const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
pub const K_CF_NUMBER_SINT32_TYPE: isize = 3;
pub const K_CF_NUMBER_SINT64_TYPE: isize = 4;
pub const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;

pub const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
pub const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;
pub const K_CG_NULL_WINDOW_ID: u32 = 0;

pub const K_CG_HID_EVENT_TAP: u32 = 0;
pub const K_CG_SCROLL_EVENT_UNIT_PIXEL: u32 = 0;
pub const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;

pub const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
pub const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
pub const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;

pub const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
pub const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
pub const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
pub const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
pub const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
pub const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
pub const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;

pub const K_CG_MOUSE_EVENT_CLICK_STATE: u32 = 1;

pub const K_AX_ERROR_SUCCESS: i32 = 0;
pub const K_AX_VALUE_TYPE_CG_POINT: u32 = 1;
pub const K_AX_VALUE_TYPE_CG_SIZE: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGSize {
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGRect {
    pub origin: CGPoint,
    pub size: CGSize,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub fn CFRelease(cf: *const c_void);
    pub fn CFGetTypeID(cf: *const c_void) -> usize;
    pub fn CFStringGetTypeID() -> usize;
    pub fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    pub fn CFStringGetLength(the_string: *const c_void) -> isize;
    pub fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    pub fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    pub fn CFArrayGetTypeID() -> usize;
    pub fn CFArrayGetCount(the_array: *const c_void) -> isize;
    pub fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
    pub fn CFDictionaryGetTypeID() -> usize;
    pub fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
    pub fn CFNumberGetTypeID() -> usize;
    pub fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
    pub fn CFBooleanGetTypeID() -> usize;
    pub fn CFBooleanGetValue(boolean: *const c_void) -> u8;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub fn CGPreflightScreenCaptureAccess() -> bool;
    pub fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut u32,
        display_count: *mut u32,
    ) -> i32;
    pub fn CGMainDisplayID() -> u32;
    pub fn CGDisplayBounds(display: u32) -> CGRect;
    pub fn CGDisplayCopyDisplayMode(display: u32) -> *const c_void;
    pub fn CGDisplayModeGetWidth(mode: *const c_void) -> usize;
    pub fn CGDisplayModeGetHeight(mode: *const c_void) -> usize;
    pub fn CGDisplayModeGetPixelWidth(mode: *const c_void) -> usize;
    pub fn CGDisplayModeGetPixelHeight(mode: *const c_void) -> usize;
    pub fn CGDisplayModeRelease(mode: *const c_void);
    pub fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> *const c_void;
    pub fn CGRectMakeWithDictionaryRepresentation(dict: *const c_void, rect: *mut CGRect) -> bool;
    pub fn CGEventCreateMouseEvent(
        source: *const c_void,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> *mut c_void;
    pub fn CGEventCreateScrollWheelEvent2(
        source: *const c_void,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
        wheel3: i32,
    ) -> *mut c_void;
    pub fn CGEventCreateKeyboardEvent(
        source: *const c_void,
        virtual_key: u16,
        key_down: bool,
    ) -> *mut c_void;
    pub fn CGEventKeyboardSetUnicodeString(
        event: *mut c_void,
        string_length: usize,
        unicode_string: *const u16,
    );
    pub fn CGEventSetFlags(event: *mut c_void, flags: u64);
    pub fn CGEventSetIntegerValueField(event: *mut c_void, field: u32, value: i64);
    pub fn CGEventPost(tap: u32, event: *mut c_void);
}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    pub fn AXIsProcessTrusted() -> u8;
    pub fn AXUIElementCreateSystemWide() -> *const c_void;
    pub fn AXUIElementCreateApplication(pid: i32) -> *const c_void;
    pub fn AXUIElementCopyAttributeValue(
        element: *const c_void,
        attribute: *const c_void,
        value: *mut *const c_void,
    ) -> i32;
    pub fn AXUIElementCopyActionNames(element: *const c_void, names: *mut *const c_void) -> i32;
    pub fn AXUIElementPerformAction(element: *const c_void, action: *const c_void) -> i32;
    pub fn AXUIElementSetAttributeValue(
        element: *const c_void,
        attribute: *const c_void,
        value: *const c_void,
    ) -> i32;
    pub fn AXValueGetTypeID() -> usize;
    pub fn AXValueGetValue(value: *const c_void, the_type: u32, value_ptr: *mut c_void) -> u8;
    pub fn AXUIElementGetPid(element: *const c_void, pid: *mut i32) -> i32;
}

/// RAII guard for owned CoreFoundation / CoreGraphics / AXUIElement objects released via CFRelease.
pub struct CfOwned(*const c_void);

impl CfOwned {
    /// Wraps a non-null owned pointer, returning None if null.
    #[must_use]
    pub fn from_ptr(ptr: *const c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    /// Returns the underlying immutable CF pointer.
    #[must_use]
    pub fn as_ptr(&self) -> *const c_void {
        self.0
    }

    /// Returns the underlying mutable pointer (e.g., for CGEventRef).
    #[must_use]
    pub fn as_mut_ptr(&self) -> *mut c_void {
        self.0.cast_mut()
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

/// Creates an owned CFString from a Rust UTF-8 string slice.
#[must_use]
pub fn cf_string(s: &str) -> Option<CfOwned> {
    let bytes = s.as_bytes();
    let len = isize::try_from(bytes.len()).ok()?;
    let ptr = unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            bytes.as_ptr(),
            len,
            K_CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    CfOwned::from_ptr(ptr)
}

/// Converts a borrowed CFStringRef into a Rust String if the pointer is a valid CFString.
#[must_use]
pub fn cf_to_string(cf: *const c_void) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFStringGetTypeID() {
            return None;
        }
        let len = CFStringGetLength(cf);
        let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
        if max_size <= 0 {
            return None;
        }
        let mut buf = vec![0u8; max_size as usize];
        let ok = CFStringGetCString(
            cf,
            buf.as_mut_ptr().cast::<c_char>(),
            max_size,
            K_CF_STRING_ENCODING_UTF8,
        );
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..nul].to_vec()).ok()
    }
}

/// Reads an i64 from a borrowed CFNumberRef.
#[must_use]
pub fn cf_to_i64(cf: *const c_void) -> Option<i64> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFNumberGetTypeID() {
            return None;
        }
        let mut out: i64 = 0;
        let ok = CFNumberGetValue(cf, K_CF_NUMBER_SINT64_TYPE, (&raw mut out).cast::<c_void>());
        if ok != 0 { Some(out) } else { None }
    }
}

/// Reads a bool from a borrowed CFBooleanRef.
#[must_use]
pub fn cf_to_bool(cf: *const c_void) -> Option<bool> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFBooleanGetTypeID() {
            return None;
        }
        Some(CFBooleanGetValue(cf) != 0)
    }
}

/// Looks up a string key in a borrowed CFDictionaryRef.
#[must_use]
pub fn cf_dict_get(dict: *const c_void, key: &str) -> *const c_void {
    if dict.is_null() {
        return ptr::null();
    }
    let Some(cf_key) = cf_string(key) else {
        return ptr::null();
    };
    unsafe {
        if CFGetTypeID(dict) != CFDictionaryGetTypeID() {
            return ptr::null();
        }
        CFDictionaryGetValue(dict, cf_key.as_ptr())
    }
}

/// Reads a string value from a borrowed CFDictionaryRef.
#[must_use]
pub fn cf_dict_string(dict: *const c_void, key: &str) -> Option<String> {
    cf_to_string(cf_dict_get(dict, key))
}

/// Reads an integer value from a borrowed CFDictionaryRef.
#[must_use]
pub fn cf_dict_i64(dict: *const c_void, key: &str) -> Option<i64> {
    cf_to_i64(cf_dict_get(dict, key))
}

/// Reads a CGRect dictionary value from a borrowed CFDictionaryRef.
#[must_use]
pub fn cf_dict_rect(dict: *const c_void, key: &str) -> Option<CGRect> {
    let val = cf_dict_get(dict, key);
    if val.is_null() {
        return None;
    }
    let mut rect = CGRect::default();
    let ok = unsafe { CGRectMakeWithDictionaryRepresentation(val, &raw mut rect) };
    if ok { Some(rect) } else { None }
}

/// Copies an AXUIElement attribute value as an owned CF reference.
#[must_use]
pub fn ax_copy_attr(element: *const c_void, attr: &str) -> Option<CfOwned> {
    if element.is_null() {
        return None;
    }
    let cf_attr = cf_string(attr)?;
    let mut val: *const c_void = ptr::null();
    let err = unsafe { AXUIElementCopyAttributeValue(element, cf_attr.as_ptr(), &raw mut val) };
    if err == K_AX_ERROR_SUCCESS {
        CfOwned::from_ptr(val)
    } else {
        None
    }
}

/// Reads a CGPoint from an AXValueRef attribute.
#[must_use]
pub fn ax_attr_point(element: *const c_void, attr: &str) -> Option<CGPoint> {
    let owned = ax_copy_attr(element, attr)?;
    unsafe {
        if CFGetTypeID(owned.as_ptr()) != AXValueGetTypeID() {
            return None;
        }
        let mut pt = CGPoint::default();
        let ok = AXValueGetValue(
            owned.as_ptr(),
            K_AX_VALUE_TYPE_CG_POINT,
            (&raw mut pt).cast::<c_void>(),
        );
        if ok != 0 { Some(pt) } else { None }
    }
}

/// Reads a CGSize from an AXValueRef attribute.
#[must_use]
pub fn ax_attr_size(element: *const c_void, attr: &str) -> Option<CGSize> {
    let owned = ax_copy_attr(element, attr)?;
    unsafe {
        if CFGetTypeID(owned.as_ptr()) != AXValueGetTypeID() {
            return None;
        }
        let mut sz = CGSize::default();
        let ok = AXValueGetValue(
            owned.as_ptr(),
            K_AX_VALUE_TYPE_CG_SIZE,
            (&raw mut sz).cast::<c_void>(),
        );
        if ok != 0 { Some(sz) } else { None }
    }
}
