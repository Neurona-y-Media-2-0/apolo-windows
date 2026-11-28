use image::imageops::FilterType;
use std::cell::RefCell;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateBitmap, CreateFontW, CreatePen, CreateRoundRectRgn, CreateSolidBrush,
    DeleteObject, DrawTextW, EndPaint, FillRect, InvalidateRect, RoundRect, ScreenToClient,
    SelectObject, SetBkMode, SetTextColor, SetWindowRgn, CLEARTYPE_QUALITY, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, FW_BOLD, FW_NORMAL, FW_SEMIBOLD,
    PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow, DrawIconEx,
    GetCursorPos, GetSystemMetrics, LoadCursorW, PostMessageW, RegisterClassW, SetCursor,
    SetWindowPos, ShowWindow, DI_NORMAL, HICON, HWND_TOPMOST, ICONINFO, IDC_ARROW, IDC_HAND,
    MB_ICONHAND, SM_CXSCREEN, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, SW_SHOWNOACTIVATE, WM_APP,
    WM_DESTROY, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_PAINT, WM_SETCURSOR, WNDCLASSW,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

pub const BANNER_WIDTH: i32 = 760;
pub const BANNER_HEIGHT: i32 = 112;
pub const WM_APP_SHOW_OVERLAY: u32 = WM_APP + 42;

const OPEN_BTN_RECT: RECT = RECT {
    left: 520,
    top: 36,
    right: 628,
    bottom: 76,
};
const ACK_BTN_RECT: RECT = RECT {
    left: 636,
    top: 36,
    right: 742,
    bottom: 76,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayAction {
    OpenPanel,
    Acknowledge,
}

#[derive(Debug, Clone)]
pub struct OverlayPayload {
    pub guard_label: String,
    pub title: String,
    pub detail: String,
    pub action_taken: String,
}

static OVERLAY_HWND: AtomicIsize = AtomicIsize::new(0);
static LATEST_OVERLAY: Mutex<Option<OverlayPayload>> = Mutex::new(None);

struct OverlayHandlers {
    shield_icon: HICON,
    on_open_panel: Box<dyn Fn()>,
    on_acknowledge: Box<dyn Fn()>,
}

thread_local! {
    static OVERLAY_HANDLERS: RefCell<Option<OverlayHandlers>> = const { RefCell::new(None) };
}

fn colorref(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn point_in_rect(x: i32, y: i32, r: &RECT) -> bool {
    x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
}

pub fn hit_test_overlay_buttons(x: i32, y: i32) -> Option<OverlayAction> {
    if point_in_rect(x, y, &OPEN_BTN_RECT) {
        Some(OverlayAction::OpenPanel)
    } else if point_in_rect(x, y, &ACK_BTN_RECT) {
        Some(OverlayAction::Acknowledge)
    } else {
        None
    }
}

pub fn trigger_screen_alert(payload: OverlayPayload) {
    if let Ok(mut guard) = LATEST_OVERLAY.lock() {
        *guard = Some(payload);
    }
    let raw = OVERLAY_HWND.load(Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let _ = PostMessageW(raw as HWND, WM_APP_SHOW_OVERLAY, 0, 0);
        }
    }
}

pub fn hide_overlay_window() {
    let raw = OVERLAY_HWND.load(Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            ShowWindow(raw as HWND, SW_HIDE);
        }
    }
}

pub fn destroy_overlay_window() {
    let raw = OVERLAY_HWND.swap(0, Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            ShowWindow(raw as HWND, SW_HIDE);
            let _ = DestroyWindow(raw as HWND);
        }
    }
    OVERLAY_HANDLERS.with(|cell| {
        if let Some(h) = cell.borrow_mut().take() {
            if !h.shield_icon.is_null() {
                unsafe {
                    let _ = DestroyIcon(h.shield_icon);
                }
            }
        }
    });
}

fn build_hicon_from_png(png_bytes: &[u8], target_size: u32) -> HICON {
    let Ok(decoded) = image::load_from_memory(png_bytes) else {
        return ptr::null_mut();
    };
    let rgba = decoded
        .resize_exact(target_size, target_size, FilterType::Lanczos3)
        .into_rgba8();
    let mut bgra = rgba.into_raw();
    for px in bgra.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }

    let mask_bytes = vec![0u8; ((target_size * target_size) / 8) as usize];
    unsafe {
        let h_color = CreateBitmap(
            target_size as i32,
            target_size as i32,
            1,
            32,
            bgra.as_ptr() as *const _,
        );
        let h_mask = CreateBitmap(
            target_size as i32,
            target_size as i32,
            1,
            1,
            mask_bytes.as_ptr() as *const _,
        );
        if h_color.is_null() || h_mask.is_null() {
            if !h_color.is_null() {
                DeleteObject(h_color);
            }
            if !h_mask.is_null() {
                DeleteObject(h_mask);
            }
            return ptr::null_mut();
        }
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: h_mask,
            hbmColor: h_color,
        };
        let icon = CreateIconIndirect(&info);
        DeleteObject(h_color);
        DeleteObject(h_mask);
        icon
    }
}

pub fn init_overlay_window(
    alert_png_128: &[u8],
    on_open_panel: Box<dyn Fn()>,
    on_acknowledge: Box<dyn Fn()>,
) -> HWND {
    let existing = OVERLAY_HWND.load(Ordering::SeqCst);
    if existing != 0 {
        return existing as HWND;
    }

    let shield_icon = build_hicon_from_png(alert_png_128, 48);
    OVERLAY_HANDLERS.with(|cell| {
        *cell.borrow_mut() = Some(OverlayHandlers {
            shield_icon,
            on_open_panel,
            on_acknowledge,
        });
    });

    let class_name = to_wide("AegisQRO_ScreenAlertOverlay");
    let title = to_wide("AegisQRO Alerta");

    unsafe {
        let h_instance = GetModuleHandleW(ptr::null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(overlay_wnd_proc),
            hInstance: h_instance,
            lpszClassName: class_name.as_ptr(),
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP,
            0,
            28,
            BANNER_WIDTH,
            BANNER_HEIGHT,
            ptr::null_mut(),
            ptr::null_mut(),
            h_instance,
            ptr::null(),
        );

        if !hwnd.is_null() {
            let corner_pref: i32 = DWMWCP_ROUND;
            let dwm_res = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                (&corner_pref as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
            if dwm_res != 0 {
                let rgn = CreateRoundRectRgn(0, 0, BANNER_WIDTH + 1, BANNER_HEIGHT + 1, 18, 18);
                if !rgn.is_null() {
                    SetWindowRgn(hwnd, rgn, 1);
                }
            }
            OVERLAY_HWND.store(hwnd as isize, Ordering::SeqCst);
        }
        hwnd
    }
}

fn draw_text_line(
    hdc: *mut core::ffi::c_void,
    text: &str,
    mut rect: RECT,
    font: *mut core::ffi::c_void,
    color: u32,
    flags: u32,
) {
    let wide = to_wide(text);
    unsafe {
        let old_font = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        DrawTextW(hdc, wide.as_ptr(), (wide.len() - 1) as i32, &mut rect, flags);
        SelectObject(hdc, old_font);
    }
}

unsafe fn paint_overlay(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    if hdc.is_null() {
        return;
    }

    let payload = LATEST_OVERLAY
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or(OverlayPayload {
            guard_label: "Protección Activa".into(),
            title: "Amenaza bloqueada por AegisQRO".into(),
            detail: "Se detuvo una actividad sospechosa en tu equipo Windows.".into(),
            action_taken: "BLOCKED".into(),
        });

    let full_rect = RECT {
        left: 0,
        top: 0,
        right: BANNER_WIDTH,
        bottom: BANNER_HEIGHT,
    };
    let bg_brush = CreateSolidBrush(colorref(255, 255, 255));
    FillRect(hdc, &full_rect, bg_brush);

    let border_pen = CreatePen(PS_SOLID, 2, colorref(235, 196, 194));
    let old_brush = SelectObject(hdc, bg_brush);
    let old_pen = SelectObject(hdc, border_pen);
    RoundRect(hdc, 1, 1, BANNER_WIDTH - 1, BANNER_HEIGHT - 1, 20, 20);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);

    // Círculo rojo suave detrás del escudo
    let soft_red_brush = CreateSolidBrush(colorref(255, 242, 241));
    let soft_red_pen = CreatePen(PS_SOLID, 1, colorref(255, 224, 222));
    let osb = SelectObject(hdc, soft_red_brush);
    let osp = SelectObject(hdc, soft_red_pen);
    RoundRect(hdc, 16, 28, 72, 84, 56, 56);
    SelectObject(hdc, osp);
    SelectObject(hdc, osb);

    // Escudo rojo 48x48
    OVERLAY_HANDLERS.with(|cell| {
        if let Some(h) = cell.borrow().as_ref() {
            if !h.shield_icon.is_null() {
                DrawIconEx(hdc, 20, 32, h.shield_icon, 48, 48, 0, ptr::null_mut(), DI_NORMAL);
            }
        }
    });

    SetBkMode(hdc, TRANSPARENT as i32);
    let font_face = to_wide("Segoe UI");
    let badge_font = CreateFontW(
        -11,
        0,
        0,
        0,
        FW_BOLD as i32,
        0,
        0,
        0,
        0,
        0,
        0,
        CLEARTYPE_QUALITY as u32,
        0,
        font_face.as_ptr(),
    );
    let title_font = CreateFontW(
        -17,
        0,
        0,
        0,
        FW_BOLD as i32,
        0,
        0,
        0,
        0,
        0,
        0,
        CLEARTYPE_QUALITY as u32,
        0,
        font_face.as_ptr(),
    );
    let body_font = CreateFontW(
        -13,
        0,
        0,
        0,
        FW_NORMAL as i32,
        0,
        0,
        0,
        0,
        0,
        0,
        CLEARTYPE_QUALITY as u32,
        0,
        font_face.as_ptr(),
    );
    let btn_font = CreateFontW(
        -13,
        0,
        0,
        0,
        FW_SEMIBOLD as i32,
        0,
        0,
        0,
        0,
        0,
        0,
        CLEARTYPE_QUALITY as u32,
        0,
        font_face.as_ptr(),
    );

    // Píldora roja suave "AEGISQRO ALERTA"
    let ob = SelectObject(hdc, soft_red_brush);
    let op = SelectObject(hdc, soft_red_pen);
    RoundRect(hdc, 84, 16, 208, 38, 22, 22);
    SelectObject(hdc, op);
    SelectObject(hdc, ob);

    draw_text_line(
        hdc,
        "AEGISQRO ALERTA",
        RECT {
            left: 84,
            top: 16,
            right: 208,
            bottom: 38,
        },
        badge_font,
        colorref(255, 59, 48),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    draw_text_line(
        hdc,
        &payload.guard_label.to_ascii_uppercase(),
        RECT {
            left: 216,
            top: 16,
            right: 506,
            bottom: 38,
        },
        badge_font,
        colorref(110, 110, 115),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    draw_text_line(
        hdc,
        &payload.title,
        RECT {
            left: 84,
            top: 42,
            right: 506,
            bottom: 66,
        },
        title_font,
        colorref(29, 29, 31),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let sub = format!("{} · Acción: {}", payload.detail, payload.action_taken);
    draw_text_line(
        hdc,
        &sub,
        RECT {
            left: 84,
            top: 68,
            right: 506,
            bottom: 94,
        },
        body_font,
        colorref(110, 110, 115),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    // Botón píldora Azul Apple "Abrir panel"
    let blue_brush = CreateSolidBrush(colorref(0, 113, 227));
    let blue_pen = CreatePen(PS_SOLID, 1, colorref(0, 113, 227));
    let ob1 = SelectObject(hdc, blue_brush);
    let op1 = SelectObject(hdc, blue_pen);
    RoundRect(
        hdc,
        OPEN_BTN_RECT.left,
        OPEN_BTN_RECT.top,
        OPEN_BTN_RECT.right,
        OPEN_BTN_RECT.bottom,
        40,
        40,
    );
    SelectObject(hdc, op1);
    SelectObject(hdc, ob1);
    draw_text_line(
        hdc,
        "Abrir panel",
        OPEN_BTN_RECT,
        btn_font,
        colorref(255, 255, 255),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    // Botón píldora secundario "Entendido"
    let ack_brush = CreateSolidBrush(colorref(242, 242, 247));
    let ack_pen = CreatePen(PS_SOLID, 1, colorref(220, 220, 226));
    let ob2 = SelectObject(hdc, ack_brush);
    let op2 = SelectObject(hdc, ack_pen);
    RoundRect(
        hdc,
        ACK_BTN_RECT.left,
        ACK_BTN_RECT.top,
        ACK_BTN_RECT.right,
        ACK_BTN_RECT.bottom,
        40,
        40,
    );
    SelectObject(hdc, op2);
    SelectObject(hdc, ob2);
    draw_text_line(
        hdc,
        "Entendido",
        ACK_BTN_RECT,
        btn_font,
        colorref(29, 29, 31),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    DeleteObject(ack_pen);
    DeleteObject(ack_brush);
    DeleteObject(blue_pen);
    DeleteObject(blue_brush);
    DeleteObject(soft_red_pen);
    DeleteObject(soft_red_brush);
    DeleteObject(btn_font);
    DeleteObject(body_font);
    DeleteObject(title_font);
    DeleteObject(badge_font);
    DeleteObject(border_pen);
    DeleteObject(bg_brush);

    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn overlay_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_APP_SHOW_OVERLAY => {
            let screen_w = GetSystemMetrics(SM_CXSCREEN);
            let x = ((screen_w - BANNER_WIDTH) / 2).max(12);
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                x,
                28,
                BANNER_WIDTH,
                BANNER_HEIGHT,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let _ = InvalidateRect(hwnd, ptr::null(), 1);
            let _ = MessageBeep(MB_ICONHAND);
            0
        }
        WM_PAINT => {
            paint_overlay(hwnd);
            0
        }
        WM_SETCURSOR | WM_MOUSEMOVE => {
            let mut pt = POINT { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = ScreenToClient(hwnd, &mut pt);
            let cursor_id = if hit_test_overlay_buttons(pt.x, pt.y).is_some() {
                IDC_HAND
            } else {
                IDC_ARROW
            };
            SetCursor(LoadCursorW(ptr::null_mut(), cursor_id));
            if msg == WM_SETCURSOR {
                1
            } else {
                0
            }
        }
        WM_LBUTTONDOWN => 0,
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            match hit_test_overlay_buttons(x, y) {
                Some(OverlayAction::OpenPanel) => {
                    ShowWindow(hwnd, SW_HIDE);
                    OVERLAY_HANDLERS.with(|cell| {
                        if let Some(h) = cell.borrow().as_ref() {
                            (h.on_open_panel)();
                        }
                    });
                }
                Some(OverlayAction::Acknowledge) => {
                    ShowWindow(hwnd, SW_HIDE);
                    OVERLAY_HANDLERS.with(|cell| {
                        if let Some(h) = cell.borrow().as_ref() {
                            (h.on_acknowledge)();
                        }
                    });
                }
                None => {}
            }
            0
        }
        WM_DESTROY => {
            OVERLAY_HWND.store(0, Ordering::SeqCst);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindowVisible, SendMessageW};

    #[test]
    fn hit_tests_open_and_acknowledge_buttons() {
        assert_eq!(
            hit_test_overlay_buttons(560, 56),
            Some(OverlayAction::OpenPanel)
        );
        assert_eq!(
            hit_test_overlay_buttons(690, 56),
            Some(OverlayAction::Acknowledge)
        );
        assert_eq!(hit_test_overlay_buttons(100, 56), None);
    }

    #[test]
    fn creates_shows_and_hides_topmost_overlay_window() {
        let icon_bytes = include_bytes!("../assets/icon-alert-128.png");
        let hwnd = init_overlay_window(icon_bytes, Box::new(|| {}), Box::new(|| {}));
        assert!(!hwnd.is_null());
        assert_eq!(unsafe { IsWindowVisible(hwnd) }, 0);

        if let Ok(mut g) = LATEST_OVERLAY.lock() {
            *g = Some(OverlayPayload {
                guard_label: "Terminal / ClickFix".into(),
                title: "Prueba de Alerta en Pantalla".into(),
                detail: "Se neutralizó comando malicioso".into(),
                action_taken: "CLIPBOARD_CLEARED".into(),
            });
        }

        unsafe {
            SendMessageW(hwnd, WM_APP_SHOW_OVERLAY, 0, 0);
        }
        assert_ne!(unsafe { IsWindowVisible(hwnd) }, 0);

        hide_overlay_window();
        assert_eq!(unsafe { IsWindowVisible(hwnd) }, 0);

        destroy_overlay_window();
        assert_eq!(OVERLAY_HWND.load(Ordering::SeqCst), 0);
    }
}
