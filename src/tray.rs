//! The eframe window and notification icon share the Win32 UI thread.
//! No second event loop or pointer into the movable App is needed.
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::ptr;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    UI::{Shell::*, WindowsAndMessaging::*},
};

const ID: usize = 0x5641;
const CALLBACK: u32 = WM_APP + 0x711;

pub struct Tray(HWND);

impl Tray {
    pub fn attach(window: &impl HasWindowHandle) -> Option<Self> {
        let RawWindowHandle::Win32(raw) = window.window_handle().ok()?.as_raw() else {
            return None;
        };
        let hwnd = raw.hwnd.get() as HWND;
        // SAFETY: the live top-level HWND belongs to this thread. The callback
        // only carries the registered message ID, never a borrowed Rust pointer.
        unsafe {
            let restart = RegisterWindowMessageW(windows_sys::w!("TaskbarCreated"));
            if SetWindowSubclass(hwnd, Some(callback), ID, restart as usize) == 0 {
                return None;
            }
            if !publish(hwnd, NIM_ADD) {
                RemoveWindowSubclass(hwnd, Some(callback), ID);
                return None;
            }
        }
        Some(Self(hwnd))
    }

    pub fn hide(&self) -> bool {
        hide(self.0)
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            if RemoveWindowSubclass(self.0, Some(callback), ID) != 0 {
                remove(self.0);
            }
        }
    }
}

fn data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ID as u32,
        ..Default::default()
    }
}

fn remove(hwnd: HWND) {
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &data(hwnd));
    }
}

fn publish(hwnd: HWND, op: NOTIFY_ICON_MESSAGE) -> bool {
    let mut icon = data(hwnd);
    icon.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    icon.uCallbackMessage = CALLBACK;
    for (out, ch) in icon.szTip.iter_mut().zip("VPN Aggregator".encode_utf16()) {
        *out = ch;
    }
    // WM_GETICON returns a borrowed icon owned by winit. The fallback is shared.
    unsafe {
        icon.hIcon = SendMessageW(hwnd, WM_GETICON, ICON_SMALL as usize, 0) as HICON;
        if icon.hIcon.is_null() {
            icon.hIcon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
        }
        Shell_NotifyIconW(op, &icon) != 0
    }
}

fn hide(hwnd: HWND) -> bool {
    // Never hide the window if Explorer cannot show a way back.
    if !publish(hwnd, NIM_MODIFY) && !publish(hwnd, NIM_ADD) {
        return false;
    }
    unsafe {
        ShowWindow(hwnd, SW_HIDE);
    }
    true
}

fn show(hwnd: HWND) {
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
    }
}

fn menu(hwnd: HWND) {
    unsafe {
        let mut at = POINT::default();
        if GetCursorPos(&mut at) == 0 {
            return;
        }
        let popup = CreatePopupMenu();
        if popup.is_null() {
            return;
        }
        AppendMenuW(
            popup,
            MF_STRING,
            1,
            windows_sys::w!("Открыть VPN Aggregator"),
        );
        AppendMenuW(popup, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(popup, MF_STRING, 2, windows_sys::w!("Отключить и выйти"));
        SetForegroundWindow(hwnd);
        let choice = TrackPopupMenu(
            popup,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            at.x,
            at.y,
            0,
            hwnd,
            ptr::null(),
        );
        DestroyMenu(popup);
        PostMessageW(hwnd, WM_NULL, 0, 0);
        if choice == 1 || choice == 2 {
            show(hwnd);
        }
        // Let eframe take the same shutdown path as the title-bar close button.
        if choice == 2 {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    msg: u32,
    w: WPARAM,
    l: LPARAM,
    id: usize,
    restart: usize,
) -> LRESULT {
    match msg {
        CALLBACK if w == ID => {
            match l as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_SELECT => show(hwnd),
                WM_RBUTTONUP | WM_CONTEXTMENU => menu(hwnd),
                _ => {}
            }
            return 0;
        }
        WM_SYSCOMMAND if (w as u32 & 0xfff0) == SC_MINIMIZE && hide(hwnd) => return 0,
        WM_NCDESTROY => unsafe {
            remove(hwnd);
            RemoveWindowSubclass(hwnd, Some(callback), id);
        },
        _ if restart != 0
            && msg as usize == restart
            && !publish(hwnd, NIM_ADD)
            && !publish(hwnd, NIM_MODIFY) =>
        {
            show(hwnd)
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, msg, w, l) }
}

pub fn icon() -> eframe::egui::IconData {
    let mut rgba = Vec::with_capacity(32 * 32 * 4);
    for y in 0i32..32 {
        for x in 0i32..32 {
            let dx = (2 * x - 31).abs();
            let dy = (2 * y - 31).abs();
            let offset = 2 * y + dx / 2;
            let pixel = if (dx - 16).max(0).pow(2) + (dy - 16).max(0).pow(2) > 225 {
                [0, 0, 0, 0]
            } else if dx <= 19 && ((26..=32).contains(&offset) || (41..=47).contains(&offset)) {
                [20, 33, 49, 255]
            } else {
                [84, 226, 198, 255]
            };
            rgba.extend(pixel);
        }
    }
    eframe::egui::IconData {
        rgba,
        width: 32,
        height: 32,
    }
}

#[test]
#[ignore = "opens a separate release window on the interactive Windows desktop, no profile"]
fn desktop_tray_and_close() {
    use std::{
        process::{Child, Command},
        thread,
        time::{Duration, Instant},
    };
    struct Isolated(Child);
    impl Drop for Isolated {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    fn until(mut condition: impl FnMut() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "Windows event timed out"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let exe = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/vpn_aggregator.exe");
    let mut child = Isolated(
        Command::new(exe)
            .env("LOCALAPPDATA", dir.path())
            .spawn()
            .unwrap(),
    );
    // Post only to the window owned by this test process.
    unsafe {
        let mut hwnd = ptr::null_mut();
        until(|| {
            let mut cursor = ptr::null_mut();
            loop {
                cursor = FindWindowExW(
                    ptr::null_mut(),
                    cursor,
                    ptr::null(),
                    windows_sys::w!("VPN Aggregator"),
                );
                if cursor.is_null() {
                    return false;
                }
                let mut pid = 0;
                GetWindowThreadProcessId(cursor, &mut pid);
                if pid == child.0.id() && IsWindowVisible(cursor) != 0 {
                    hwnd = cursor;
                    return true;
                }
            }
        });
        assert_ne!(
            PostMessageW(hwnd, WM_SYSCOMMAND, SC_MINIMIZE as usize, 0),
            0
        );
        until(|| IsWindowVisible(hwnd) == 0);
        assert!(child.0.try_wait().unwrap().is_none());
        assert_ne!(PostMessageW(hwnd, CALLBACK, ID, WM_LBUTTONUP as isize), 0);
        until(|| IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0);
        assert_ne!(PostMessageW(hwnd, WM_CLOSE, 0, 0), 0);
        until(|| child.0.try_wait().unwrap().is_some());
        assert!(child.0.wait().unwrap().success());
    }
}
