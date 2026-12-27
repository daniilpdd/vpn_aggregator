//! One UI per Windows session and user. Independent of the machine-wide tunnel.
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{
    cell::Cell,
    ffi::CStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, LocalFree, WPARAM,
    },
    Security::{Authorization::*, *},
    Storage::FileSystem::SYNCHRONIZE,
    System::Threading::*,
    UI::{
        Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
        WindowsAndMessaging::*,
    },
};

const MARKER: *const u16 = windows_sys::w!("VpnAggregator.UI.Activate");
thread_local! {
    static EXITING: Cell<bool> = const { Cell::new(false) };
    #[cfg(test)]
    pub static ACTIVATED: Cell<bool> = const { Cell::new(false) };
}

pub fn begin_exit() {
    EXITING.set(true);
}

pub fn exiting() -> bool {
    EXITING.get()
}

pub struct Key {
    name: Vec<u16>,
    sid: String,
}

fn user_sid(process: HANDLE) -> io::Result<String> {
    // TOKEN_USER points into the same, pointer-aligned buffer as the SID.
    #[repr(C)]
    #[derive(Default)]
    struct User {
        info: TOKEN_USER,
        sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
    }
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut user = User::default();
        let mut len = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::from_mut(&mut user).cast(),
            size_of::<User>() as u32,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut text = ptr::null_mut();
        if ConvertSidToStringSidA(user.info.User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid = CStr::from_ptr(text.cast()).to_string_lossy().into_owned();
        LocalFree(text.cast());
        Ok(sid)
    }
}

impl Key {
    pub fn new(scope: &str) -> io::Result<Self> {
        let sid = user_sid(unsafe { GetCurrentProcess() })?;
        let name = format!(r"Local\VpnAggregator.UI.{sid}{scope}")
            .encode_utf16()
            .chain([0])
            .collect();
        Ok(Self { name, sid })
    }

    pub fn reserve(&self) -> io::Result<Option<OwnedHandle>> {
        // Elevated tokens can have a different default DACL. Allow the same
        // user to open the object with just SYNCHRONIZE in either direction.
        let acl = format!("D:P(A;;0x{SYNCHRONIZE:x};;;{})\0", self.sid);
        unsafe {
            let mut attrs = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                ..Default::default()
            };
            if ConvertStringSecurityDescriptorToSecurityDescriptorA(
                acl.as_ptr(),
                SDDL_REVISION_1,
                &mut attrs.lpSecurityDescriptor,
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let raw = CreateMutexExW(&attrs, self.name.as_ptr(), 0, SYNCHRONIZE);
            let code = GetLastError();
            LocalFree(attrs.lpSecurityDescriptor);
            if raw.is_null() {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let guard = OwnedHandle::from_raw_handle(raw);
            Ok((code != ERROR_ALREADY_EXISTS).then_some(guard))
        }
    }

    fn message(&self) -> io::Result<u32> {
        let id = unsafe { RegisterWindowMessageW(self.name.as_ptr()) };
        if id == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(id)
        }
    }

    pub fn attach(&self, cc: &eframe::CreationContext<'_>) -> io::Result<HWND> {
        let RawWindowHandle::Win32(raw) = cc.window_handle().map_err(io::Error::other)?.as_raw()
        else {
            return Err(io::Error::other("Нет главного окна Windows"));
        };
        let hwnd = raw.hwnd.get() as HWND;
        self.listen(hwnd)?;
        Ok(hwnd)
    }

    fn listen(&self, hwnd: HWND) -> io::Result<()> {
        let id = self.message()? as usize;
        EXITING.set(false);
        // Advertise readiness last. Only this parameterless message may cross
        // integrity levels, even if the notification icon couldn't be added.
        unsafe {
            if SetWindowSubclass(hwnd, Some(callback), id, 0) == 0 {
                return Err(io::Error::other("Не удалось подключить обработчик окна"));
            }
            if ChangeWindowMessageFilterEx(hwnd, id as u32, MSGFLT_ALLOW, ptr::null_mut()) == 0
                || SetPropW(hwnd, MARKER, id as HANDLE) == 0
            {
                let err = io::Error::last_os_error();
                RemoveWindowSubclass(hwnd, Some(callback), id);
                return Err(err);
            }
        }
        Ok(())
    }

    fn find(&self, message: u32) -> Option<(HWND, u32)> {
        // Only top-level windows on our desktop (and thus in this session).
        // Match the registered per-user ID even when the window is hidden.
        unsafe {
            let mut hwnd = ptr::null_mut();
            loop {
                hwnd = FindWindowExW(ptr::null_mut(), hwnd, ptr::null(), ptr::null());
                if hwnd.is_null() {
                    return None;
                }
                if GetPropW(hwnd, MARKER) as usize != message as usize {
                    continue;
                }
                let mut pid = 0;
                if GetWindowThreadProcessId(hwnd, &mut pid) == 0 || pid == 0 {
                    continue;
                }
                let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if raw.is_null() {
                    continue;
                }
                let process = OwnedHandle::from_raw_handle(raw);
                if user_sid(process.as_raw_handle()).is_ok_and(|sid| sid == self.sid) {
                    return Some((hwnd, pid));
                }
            }
        }
    }

    pub fn activate(&self) -> io::Result<()> {
        let message = self.message()?;
        // Only the short-lived launcher waits. The UI never polls for requests.
        let (hwnd, pid) = wait_for_window(Duration::from_secs(5), || self.find(message))?;
        post_activation(hwnd, pid, message)
    }
}

fn post_activation(hwnd: HWND, pid: u32, message: u32) -> io::Result<()> {
    unsafe {
        let mut current = 0;
        if GetWindowThreadProcessId(hwnd, &mut current) == 0
            || current != pid
            || GetPropW(hwnd, MARKER) as usize != message as usize
        {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        AllowSetForegroundWindow(pid);
        if PostMessageW(hwnd, message, 0, 0) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn wait_for_window(
    timeout: Duration,
    mut find: impl FnMut() -> Option<(HWND, u32)>,
) -> io::Result<(HWND, u32)> {
    let start = Instant::now();
    loop {
        if let Some(window) = find() {
            return Ok(window);
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    msg: u32,
    w: WPARAM,
    l: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    if msg as usize == id {
        if w == 0 && l == 0 && !exiting() {
            crate::tray::show(hwnd);
            #[cfg(test)]
            ACTIVATED.set(true);
        }
        return 0;
    }
    unsafe {
        if msg == WM_NCDESTROY {
            RemovePropW(hwnd, MARKER);
            RemoveWindowSubclass(hwnd, Some(callback), id);
        }
        DefSubclassProc(hwnd, msg, w, l)
    }
}

#[test]
fn concurrent_launches_have_one_owner_until_drop() {
    use std::{sync::Barrier, thread};
    let key = Key::new(&format!(".test.{}", std::process::id())).unwrap();
    let start = Barrier::new(4);
    let owners = thread::scope(|s| {
        let threads = (0..4)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    key.reserve().unwrap()
                })
            })
            .collect::<Vec<_>>();
        threads
            .into_iter()
            .filter_map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(owners.len(), 1);
    drop(owners);
    assert!(key.reserve().unwrap().is_some());
}

#[test]
fn wait_for_readiness_is_bounded() {
    let mut attempts = 0;
    let window = wait_for_window(Duration::from_secs(2), || {
        attempts += 1;
        (attempts == 2).then_some((ptr::null_mut(), 123))
    })
    .unwrap();
    assert_eq!(window.1, 123);
    assert_eq!(
        wait_for_window(Duration::ZERO, || None).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
#[ignore = "opens a temporary Win32 window without a notification icon"]
fn desktop_window_without_tray() {
    let pid = std::process::id();
    let key = Key::new(&format!(".window.{pid}")).unwrap();
    let msg = key.message().unwrap();
    unsafe {
        let create = || {
            CreateWindowExW(
                0,
                windows_sys::w!("STATIC"),
                windows_sys::w!("VPN Aggregator"),
                WS_OVERLAPPEDWINDOW,
                50,
                50,
                320,
                240,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        let hwnd = create();
        assert!(!hwnd.is_null());
        assert!(key.find(msg).is_none());
        key.listen(hwnd).unwrap();
        assert_eq!(key.find(msg), Some((hwnd, pid)));
        SendMessageW(hwnd, msg, 1, 0);
        SendMessageW(hwnd, msg, 0, 1);
        assert_eq!(IsWindowVisible(hwnd), 0);
        let show = || {
            SendMessageW(hwnd, msg, 0, 0);
        };
        show();
        assert_ne!(IsWindowVisible(hwnd), 0);
        ShowWindow(hwnd, SW_MINIMIZE);
        assert_ne!(IsIconic(hwnd), 0);
        show();
        assert_eq!(IsIconic(hwnd), 0);
        ShowWindow(hwnd, SW_MAXIMIZE);
        let cover = create();
        assert!(!cover.is_null());
        ShowWindow(cover, SW_SHOW);
        let can_focus = SetForegroundWindow(cover) != 0 && GetForegroundWindow() == cover;
        show();
        if can_focus {
            assert_eq!(GetForegroundWindow(), hwnd);
        }
        show();
        assert_ne!(IsZoomed(hwnd), 0);
        assert_ne!(DestroyWindow(cover), 0);
        ShowWindow(hwnd, SW_HIDE);
        begin_exit();
        show();
        assert_eq!(IsWindowVisible(hwnd), 0);
        assert_ne!(DestroyWindow(hwnd), 0);
        assert!(key.find(msg).is_none());
        assert!(post_activation(hwnd, pid, msg).is_err());
    }
}
