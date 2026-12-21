use anyhow::Result;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    NetworkManagement::{
        IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2},
        Ndis::IfOperStatusUp,
    },
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

pub const TUN_NAME: &str = "VpnAggregator";

pub fn tunnel_up() -> bool {
    let name: Vec<_> = TUN_NAME.encode_utf16().chain([0]).collect();
    let mut row = MIB_IF_ROW2::default();
    // SAFETY: name is NUL-terminated, both pointers stay valid for each call.
    unsafe {
        ConvertInterfaceAliasToLuid(name.as_ptr(), &mut row.InterfaceLuid) == 0
            && GetIfEntry2(&mut row) == 0
            && row.OperStatus == IfOperStatusUp
    }
}

pub fn processes() -> Result<Vec<String>> {
    let mut paths = Vec::new();
    // SAFETY: handles are uniquely owned until the end of their scope. Windows
    // writes to initialized structs and buffers of the lengths supplied.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut buf = vec![0u16; 32768];
        let mut ok = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while ok != 0 {
            let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
            if !raw.is_null() {
                let handle = OwnedHandle::from_raw_handle(raw);
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(handle.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len)
                    != 0
                {
                    paths.push(String::from_utf16_lossy(&buf[..len as usize]));
                }
            }
            ok = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    paths.sort_unstable();
    paths.dedup();
    paths.sort_by_cached_key(|s| s.rsplit('\\').next().unwrap().to_lowercase());
    Ok(paths)
}

pub fn adapter_exists() -> bool {
    let name: Vec<_> = TUN_NAME.encode_utf16().chain([0]).collect();
    unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut Default::default()) == 0 }
}

#[test]
fn own_process_is_visible() {
    let exe = std::env::current_exe().unwrap();
    assert!(
        processes()
            .unwrap()
            .iter()
            .any(|s| s.eq_ignore_ascii_case(exe.to_str().unwrap()))
    );
}
