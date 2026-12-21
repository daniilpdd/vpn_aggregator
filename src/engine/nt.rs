use super::{verified, win_bool};
use crate::{stats::Stats, windows, wireguard::WireGuard};
use anyhow::{Context, Result, ensure};
use libloading::os::windows::Library;
use std::{
    net::{IpAddr, SocketAddr},
    ptr,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::Ndis::NET_LUID_LH,
        Networking::WinSock::{AF_INET, AF_INET6},
        System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
    },
    core::GUID,
};
use zeroize::Zeroizing;

const DLL_HASH: &str = "B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3";

// wireguard.h 1.1. All fields are integers. The variable-length tail holds
// exactly one AllowedIp per prefix, immediately after the single Peer.
#[repr(C, align(8))]
struct Interface {
    flags: u32,
    listen: u16,
    private: [u8; 32],
    public: [u8; 32],
    count: u32,
}
#[repr(C, align(8))]
struct Peer {
    flags: u32,
    reserved: u32,
    public: [u8; 32],
    psk: [u8; 32],
    keepalive: u16,
    padding: u16,
    endpoint: [u8; 28],
    tx: u64,
    rx: u64,
    handshake: u64,
    count: u32,
}
#[repr(C, align(8))]
struct AllowedIp {
    address: [u8; 16],
    family: u16,
    cidr: u8,
    flags: u32,
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Interface>() == 80 && offset_of!(Interface, count) == 72);
    assert!(
        size_of::<Peer>() == 136 && offset_of!(Peer, endpoint) == 76 && offset_of!(Peer, tx) == 104
    );
    assert!(size_of::<AllowedIp>() == 24 && offset_of!(AllowedIp, flags) == 20);
};

pub(super) fn family(ip: IpAddr) -> u16 {
    if ip.is_ipv4() { AF_INET } else { AF_INET6 }
}

pub(super) fn put_ip(dst: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => dst[..4].copy_from_slice(&a.octets()),
        IpAddr::V6(a) => dst[..16].copy_from_slice(&a.octets()),
    }
}

struct Buffer(Zeroizing<Vec<u64>>);
impl Buffer {
    fn new(count: usize) -> Result<Self> {
        let len = size_of::<Interface>() + size_of::<Peer>() + count * size_of::<AllowedIp>();
        ensure!(
            u32::try_from(len).is_ok(),
            "Слишком много AllowedIPs для WireGuardNT"
        );
        Ok(Self(Zeroizing::new(vec![0; len / 8])))
    }

    fn len(&self) -> u32 {
        (self.0.len() * 8) as u32
    }

    fn parts(&mut self) -> (&mut Interface, &mut Peer, &mut [AllowedIp]) {
        // SAFETY: new() provides an initialized, 8-byte aligned allocation of
        // exactly these nonoverlapping extents. All bit patterns are valid.
        unsafe {
            let interface = self.0.as_mut_ptr().cast::<Interface>();
            let peer = interface.add(1).cast::<Peer>();
            let ips = peer.add(1).cast::<AllowedIp>();
            let n = (self.len() as usize - size_of::<Interface>() - size_of::<Peer>())
                / size_of::<AllowedIp>();
            (
                &mut *interface,
                &mut *peer,
                std::slice::from_raw_parts_mut(ips, n),
            )
        }
    }

    fn encode(wg: &WireGuard, addr: SocketAddr) -> Result<Self> {
        let p = &wg.peer;
        let mut buffer = Self::new(p.allowed_ips.len())?;
        let (interface, peer, ips) = buffer.parts();
        interface.flags = 2 | 4 | 8; // private key, listen port, replace peers
        interface.count = 1;
        interface.listen = wg.listen_port;
        interface.private.copy_from_slice(&*wg.private_key);
        peer.flags = 1 | 4 | 8 | 32; // public key, keepalive, endpoint, replace AllowedIPs
        peer.public.copy_from_slice(&*p.public_key);
        if let Some(key) = &p.pre_shared_key {
            peer.flags |= 2;
            peer.psk.copy_from_slice(&**key);
        }
        peer.keepalive = p.persistent_keepalive_interval;
        peer.endpoint[..2].copy_from_slice(&family(addr.ip()).to_ne_bytes());
        peer.endpoint[2..4].copy_from_slice(&addr.port().to_be_bytes());
        let offset = if addr.is_ipv4() { 4 } else { 8 };
        put_ip(&mut peer.endpoint[offset..], addr.ip());
        if let SocketAddr::V6(v6) = addr {
            peer.endpoint[24..].copy_from_slice(&v6.scope_id().to_ne_bytes());
        }
        peer.count = ips.len() as u32;
        for (ip, net) in ips.iter_mut().zip(&p.allowed_ips) {
            ip.family = family(net.addr());
            ip.cidr = net.prefix_len();
            put_ip(&mut ip.address, net.addr());
        }
        Ok(buffer)
    }
}

type Create = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> HANDLE;
type Close = unsafe extern "system" fn(HANDLE);
type Luid = unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH);
type SetConfig = unsafe extern "system" fn(HANDLE, *const Interface, u32) -> i32;
type GetConfig = unsafe extern "system" fn(HANDLE, *mut Interface, *mut u32) -> i32;
type SetState = unsafe extern "system" fn(HANDLE, i32) -> i32;
type GetState = unsafe extern "system" fn(HANDLE, *mut i32) -> i32;

struct Api {
    create: Create,
    close: Close,
    luid: Luid,
    set_config: SetConfig,
    get_config: GetConfig,
    set_state: SetState,
    get_state: GetState,
    _lib: Library,
}

impl Api {
    fn load() -> Result<Self> {
        let file = verified("wireguard.dll", DLL_HASH)?;
        // SAFETY: absolute path pinned to the amd64 build. These signatures
        // follow its public header. The library outlives every copied symbol.
        unsafe {
            let lib = Library::load_with_flags(file, LOAD_LIBRARY_SEARCH_SYSTEM32)?;
            Ok(Self {
                create: *lib.get(b"WireGuardCreateAdapter\0")?,
                close: *lib.get(b"WireGuardCloseAdapter\0")?,
                luid: *lib.get(b"WireGuardGetAdapterLUID\0")?,
                set_config: *lib.get(b"WireGuardSetConfiguration\0")?,
                get_config: *lib.get(b"WireGuardGetConfiguration\0")?,
                set_state: *lib.get(b"WireGuardSetAdapterState\0")?,
                get_state: *lib.get(b"WireGuardGetAdapterState\0")?,
                _lib: lib,
            })
        }
    }
}

pub(super) fn check(wg: &WireGuard) -> Result<()> {
    Api::load()?;
    // No DNS, adapter creation, driver installation or network access.
    Buffer::new(wg.peer.allowed_ips.len())?;
    Ok(())
}

pub(super) struct Adapter {
    // Drop in declaration order. The DLL must stay loaded through CloseAdapter.
    handle: AdapterHandle,
    api: Api,
    count: usize,
    pub luid: NET_LUID_LH,
}
struct AdapterHandle {
    raw: HANDLE,
    set_state: SetState,
    close: Close,
}

#[cfg(test)]
pub(super) fn mock_handle(set_state: SetState, close: Close) -> impl Drop {
    AdapterHandle {
        raw: ptr::null_mut(),
        set_state,
        close,
    }
}
impl Adapter {
    pub fn create(wg: &WireGuard, addr: SocketAddr) -> Result<Self> {
        let config = Buffer::encode(wg, addr)?;
        let api = Api::load()?;
        let alias = windows::adapter_name()?;
        let name: Vec<_> = alias.encode_utf16().chain([0]).collect();
        // SAFETY: NUL terminated names. The new handle is owned only by this
        // object and all driver calls run serially on its worker thread.
        unsafe {
            let handle = (api.create)(name.as_ptr(), windows_sys::w!("WireGuard"), ptr::null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("Создание адаптера {alias}. Для подключения нужны права администратора")
                });
            }
            let mut adapter = Self {
                handle: AdapterHandle {
                    raw: handle,
                    set_state: api.set_state,
                    close: api.close,
                },
                api,
                luid: Default::default(),
                count: wg.peer.allowed_ips.len(),
            };
            (adapter.api.luid)(handle, &mut adapter.luid);
            ensure!(
                adapter.luid.Value != 0,
                "WireGuardNT не вернул идентификатор адаптера {alias}"
            );
            win_bool((adapter.api.set_config)(
                handle,
                config.0.as_ptr().cast(),
                config.len(),
            ))
            .context("WireGuardNT отклонил профиль")?;
            Ok(adapter)
        }
    }

    pub fn up(&self) -> Result<()> {
        win_bool(unsafe { (self.handle.set_state)(self.handle.raw, 1) })
            .context("Запуск WireGuardNT")
    }

    pub fn snapshot(&self) -> Result<Stats> {
        let mut state = 0;
        win_bool(unsafe { (self.api.get_state)(self.handle.raw, &mut state) })?;
        ensure!(state == 1, "Адаптер WireGuardNT отключён");
        // GetConfiguration also writes keys. Zero the complete output on every exit.
        let mut buf = Buffer::new(self.count)?;
        let mut len = buf.len();
        win_bool(unsafe {
            (self.api.get_config)(self.handle.raw, buf.0.as_mut_ptr().cast(), &mut len)
        })?;
        ensure!(len == buf.len(), "Настройки WireGuardNT изменились");
        let (interface, p, _) = buf.parts();
        ensure!(
            interface.count == 1 && p.count as usize == self.count,
            "Пир WireGuardNT изменился"
        );
        Ok(Stats::from_peer(
            p.handshake,
            p.rx,
            p.tx,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        ))
    }
}

impl Drop for AdapterHandle {
    fn drop(&mut self) {
        // Closing the creator handle deletes our virtual interface and its routes.
        unsafe {
            (self.set_state)(self.raw, 0);
            (self.close)(self.raw);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wireguard::{SAMPLE, parse};
    #[test]
    fn native_config_layout() {
        let wg = parse(SAMPLE).unwrap();
        for endpoint in ["[2001:db8::1]:51820", "192.0.2.1:51820"] {
            let addr: SocketAddr = endpoint.parse().unwrap();
            let mut b = Buffer::encode(&wg, addr).unwrap();
            assert_eq!(b.len(), 264);
            let (i, p, ips) = b.parts();
            assert!(i.private == [1; 32] && p.public == [2; 32]);
            assert_eq!((i.count, p.count, p.keepalive, p.flags), (1, 2, 25, 45));
            assert_eq!(&p.endpoint[2..4], &51820u16.to_be_bytes());
            if addr.is_ipv4() {
                assert_eq!(&p.endpoint[4..8], &[192, 0, 2, 1])
            } else {
                assert_eq!(p.endpoint[23], 1)
            }
            assert_eq!((ips[0].family, ips[1].family), (AF_INET, AF_INET6));
        }
    }
}
