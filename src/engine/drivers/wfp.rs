//! Dynamic WFP session. Only the signed callout driver changes socket bindings.
//! The Rust process adds policy objects, never handles individual packets.
use super::put_ip;
use crate::engine::{
    direct::{Binding, Bindings},
    interface::{Policy, family},
    win_code,
};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    ptr,
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
        Networking::WinSock::IPPROTO_UDP,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

const SUBLAYER: GUID = GUID::from_u128(0x43e819b4_716d_48b2_bf61_f4e773fc81c6);
const CONTEXT: [GUID; 2] = [
    GUID::from_u128(0x5d23e161_9da4_4438_a3f9_573e7385fa11),
    GUID::from_u128(0x5d23e161_9da4_4438_a3f9_573e7385fa12),
];
const AUTH: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];
const OUTBOUND: [GUID; 2] = [
    FWPM_LAYER_OUTBOUND_IPPACKET_V4,
    FWPM_LAYER_OUTBOUND_IPPACKET_V6,
];

enum Action {
    Redirect(GUID, GUID),
    BlockNetwork,
    AllowDirectApp,
    AllowTransport,
    BlockInterface,
}

fn bindings(policy: &Policy, luid: u64, direct: Option<Bindings>) -> Bindings {
    direct.unwrap_or_else(|| {
        policy
            .sources
            .map(|addr| addr.map(|ip| Binding { ip, luid }))
    })
}
// Public ABI of ProtonVPN.CalloutDriver, see the pinned upstream Public.h.
const REDIRECT: [[(GUID, GUID); 2]; 2] = [
    [
        (
            FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
            GUID::from_u128(0x3c5a284f_af01_51fa_4361_6c6c50424144),
        ),
        (
            FWPM_LAYER_ALE_BIND_REDIRECT_V4,
            GUID::from_u128(0x10636af3_50d6_4f53_acb7_d5af33217fca),
        ),
    ],
    [
        (
            FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
            GUID::from_u128(0x3c5a284f_af01_51fa_4361_6c6c50424145),
        ),
        (
            FWPM_LAYER_ALE_BIND_REDIRECT_V6,
            GUID::from_u128(0x10636af3_50d6_4f53_acb7_d5af33217faa),
        ),
    ],
];

struct Allocation<T>(*mut T);
impl<T> Drop for Allocation<T> {
    fn drop(&mut self) {
        // SAFETY: all successful FwpmGet... results have this allocator.
        unsafe { FwpmFreeMemory0(ptr::from_mut(&mut self.0).cast()) }
    }
}

fn app_id(path: &str) -> Result<Allocation<FWP_BYTE_BLOB>> {
    ensure!(
        !path.contains('\0') && Path::new(path).is_absolute() && Path::new(path).is_file(),
        "Не найден файл приложения: {path}"
    );
    let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut blob = ptr::null_mut();
    win_code(unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) })
        .with_context(|| format!("Получение WFP AppID: {path}"))?;
    Ok(Allocation(blob))
}

pub(in crate::engine) fn check(apps: &[String]) -> Result<()> {
    for app in apps {
        app_id(app)?;
    }
    Ok(())
}

fn redirect_data(ip: IpAddr) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[..2].copy_from_slice(&family(ip).to_le_bytes());
    put_ip(&mut bytes[4..], ip);
    bytes
}

fn display() -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: windows_sys::w!("VPN Aggregator").cast_mut(),
        description: ptr::null_mut(),
    }
}

fn condition(
    key: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

pub(in crate::engine) struct Filters {
    handle: HANDLE,
    close: Option<unsafe extern "system" fn(HANDLE) -> u32>,
    #[cfg(test)]
    inspect: Option<fn(&FWPM_FILTER0, &[FWPM_FILTER_CONDITION0])>,
}
impl Drop for Filters {
    fn drop(&mut self) {
        // Close also aborts an unfinished transaction and releases all dynamic objects.
        let _ = self.close();
    }
}

impl Filters {
    pub fn close(&mut self) -> Result<()> {
        if let Some(close) = self.close.take() {
            win_code(unsafe { close(self.handle) }).context("Не удалось закрыть сессию WFP")?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn mock(close: unsafe extern "system" fn(HANDLE) -> u32) -> Self {
        Self {
            handle: ptr::null_mut(),
            close: Some(close),
            inspect: None,
        }
    }

    pub fn activate(
        policy: &Policy,
        apps: &[String],
        interface: NET_LUID_LH,
        direct: Option<Bindings>,
        endpoint: SocketAddr,
        addresses: &[IpNet],
    ) -> Result<Option<Self>> {
        if !policy.kill_switch
            && apps.is_empty()
            && policy.unavailable.is_empty()
            && !policy.restrict_dns
        {
            return Ok(None);
        }
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            displayData: display(),
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        // SAFETY: local BFE, authenticated as current user. BFE copies input objects
        // synchronously. All buffers live until each corresponding API returns.
        unsafe {
            win_code(FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            ))?;
            let filters = Self {
                handle,
                close: Some(FwpmEngineClose0),
                #[cfg(test)]
                inspect: None,
            };
            win_code(FwpmTransactionBegin0(handle, 0))?;
            let layer = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                displayData: display(),
                weight: 0x7000,
                ..Default::default()
            };
            win_code(FwpmSubLayerAdd0(handle, &layer, ptr::null_mut()))?;
            let luid = interface.Value;
            if policy.kill_switch {
                let mut index = 0;
                win_code(ConvertInterfaceLuidToIndex(&interface, &mut index))?;
                filters.allow_transport(endpoint)?;
                for address in addresses {
                    filters.guard_source(address.addr(), index)?;
                }
                for net in policy.protected_networks() {
                    filters.block_net(net, Some(luid))?;
                }
            }
            if !apps.is_empty() {
                let targets = bindings(policy, luid, direct);
                let mut bypass_block = [direct.is_some() && policy.kill_switch; 2];
                if direct.is_some() {
                    for net in &policy.unavailable {
                        bypass_block[usize::from(net.addr().is_ipv6())] = true;
                    }
                }
                for (index, target) in targets.iter().enumerate() {
                    if let Some(target) = target {
                        filters.register(index, target.ip)?;
                    }
                }
                for app in apps {
                    let id = app_id(app)?;
                    filters
                        .application(targets, &id, bypass_block)
                        .with_context(|| format!("Фильтры приложения {app}"))?;
                }
            }
            for &net in &policy.unavailable {
                filters.block_net(net, None)?;
            }
            if policy.restrict_dns {
                // Prevent the Windows resolver from racing a physical adapter's
                // DNS server. These are native block filters, no callout needed.
                let port = condition(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: 53 },
                );
                for layer in AUTH {
                    filters.block_other_interfaces(
                        layer,
                        port,
                        Some(luid),
                        Action::BlockInterface,
                    )?;
                }
            }
            win_code(FwpmTransactionCommit0(handle))?;
            Ok(Some(filters))
        }
    }

    pub fn health(&self) -> Result<()> {
        let mut layer = ptr::null_mut();
        win_code(unsafe { FwpmSubLayerGetByKey0(self.handle, &SUBLAYER, &mut layer) })?;
        drop(Allocation(layer));
        Ok(())
    }

    fn register(&self, index: usize, ip: IpAddr) -> Result<()> {
        let mut bytes = redirect_data(ip);
        let mut data = FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_mut_ptr(),
        };
        let context = FWPM_PROVIDER_CONTEXT0 {
            displayData: display(),
            providerContextKey: CONTEXT[index],
            r#type: FWPM_GENERAL_CONTEXT,
            Anonymous: FWPM_PROVIDER_CONTEXT0_0 {
                dataBuffer: &mut data,
            },
            ..Default::default()
        };
        unsafe {
            win_code(FwpmProviderContextAdd0(
                self.handle,
                &context,
                ptr::null_mut(),
                ptr::null_mut(),
            ))?;
            for (layer, key) in REDIRECT[index] {
                let callout = FWPM_CALLOUT0 {
                    displayData: display(),
                    calloutKey: key,
                    applicableLayer: layer,
                    flags: FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT,
                    ..Default::default()
                };
                win_code(FwpmCalloutAdd0(
                    self.handle,
                    &callout,
                    ptr::null_mut(),
                    ptr::null_mut(),
                ))
                .context("Регистрация WFP. Проверьте, не занят ли драйвер другим клиентом VPN")?;
                let mut out = ptr::null_mut();
                win_code(FwpmCalloutGetByKey0(self.handle, &key, &mut out))?;
                let result = Allocation(out);
                ensure!(
                    (*result.0).flags & FWPM_CALLOUT_FLAG_REGISTERED != 0,
                    "Драйвер не зарегистрировал перенаправление WFP"
                );
            }
        }
        Ok(())
    }

    fn application(
        &self,
        targets: Bindings,
        id: &Allocation<FWP_BYTE_BLOB>,
        bypass_block: [bool; 2],
    ) -> Result<()> {
        let app = condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: id.0 },
        );
        for (index, target) in targets.into_iter().enumerate() {
            if let Some(binding) = target {
                for (layer, key) in REDIRECT[index] {
                    self.add(layer, &mut [app], Action::Redirect(key, CONTEXT[index]))?;
                }
                if bypass_block[index] {
                    // Исключение действует только на выбранном прямом интерфейсе.
                    let mut link = binding.luid;
                    let local = condition(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_UINT64,
                        FWP_CONDITION_VALUE0_0 { uint64: &mut link },
                    );
                    self.add(AUTH[index], &mut [app, local], Action::AllowDirectApp)?;
                }
            }
            // Never silently fall back to the opposite path for a missing family.
            self.block_other_interfaces(
                AUTH[index],
                app,
                target.map(|b| b.luid),
                Action::BlockInterface,
            )?;
        }
        Ok(())
    }

    fn block_other_interfaces(
        &self,
        layer: GUID,
        scope: FWPM_FILTER_CONDITION0,
        luid: Option<u64>,
        action: Action,
    ) -> Result<()> {
        if let Some(mut luid) = luid {
            let mut other = condition(
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_UINT64,
                FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
            );
            other.matchType = FWP_MATCH_NOT_EQUAL;
            self.add(layer, &mut [scope, other, external()], action)
        } else {
            self.add(layer, &mut [scope, external()], action)
        }
    }

    // WireGuardNT создаёт UDP-сокет от имени процесса, поднявшего адаптер.
    // Другие приложения не получают исключение даже для этого же IP и порта.
    fn allow_transport(&self, endpoint: SocketAddr) -> Result<()> {
        let exe = std::env::current_exe()?;
        let id = app_id(exe.to_str().context("Недопустимый путь VPN Aggregator")?)?;
        let app = condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: id.0 },
        );
        let udp = condition(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 {
                uint8: IPPROTO_UDP as u8,
            },
        );
        let port = condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 {
                uint16: endpoint.port(),
            },
        );
        let mut address = Host::from(endpoint.ip());
        let remote = address.condition(FWPM_CONDITION_IP_REMOTE_ADDRESS);
        self.add(
            AUTH[usize::from(endpoint.is_ipv6())],
            &mut [app, udp, remote, port],
            Action::AllowTransport,
        )
    }

    // ALE проверяет соединения. Дополнительно запрещаем пакетам с исходным
    // адресом VPN уходить с другого интерфейса при смене маршрута у открытого сокета.
    fn guard_source(&self, ip: IpAddr, index: u32) -> Result<()> {
        let mut address = Host::from(ip);
        let local = address.condition(FWPM_CONDITION_IP_LOCAL_ADDRESS);
        let mut other = condition(
            FWPM_CONDITION_INTERFACE_INDEX,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 { uint32: index },
        );
        other.matchType = FWP_MATCH_NOT_EQUAL;
        self.add(
            OUTBOUND[usize::from(ip.is_ipv6())],
            &mut [local, other, external()],
            Action::BlockInterface,
        )
    }

    fn block_net(&self, net: IpNet, luid: Option<u64>) -> Result<()> {
        let mut v4;
        let mut v6;
        let (index, kind, value) = match net {
            IpNet::V4(n) => {
                v4 = FWP_V4_ADDR_AND_MASK {
                    addr: n.network().into(),
                    mask: n.netmask().into(),
                };
                (
                    0,
                    FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4,
                    },
                )
            }
            IpNet::V6(n) => {
                v6 = FWP_V6_ADDR_AND_MASK {
                    addr: n.network().octets(),
                    prefixLength: n.prefix_len(),
                };
                (
                    1,
                    FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6,
                    },
                )
            }
        };
        let remote = condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, kind, value);
        self.block_other_interfaces(AUTH[index], remote, luid, Action::BlockNetwork)
    }

    fn add(
        &self,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: Action,
    ) -> Result<()> {
        let mut filter = FWPM_FILTER0 {
            displayData: display(),
            subLayerKey: SUBLAYER,
            layerKey: layer,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        // Explicit WFP weight ranges within our own dynamic sublayer.
        // Транспорт > DNS и неверный интерфейс программы > исключение > сети.
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = match action {
            Action::BlockNetwork => 1,
            Action::AllowDirectApp => 2,
            Action::BlockInterface => 3,
            Action::Redirect(..) => 4,
            Action::AllowTransport => 5,
        };
        if let Action::Redirect(key, context) = action {
            filter.flags = FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            filter.Anonymous.providerContextKey = context;
            filter.action.r#type = FWP_ACTION_CALLOUT_TERMINATING;
            filter.action.Anonymous.calloutKey = key;
        } else if matches!(action, Action::AllowDirectApp | Action::AllowTransport) {
            filter.action.r#type = FWP_ACTION_PERMIT;
        } else {
            filter.action.r#type = FWP_ACTION_BLOCK;
        }
        #[cfg(test)]
        if let Some(inspect) = self.inspect {
            inspect(&filter, conditions);
            return Ok(());
        }
        win_code(unsafe { FwpmFilterAdd0(self.handle, &filter, ptr::null_mut(), ptr::null_mut()) })
    }
}

fn external() -> FWPM_FILTER_CONDITION0 {
    let mut flags = condition(
        FWPM_CONDITION_FLAGS,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 {
            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
        },
    );
    flags.matchType = FWP_MATCH_FLAGS_NONE_SET;
    flags
}

enum Host {
    V4(u32),
    V6(FWP_BYTE_ARRAY16),
}

impl From<IpAddr> for Host {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.into()),
            IpAddr::V6(v6) => Self::V6(FWP_BYTE_ARRAY16 {
                byteArray16: v6.octets(),
            }),
        }
    }
}

impl Host {
    // Владелец IPv6-адреса живёт до возврата FwpmFilterAdd0.
    fn condition(&mut self, field: GUID) -> FWPM_FILTER_CONDITION0 {
        match self {
            Self::V4(ip) => condition(field, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: *ip }),
            Self::V6(ip) => condition(
                field,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 { byteArray16: ip },
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_scopes_filters_to_interface_and_transport() -> Result<()> {
        let mut filters = Filters {
            handle: ptr::null_mut(),
            close: None,
            inspect: Some(|filter, conditions| {
                assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
                let [net, other, flags] = conditions else {
                    panic!("ожидались сеть, интерфейс и флаги")
                };
                assert_eq!(net.conditionValue.r#type, FWP_V6_ADDR_MASK);
                assert_eq!(other.matchType, FWP_MATCH_NOT_EQUAL);
                assert_eq!(other.conditionValue.r#type, FWP_UINT64);
                assert_eq!(flags.matchType, FWP_MATCH_FLAGS_NONE_SET);
                // SAFETY: проверены типы полей, владелец условий ещё в стеке.
                unsafe {
                    assert_eq!((*net.conditionValue.Anonymous.v6AddrMask).prefixLength, 48);
                    assert_eq!(*other.conditionValue.Anonymous.uint64, 87);
                    assert_eq!(
                        flags.conditionValue.Anonymous.uint32,
                        FWP_CONDITION_FLAG_IS_LOOPBACK
                    );
                }
            }),
        };
        filters.block_net("2001:db8::/48".parse()?, Some(87))?;
        filters.inspect = Some(|filter, conditions| {
            assert_eq!(filter.action.r#type, FWP_ACTION_PERMIT);
            let [app, udp, address, port] = conditions else {
                panic!("неполное исключение Endpoint")
            };
            assert_eq!(app.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
            assert_eq!(address.conditionValue.r#type, FWP_UINT32);
            // SAFETY: значения условий читаются до возврата из allow_transport.
            unsafe {
                assert!(!app.conditionValue.Anonymous.byteBlob.is_null());
                assert_eq!(udp.conditionValue.Anonymous.uint8, 17);
                assert_eq!(address.conditionValue.Anonymous.uint32, 0xc0000201);
                assert_eq!(port.conditionValue.Anonymous.uint16, 51820);
            }
        });
        filters.allow_transport("192.0.2.1:51820".parse()?)?;
        filters.inspect = Some(|filter, conditions| {
            assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
            assert_eq!(filter.layerKey.data1, OUTBOUND[0].data1);
            assert_eq!(conditions[1].matchType, FWP_MATCH_NOT_EQUAL);
            assert_eq!(unsafe { conditions[1].conditionValue.Anonymous.uint32 }, 12);
        });
        filters.guard_source("10.0.0.2".parse()?, 12)
    }

    #[test]
    fn direct_bindings_replace_both_tunnel_targets_without_fallback() {
        let addresses = [
            "10.0.0.2/32".parse().unwrap(),
            "fd00::2/128".parse().unwrap(),
        ];
        let policy = Policy::compile(&addresses, &[], false);
        let via_vpn = bindings(&policy, 8, None);
        assert_eq!(via_vpn[1].unwrap().luid, 8);
        assert_eq!(via_vpn[0].unwrap().ip, addresses[0].addr());
        let direct = [
            Some(Binding {
                ip: "192.0.2.7".parse().unwrap(),
                luid: 17,
            }),
            None,
        ];
        assert_eq!(bindings(&policy, 8, Some(direct)), direct);
    }
    #[test]
    fn context_abi() {
        let v4 = redirect_data("192.0.2.1".parse().unwrap());
        assert_eq!(&v4[..8], &[2, 0, 0, 0, 192, 0, 2, 1]);
        assert_eq!(&v4[8..], &[0; 12]);
        let v6 = redirect_data("2001:db8::7".parse().unwrap());
        assert_eq!(&v6[..8], &[23, 0, 0, 0, 32, 1, 13, 184]);
        assert_eq!(v6[19], 7);
    }

    #[test]
    fn windows_app_identity_without_filters() {
        let exe = std::env::current_exe().unwrap();
        let blob = app_id(exe.to_str().unwrap()).unwrap();
        assert!(unsafe { (*blob.0).size } > 0);
        assert!(app_id("broken\0.exe").is_err());
    }
}
