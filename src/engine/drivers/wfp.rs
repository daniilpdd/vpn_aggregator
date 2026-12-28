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
use std::{net::IpAddr, path::Path, ptr};
use windows_sys::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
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

enum Action {
    Redirect(GUID, GUID),
    BlockNetwork,
    AllowDirectApp,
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

pub(in crate::engine) struct Filters(HANDLE, Option<unsafe extern "system" fn(HANDLE) -> u32>);
impl Drop for Filters {
    fn drop(&mut self) {
        // Close also aborts an unfinished transaction and releases all dynamic objects.
        let _ = self.close();
    }
}

impl Filters {
    pub fn close(&mut self) -> Result<()> {
        if let Some(close) = self.1.take() {
            win_code(unsafe { close(self.0) }).context("Не удалось закрыть сессию WFP")?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn mock(close: unsafe extern "system" fn(HANDLE) -> u32) -> Self {
        Self(ptr::null_mut(), Some(close))
    }

    pub fn activate(
        policy: &Policy,
        apps: &[String],
        luid: u64,
        direct: Option<Bindings>,
    ) -> Result<Option<Self>> {
        if apps.is_empty() && policy.unavailable.is_empty() && !policy.restrict_dns {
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
            let filters = Self(handle, Some(FwpmEngineClose0));
            win_code(FwpmTransactionBegin0(handle, 0))?;
            let layer = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                displayData: display(),
                weight: 0x7000,
                ..Default::default()
            };
            win_code(FwpmSubLayerAdd0(handle, &layer, ptr::null_mut()))?;
            if !apps.is_empty() {
                let targets = bindings(policy, luid, direct);
                let mut bypass_block = [false; 2];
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
                filters.block_net(net)?;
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
                    filters.block_other_interfaces(layer, port, Some(luid))?;
                }
            }
            win_code(FwpmTransactionCommit0(handle))?;
            Ok(Some(filters))
        }
    }

    pub fn health(&self) -> Result<()> {
        let mut layer = ptr::null_mut();
        win_code(unsafe { FwpmSubLayerGetByKey0(self.0, &SUBLAYER, &mut layer) })?;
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
                self.0,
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
                    self.0,
                    &callout,
                    ptr::null_mut(),
                    ptr::null_mut(),
                ))
                .context("Регистрация WFP. Проверьте, не занят ли драйвер другим клиентом VPN")?;
                let mut out = ptr::null_mut();
                win_code(FwpmCalloutGetByKey0(self.0, &key, &mut out))?;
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
                    // This family has routes but no tunnel address. Only the
                    // explicitly excluded program on its direct link may pass.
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
            self.block_other_interfaces(AUTH[index], app, target.map(|b| b.luid))?;
        }
        Ok(())
    }

    fn block_other_interfaces(
        &self,
        layer: GUID,
        scope: FWPM_FILTER_CONDITION0,
        luid: Option<u64>,
    ) -> Result<()> {
        let mut external = condition(
            FWPM_CONDITION_FLAGS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        );
        external.matchType = FWP_MATCH_FLAGS_NONE_SET;
        if let Some(mut luid) = luid {
            let mut other = condition(
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_UINT64,
                FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
            );
            other.matchType = FWP_MATCH_NOT_EQUAL;
            self.add(layer, &mut [scope, other, external], Action::BlockInterface)
        } else {
            self.add(layer, &mut [scope, external], Action::BlockInterface)
        }
    }

    fn block_net(&self, net: IpNet) -> Result<()> {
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
        let mut external = condition(
            FWPM_CONDITION_FLAGS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        );
        external.matchType = FWP_MATCH_FLAGS_NONE_SET;
        self.add(AUTH[index], &mut [remote, external], Action::BlockNetwork)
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
        // DNS / wrong link > direct app exception > unavailable family.
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = match action {
            Action::BlockNetwork => 1,
            Action::AllowDirectApp => 2,
            Action::BlockInterface => 3,
            Action::Redirect(..) => 4,
        };
        if let Action::Redirect(key, context) = action {
            filter.flags = FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            filter.Anonymous.providerContextKey = context;
            filter.action.r#type = FWP_ACTION_CALLOUT_TERMINATING;
            filter.action.Anonymous.calloutKey = key;
        } else if matches!(action, Action::AllowDirectApp) {
            filter.action.r#type = FWP_ACTION_PERMIT;
        } else {
            filter.action.r#type = FWP_ACTION_BLOCK;
        }
        win_code(unsafe { FwpmFilterAdd0(self.0, &filter, ptr::null_mut(), ptr::null_mut()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
