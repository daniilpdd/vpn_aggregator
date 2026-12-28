//! Разбор параметров одного интерфейса и одного пира WireGuard.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use std::{collections::HashMap, net::IpAddr};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;

pub struct WireGuard {
    pub address: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub private_key: Key,
    pub mtu: u16,
    pub listen_port: u16,
    pub peer: Peer,
}

pub struct Peer {
    pub address: String,
    pub port: u16,
    pub public_key: Key,
    pub pre_shared_key: Option<Key>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive_interval: u16,
}

fn key(value: &str) -> Result<Key> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    ensure!(
        STANDARD.decode_slice(value, &mut bytes[..]) == Ok(32) && bytes.iter().any(|b| *b != 0),
        "Неверный ключ WireGuard"
    );
    Ok(bytes)
}

fn endpoint(input: &str) -> Result<(String, u16)> {
    let (host, port) = input.rsplit_once(':').context("Нужен Endpoint с портом")?;
    let port = port.parse::<u16>().context("Неверный порт Endpoint")?;
    ensure!(port > 0, "Нулевой порт Endpoint");
    let host = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
            .parse::<std::net::Ipv6Addr>()
            .context("Неверный IPv6 Endpoint")?
            .to_string()
    } else {
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')),
            "Неверный адрес Endpoint"
        );
        host.to_owned()
    };
    Ok((host, port))
}

pub fn parse(input: &str) -> Result<WireGuard> {
    let mut section = "";
    let mut fields = HashMap::new();
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut allowed = Vec::new();
    for (i, line) in input.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") && section.is_empty() {
            section = "interface";
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") && section == "interface" {
            section = "peer";
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            bail!("Ожидается один [Interface] и один [Peer], строка {}", i + 1)
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match (section, name.as_str()) {
            ("interface", "address") => {
                for item in value.split(',').map(str::trim) {
                    addresses.push(if item.contains('/') {
                        item.parse::<IpNet>()?
                    } else {
                        IpNet::from(item.parse::<IpAddr>()?)
                    });
                }
            }
            ("peer", "allowedips") => {
                for item in value.split(',') {
                    allowed.push(crate::routes::network(item.trim())?);
                }
            }
            ("interface", "dns") => {
                // WireGuard also accepts search suffixes here. Never pass raw
                // configuration strings to the Windows DNS settings API.
                for ip in value
                    .split(',')
                    .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                {
                    if !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_loopback()
                        && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                        && !dns.contains(&ip)
                    {
                        dns.push(ip);
                    }
                }
            }
            ("interface", "privatekey" | "mtu" | "listenport")
            | ("peer", "publickey" | "presharedkey" | "endpoint" | "persistentkeepalive") => {
                ensure!(
                    fields.insert(name, value).is_none(),
                    "Повтор параметра в строке {}",
                    i + 1
                );
            }
            _ => bail!("Неподдерживаемая настройка WireGuard в строке {}", i + 1),
        }
    }
    let field = |name: &str| {
        fields
            .get(name)
            .copied()
            .with_context(|| format!("В профиле нет {name}"))
    };
    let number = |name: &str, fallback: u16| -> Result<u16> {
        Ok(fields
            .get(name)
            .map(|v| v.parse::<u16>())
            .transpose()
            .with_context(|| format!("Недопустимый {name}"))?
            .unwrap_or(fallback))
    };
    ensure!(
        !addresses.is_empty() && !allowed.is_empty(),
        "Нужны Address и AllowedIPs"
    );
    let mut unique = std::collections::HashSet::new();
    for net in &addresses {
        let ip = net.addr();
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback(),
            "Недопустимый IP интерфейса в Address"
        );
        ensure!(unique.insert(ip), "Повтор IP интерфейса в Address");
    }
    let (address, port) = endpoint(field("endpoint")?)?;
    let mtu = number("mtu", 1408)?;
    ensure!((1280..=65535).contains(&mtu), "MTU должен быть от 1280");
    Ok(WireGuard {
        address: addresses,
        dns,
        mtu,
        listen_port: number("listenport", 0)?,
        private_key: key(field("privatekey")?)?,
        peer: Peer {
            address,
            port,
            public_key: key(field("publickey")?)?,
            pre_shared_key: fields.get("presharedkey").map(|v| key(v)).transpose()?,
            allowed_ips: crate::routes::compact(allowed),
            persistent_keepalive_interval: if fields
                .get("persistentkeepalive")
                .is_some_and(|s| s.eq_ignore_ascii_case("off"))
            {
                0
            } else {
                number("persistentkeepalive", 0)?
            },
        },
    })
}

#[cfg(test)]
pub const SAMPLE: &str = "[Interface]\nAddress=10.4.0.7/24, fd21::2/128\nPrivateKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nDNS=1.1.1.1\n[Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint=[2001:db8::1]:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_address_and_endpoint() {
        let wg = parse(SAMPLE).unwrap();
        assert_eq!(wg.peer.address, "2001:db8::1");
        assert_eq!(wg.address[0].to_string(), "10.4.0.7/24");
        assert_eq!(wg.peer.persistent_keepalive_interval, 25);
    }

    #[test]
    fn dns_accepts_repeated_lines_and_ignores_suffixes_and_local_resolvers() {
        let wg = parse(&SAMPLE.replace(
            "DNS=1.1.1.1",
            "DNS=192.0.2.1, example.org, 2001:db8::1\nDNS=192.0.2.1, ::1, 0.0.0.0, 127.0.0.1",
        ))
        .unwrap();
        assert_eq!(
            wg.dns,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap()
            ]
        );
    }
    #[test]
    fn strict_profile_without_key_in_errors() {
        for input in [
            format!("{SAMPLE}\n[Peer]"),
            SAMPLE.replace("PrivateKey=", "PrivateKey=secret"),
            SAMPLE.replace("DNS=", "PostUp="),
            SAMPLE.replace(":51820", ":0"),
            SAMPLE.replace("10.4.0.7/24", "0.0.0.0/0"),
            SAMPLE.replace("10.4.0.7/24", "fd21::2"),
        ] {
            let error = parse(&input).err().unwrap().to_string();
            assert!(!error.contains("secret"));
            assert!(!error.contains("AQEB"));
        }
    }
}
