//! Настройки и правила выбора маршрутов для одного подключения.

use crate::config::Config;
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{io::BufRead, net::IpAddr, sync::Arc};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Selective,
    Exclude,
}

impl Mode {
    pub fn is_selective(&self) -> bool {
        *self == Self::Selective
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct List {
    pub name: String,
    pub nets: Arc<[IpNet]>,
    pub query: Option<String>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Settings {
    #[serde(default, skip_serializing_if = "Mode::is_selective")]
    pub mode: Mode,
    /// Запрещает прямой выход для трафика VPN до завершения сессии.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kill_switch: bool,
    pub profile: Option<Config>,
    pub lists: Vec<List>,
    pub apps: Vec<String>,
}

impl Settings {
    pub fn enabled_lists(&self) -> impl Iterator<Item = &List> {
        self.lists.iter().filter(|list| !list.disabled)
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.enabled_lists().any(|list| contains(&list.nets, ip))
    }

    pub fn upsert_bgp(&mut self, mut list: List) {
        if let Some(old) = self
            .lists
            .iter_mut()
            .find(|l| l.query.is_some() && l.query == list.query)
        {
            list.disabled = old.disabled;
            *old = list;
        } else {
            self.lists.push(list);
        }
    }

    pub fn has_rules(&self) -> bool {
        !self.apps.is_empty() || self.enabled_lists().next().is_some()
    }

    pub fn networks(&self) -> Vec<IpNet> {
        compact(
            self.enabled_lists()
                .flat_map(|l| l.nets.iter().copied())
                .collect(),
        )
    }

    pub fn add_app(&mut self, path: String) {
        if !self.apps.iter().any(|a| a.eq_ignore_ascii_case(&path)) {
            self.apps.push(path);
        }
    }
}

pub fn network(token: &str) -> Result<IpNet> {
    if token.contains('/') {
        Ok(token.parse::<IpNet>()?.trunc())
    } else {
        Ok(IpNet::from(token.parse::<IpAddr>()?))
    }
}

// Sorted, canonical CIDRs are either disjoint or nested. Reuse the input buffer
// as a stack, folding complete pairs recursively without including any gaps.
pub fn compact(mut nets: Vec<IpNet>) -> Vec<IpNet> {
    nets.sort_unstable();
    let mut used = 0;
    for i in 0..nets.len() {
        let mut current = nets[i];
        if used > 0 && nets[used - 1].contains(&current) {
            continue;
        }
        while used > 0 && nets[used - 1].is_sibling(&current) {
            used -= 1;
            current = current.supernet().unwrap();
        }
        nets[used] = current;
        used += 1;
    }
    nets.truncate(used);
    nets.shrink_to_fit();
    nets
}

pub fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    let end = nets.partition_point(|n| n.addr() <= ip);
    end > 0 && nets[end - 1].contains(&ip)
}

// Both inputs are canonical, sorted and disjoint within each list (compact).
// Visit only the gaps between excluded prefixes. A single cut can cover
// multiple allowed prefixes, so advance it only after passing its last IP.
pub(crate) fn difference(allowed: &[IpNet], mut excluded: &[IpNet], mut emit: impl FnMut(IpNet)) {
    fn gap(first: IpAddr, last: IpAddr, emit: &mut impl FnMut(IpNet)) {
        match (first, last) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                ipnet::Ipv4Subnets::new(a, b, 0).for_each(|n| emit(n.into()));
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                ipnet::Ipv6Subnets::new(a, b, 0).for_each(|n| emit(n.into()));
            }
            _ => unreachable!("a gap stays within one prefix"),
        }
    }
    'prefix: for &net in allowed {
        let mut start = net.addr();
        let end = net.broadcast();
        while let Some(cut) = excluded.first() {
            if cut.addr() > end {
                break;
            }
            if cut.broadcast() < start {
                excluded = &excluded[1..];
                continue;
            }
            if start < cut.addr() {
                let before = match cut.addr() {
                    IpAddr::V4(a) => IpAddr::V4((u32::from(a) - 1).into()),
                    IpAddr::V6(a) => IpAddr::V6((u128::from(a) - 1).into()),
                };
                gap(start, before, &mut emit);
            }
            if cut.broadcast() >= end {
                continue 'prefix;
            }
            start = match cut.broadcast() {
                IpAddr::V4(a) => IpAddr::V4((u32::from(a) + 1).into()),
                IpAddr::V6(a) => IpAddr::V6((u128::from(a) + 1).into()),
            };
            excluded = &excluded[1..];
        }
        gap(start, end, &mut emit);
    }
}

pub fn import(mut reader: impl BufRead, name: String) -> Result<List> {
    let mut line = String::new();
    let mut count = 0usize;
    let mut nets = Vec::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).context("Нужен текст UTF-8")? == 0 {
            break;
        }
        count += 1;
        let input = line
            .trim_start_matches('\u{feff}')
            .split('#')
            .next()
            .unwrap();
        for word in input
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .filter(|w| !w.is_empty())
        {
            nets.push(
                network(word)
                    .with_context(|| format!("Некорректный IP или CIDR в строке {count}"))?,
            );
        }
    }
    ensure!(!nets.is_empty(), "Список пуст");
    Ok(List {
        name,
        nets: compact(nets).into(),
        query: None,
        disabled: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subtract(allowed: &str, excluded: &str) -> Vec<IpNet> {
        let parse = |s: &str| compact(s.split_whitespace().map(|n| network(n).unwrap()).collect());
        let mut result = Vec::new();
        difference(&parse(allowed), &parse(excluded), |n| result.push(n));
        assert_eq!(compact(result.clone()), result);
        result
    }

    #[test]
    fn exclusions_cover_boundaries_and_disjoint_allowed_ranges() {
        let all = "0.0.0.0/0 ::/0";
        assert!(subtract(all, all).is_empty());
        let edges = subtract(
            all,
            "0.0.0.0 255.255.255.255 :: ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        );
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(!contains(&edges, ip.parse().unwrap()));
        }
        for ip in [
            "0.0.0.1",
            "255.255.255.254",
            "::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
        ] {
            assert!(contains(&edges, ip.parse().unwrap()));
        }
        let ranges = subtract(
            "10.1.0.0/16 10.3.0.0/16 192.0.2.0/24 2001:db8::/126",
            "10.0.0.0/8 192.0.2.0/25 192.0.2.7 203.0.113.1 2001:db8::2/127",
        );
        assert_eq!(
            ranges,
            [
                network("192.0.2.128/25").unwrap(),
                network("2001:db8::/127").unwrap()
            ]
        );
    }

    #[test]
    fn all_hole_patterns_in_small_networks_are_exact() {
        for mask in 0u16..=255 {
            let mut cuts = Vec::new();
            for i in 0..8 {
                if mask & (1 << i) != 0 {
                    cuts.push(format!("192.0.2.{i}"));
                    cuts.push(format!("2001:db8::{i}"));
                }
            }
            let routes = subtract("192.0.2.0/29 2001:db8::/125", &cuts.join(" "));
            for i in 0..=8 {
                for ip in [format!("192.0.2.{i}"), format!("2001:db8::{i}")] {
                    assert_eq!(
                        contains(&routes, ip.parse().unwrap()),
                        i < 8 && mask & (1 << i) == 0
                    );
                }
            }
        }
    }

    #[test]
    fn disabled_lists_survive_refresh_and_do_not_route() {
        let mut s: Settings = serde_json::from_str(r#"{"profile":null,"lists":[{"name":"old","query":"AS123","nets":["192.0.2.0/24"]}],"apps":[]}"#).unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        assert!(s.matches_ip(ip));
        s.lists[0].disabled = true;
        let mut replacement = import(&b"192.0.2.1"[..], "updated".into()).unwrap();
        replacement.query = Some("AS123".into());
        s.upsert_bgp(replacement);
        let mut s: Settings = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(s.lists.len(), 1);
        assert_eq!(s.lists[0].name, "updated");
        assert!(!s.has_rules());
        assert!(!s.matches_ip(ip));
        assert!(s.networks().is_empty());
        s.lists.push(import(&b"::1"[..], "local".into()).unwrap());
        assert_eq!(s.networks().len(), 1);
        s.lists[0].disabled = false;
        assert!(s.matches_ip(ip));
        assert_eq!(s.networks().len(), 2);
    }
    #[test]
    fn merged_prefixes_preserve_gaps_and_families() {
        let input = "\u{feff}10.0.0.3;10.0.0.0/31,10.0.0.2 # test\r\n10.0.0.2 10.0.0.7/31\n2001:db8::1 2001:db8::";
        let list = import(input.as_bytes(), String::new()).unwrap();
        assert_eq!(
            list.nets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.0.0.0/30", "10.0.0.6/31", "2001:db8::/127"]
        );
        for i in 0..=255 {
            assert_eq!(
                contains(&list.nets, IpAddr::from([10, 0, 0, i])),
                i < 4 || (6..=7).contains(&i)
            );
        }
        assert!(contains(&list.nets, "2001:db8::1".parse().unwrap()));
        assert!(!contains(&list.nets, "::".parse().unwrap()));
    }
    #[test]
    fn invalid_import_is_atomic() {
        assert!(import(&b"#empty"[..], String::new()).is_err());
        assert!(
            import(&b"::1\n1.2.3.4/33"[..], String::new())
                .err()
                .unwrap()
                .to_string()
                .contains('2')
        );
    }
    #[test]
    fn default_routes_and_duplicate_apps() {
        let list = import(&b"0.0.0.0/0 ::/0 1.1.1.1 ::1"[..], String::new()).unwrap();
        assert_eq!(list.nets.len(), 2);
        let mut s = Settings::default();
        s.add_app("C:\\X.exe".into());
        s.add_app("c:\\x.exe".into());
        assert_eq!(s.apps.len(), 1);
    }
    #[test]
    #[ignore = "large import benchmark"]
    fn million_ips() {
        use std::{io::Write, net::Ipv4Addr, time::Instant};
        let mut input = Vec::new();
        for i in 0..1_000_000u32 {
            writeln!(input, "{}", Ipv4Addr::from(0x0a000000 + i)).unwrap();
        }
        let start = Instant::now();
        let list = import(&input[..], String::new()).unwrap();
        println!(
            "1M IP -> {} CIDRs in {:?}",
            list.nets.len(),
            start.elapsed()
        );
        assert_eq!(list.nets.len(), 7);
        assert!(contains(
            &list.nets,
            Ipv4Addr::from(0x0a000000 + 999_999).into()
        ));
        assert!(!contains(
            &list.nets,
            Ipv4Addr::from(0x0a000000 + 1_000_000).into()
        ));
    }
}
