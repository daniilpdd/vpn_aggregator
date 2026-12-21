use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{io::BufRead, net::IpAddr, path::PathBuf, sync::Arc};

#[derive(Serialize, Deserialize, Clone)]
pub struct List {
    pub name: String,
    pub nets: Vec<IpNet>,
    pub query: Option<String>,
}

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Settings {
    pub profile: Option<PathBuf>,
    pub lists: Vec<Arc<List>>,
    pub apps: Vec<String>,
}

impl Settings {
    pub fn has_rules(&self) -> bool {
        !self.lists.is_empty() || !self.apps.is_empty()
    }

    pub fn networks(&self) -> Vec<IpNet> {
        compact(
            self.lists
                .iter()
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
        nets: compact(nets),
        query: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
