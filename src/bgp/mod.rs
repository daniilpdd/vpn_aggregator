//! Получение списков сетей из BGP, Re:filter и RIPEstat.

pub mod peer;
use crate::routes::{self, List, compact};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::Duration,
};

pub const REFILTER_ID: &str = "refilter";
const REFILTER_URL: &str =
    "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/ipsum.lst";

pub struct Download {
    pub list: List,
    pub notice: Option<String>,
}

pub fn is_refilter(input: &str) -> bool {
    let s = input.trim().trim_end_matches('/').to_ascii_lowercase();
    matches!(
        s.as_str(),
        "refilter"
            | "re:filter"
            | "re-filter"
            | "https://github.com/1andrevich/re-filter-lists"
            | "https://github.com/1andrevich/re-filter-lists/blob/main/ipsum.lst"
    ) || s.eq_ignore_ascii_case(REFILTER_URL)
}

fn checked(nets: Vec<IpNet>) -> Result<Vec<IpNet>> {
    let nets = compact(nets);
    ensure!(
        !nets.is_empty() && nets.iter().all(|n| n.prefix_len() > 0),
        "Источник пуст или содержит маршрут по умолчанию. Список не изменён"
    );
    Ok(nets)
}

fn checked_refilter(nets: Vec<IpNet>) -> Result<Vec<IpNet>> {
    let nets = checked(nets)?;
    ensure!(
        nets.iter().all(|n| matches!(n.addr(),IpAddr::V4(ip)
        if n.prefix_len()>=8 && !ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
        && ip.octets()[0]!=0 && ip.octets()[0]<224)),
        "В списке Re:filter есть слишком широкая или локальная сеть"
    );
    Ok(nets)
}

fn github() -> Result<Vec<IpNet>> {
    let mut res = ureq::get(REFILTER_URL)
        .config()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .build()
        .call()
        .context("Не удалось загрузить ipsum.lst с GitHub")?;
    ensure!(res.status() == 200, "GitHub вернул неполный ответ");
    let list = routes::import(
        BufReader::new(res.body_mut().as_reader()),
        "Re:filter".into(),
    )?;
    checked_refilter(list.nets.to_vec())
}

fn downloaded(name: String, query: String, nets: Vec<IpNet>, notice: Option<String>) -> Download {
    let date = chrono::Local::now().format("%d.%m.%Y %H:%M");
    Download {
        list: List {
            name: format!("{name}  ·  {date}"),
            query: Some(query),
            disabled: false,
            nets: nets.into(),
        },
        notice,
    }
}

fn refilter_with(
    bgp: impl FnOnce() -> Result<Vec<IpNet>>,
    https: impl FnOnce() -> Result<Vec<IpNet>>,
) -> Result<Download> {
    match bgp().and_then(checked_refilter) {
        Ok(nets) => Ok(downloaded(
            "Re:filter · BGP".into(),
            REFILTER_ID.into(),
            nets,
            None,
        )),
        Err(e) => {
            let nets = https().with_context(|| {
                format!("Re:filter не ответил по BGP ({e:#}). Резервная загрузка тоже не удалась")
            })?;
            Ok(downloaded(
                "Re:filter · HTTPS".into(),
                REFILTER_ID.into(),
                nets,
                Some(format!(
                    "Использован список с GitHub. Причина перехода с BGP — {e:#}"
                )),
            ))
        }
    }
}

pub fn refilter_https() -> Result<Download> {
    Ok(downloaded(
        "Re:filter · HTTPS".into(),
        REFILTER_ID.into(),
        github()?,
        None,
    ))
}

impl peer::Peer {
    pub fn from_fields(address: &str, remote: &str, local: &str) -> Result<Self> {
        let address = address.trim();
        let address = if let Ok(ip) = address.parse::<Ipv4Addr>() {
            SocketAddrV4::new(ip, 179)
        } else {
            address
                .parse::<SocketAddrV4>()
                .context("Нужен IPv4 сервера. Порт можно указать через двоеточие")?
        };
        ensure!(
            address.port() != 0
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()
                && !address.ip().is_broadcast(),
            "Укажите адрес и порт сервера BGP"
        );
        let remote = asn(remote).context("Проверьте AS сервера")?;
        let local = asn(local).context("Проверьте локальную AS")?;
        Ok(Self {
            address,
            remote,
            local,
        })
    }
    pub fn query(&self) -> String {
        format!("bgp|{}|{}|{}", self.address, self.remote, self.local)
    }

    pub fn from_query(query: &str) -> Result<Self> {
        let fields = query
            .strip_prefix("bgp|")
            .context("Нужен адрес BGP-сервера")?;
        let mut parts = fields.split('|');
        let (Some(address), Some(remote), Some(local), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("Проверьте параметры сервера BGP")
        };
        Self::from_fields(address, remote, local)
    }

    pub fn label(&self) -> String {
        format!(
            "BGP · {} · AS{} · локальная AS{}",
            self.address, self.remote, self.local
        )
    }
}

pub fn download(input: &str) -> Result<Download> {
    if is_refilter(input) {
        return refilter_with(|| peer::REFILTER.snapshot(), github);
    }
    if input.starts_with("bgp|") {
        let server = peer::Peer::from_query(input)?;
        let nets = checked(server.snapshot()?)?;
        return Ok(downloaded(server.label(), server.query(), nets, None));
    }
    Ok(Download {
        list: lookup(input)?,
        notice: None,
    })
}

#[derive(Deserialize)]
struct Reply<T> {
    status: String,
    data: T,
}

#[derive(Deserialize)]
struct Network {
    asns: Vec<String>,
    prefix: Option<IpNet>,
}

#[derive(Deserialize)]
struct Family {
    originating: Vec<IpNet>,
}
#[derive(Deserialize)]
struct Prefixes {
    v4: Family,
    v6: Family,
}
#[derive(Deserialize)]
struct Snapshot {
    prefixes: Prefixes,
    resource: String,
    query_time: String,
}

fn fetch<T: serde::de::DeserializeOwned>(path: &str) -> Result<T> {
    let url = format!("https://stat.ripe.net/data/{path}");
    let mut res = ureq::get(url)
        .config()
        .timeout_global(Some(Duration::from_secs(30)))
        .max_redirects(0)
        .build()
        .call()
        .context("RIPEstat недоступен")?;
    let reply: Reply<T> = serde_json::from_reader(res.body_mut().as_reader())
        .context("Неожиданный ответ RIPEstat")?;
    ensure!(reply.status == "ok", "Ошибка RIPEstat");
    Ok(reply.data)
}

fn asn(input: &str) -> Result<u32> {
    let s = input.trim().to_ascii_uppercase();
    let number = s
        .strip_prefix("AS")
        .unwrap_or(&s)
        .trim()
        .parse::<u32>()
        .context("Укажите IP или номер AS, например AS3333")?;
    ensure!(number > 0, "Некорректный номер AS");
    Ok(number)
}

fn from_ip(ip: IpAddr, data: Network) -> Result<List> {
    let net = data.prefix.context("Для IP нет объявления BGP")?.trunc();
    ensure!(
        net.prefix_len() > 0 && net.contains(&ip),
        "RIPEstat вернул неподходящую сеть"
    );
    let origins = data
        .asns
        .into_iter()
        .map(|n| asn(&n).map(|id| format!("AS{id}")))
        .collect::<Result<Vec<_>>>()?;
    Ok(List {
        name: format!("{ip}  ·  {net}  ·  {}", origins.join(", ")),
        nets: [net].into(),
        disabled: false,
        query: Some(ip.to_string()),
    })
}

fn from_as(id: u32, data: Snapshot) -> Result<List> {
    ensure!(asn(&data.resource)? == id, "Ответ для другой AS");
    let nets = data
        .prefixes
        .v4
        .originating
        .into_iter()
        .chain(data.prefixes.v6.originating)
        .map(|n| n.trunc())
        .collect::<Vec<_>>();
    ensure!(
        !nets.is_empty() && nets.iter().all(|n| n.prefix_len() > 0),
        "Нет подходящих префиксов AS{id}"
    );
    Ok(List {
        name: format!("AS{id}  ·  {} UTC", data.query_time.replace('T', " ")),
        nets: compact(nets).into(),
        disabled: false,
        query: Some(format!("AS{id}")),
    })
}

pub fn lookup(input: &str) -> Result<List> {
    if let Ok(ip) = input.trim().parse::<IpAddr>() {
        from_ip(ip, fetch(&format!("network-info/data.json?resource={ip}"))?)
    } else {
        let id = asn(input)?;
        from_as(
            id,
            fetch(&format!(
                "ris-prefixes/data.json?resource={id}&types=o&list_prefixes=true&noise=filter"
            ))?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "queries Re:filter with the same fallback as the desktop"]
    fn live_refilter() -> Result<()> {
        let output = download("https://github.com/1andrevich/Re-filter-lists")?;
        println!(
            "{}: {} networks. {:?}",
            output.list.name,
            output.list.nets.len(),
            output.notice
        );
        assert_eq!(output.list.query.as_deref(), Some(REFILTER_ID));
        assert!(!output.list.nets.is_empty());
        Ok(())
    }

    #[test]
    fn refilter_prefers_bgp_and_falls_back_without_duplicates() {
        let valid = || Ok(vec!["203.0.113.0/24".parse().unwrap()]);
        let mut s = routes::Settings::default();
        let first = refilter_with(valid, || panic!("unexpected HTTP")).unwrap();
        assert!(first.notice.is_none());
        s.upsert_bgp(first.list);
        s.lists[0].disabled = true;
        let fallback = refilter_with(|| anyhow::bail!("reset"), valid).unwrap();
        assert!(fallback.notice.unwrap().contains("reset"));
        s.upsert_bgp(fallback.list);
        assert_eq!(s.lists.len(), 1);
        assert!(s.lists[0].disabled);
        assert!(refilter_with(|| anyhow::bail!("reset"), || anyhow::bail!("404")).is_err());
        assert!(is_refilter(
            "https://github.com/1andrevich/Re-filter-lists/"
        ));
        assert!(!is_refilter("https://example.com/ipsum.lst"));
        assert_eq!(
            peer::Peer::from_fields("165.22.127.207", "AS65412", "64999").unwrap(),
            peer::REFILTER
        );
        assert!(peer::Peer::from_fields("invalid", "1", "2").is_err());
        for cidrs in [
            vec!["10.1.2.3/32"],
            vec!["0.0.0.0/1", "128.0.0.0/1"],
            vec!["::/0"],
        ] {
            assert!(checked_refilter(cidrs.iter().map(|n| n.parse().unwrap()).collect()).is_err());
        }
    }
    #[test]
    fn ip_has_one_prefix_even_with_multiple_origins() {
        let data = serde_json::from_str(r#"{"asns":["123","321"],"prefix":"1.1.1.0/24"}"#).unwrap();
        let list = from_ip("1.1.1.1".parse().unwrap(), data).unwrap();
        assert_eq!(list.nets.len(), 1);
        assert!(list.name.contains("AS123, AS321"));
        assert!(lookup("AS1&types=t").is_err());
    }
    #[test]
    fn reject_default_route_and_wrong_as() {
        for (resource, prefix) in [("3333", "::/0"), ("123", "::1/128")] {
            let data = serde_json::from_value(serde_json::json!({"resource":resource,"query_time":"t","prefixes":{"v4":{"originating":[]},"v6":{"originating":[prefix]}}})).unwrap();
            assert!(from_as(3333, data).is_err());
        }
    }
    #[test]
    #[ignore = "queries public RIPEstat"]
    fn live_ripe() {
        for query in ["1.1.1.1", "AS3333", "AS13335"] {
            let list = lookup(query).unwrap();
            println!("{} -> {} networks", list.name, list.nets.len());
        }
    }
}
