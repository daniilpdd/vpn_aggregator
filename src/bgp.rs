use crate::routes::{List, compact};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::{net::IpAddr, time::Duration};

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
