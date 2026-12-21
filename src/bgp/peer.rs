//! One-shot IPv4 unicast BGP receiver. No route export or kernel route changes.
use anyhow::{Context, Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net};
use std::{
    collections::HashSet,
    io::{BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: SocketAddrV4,
    pub remote: u32,
    pub local: u32,
}

pub const REFILTER: Peer = Peer {
    address: SocketAddrV4::new(Ipv4Addr::new(165, 22, 127, 207), 179),
    remote: 65412,
    local: 64999,
};

const AS_TRANS: u16 = 23456;
const HOLD: u16 = 240;
const MAX_FRAME: usize = 4096;

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input
        .split_at_checked(n)
        .context("Неполное сообщение BGP")?;
    *input = b;
    Ok(a)
}
fn byte(data: &mut &[u8]) -> Result<u8> {
    Ok(take(data, 1)?[0])
}
fn word(data: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_be_bytes(take(data, 2)?.try_into()?))
}
fn tlv<'a>(data: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    let tag = byte(data)?;
    let len = byte(data)?;
    Ok((tag, take(data, len.into())?))
}

fn send(out: &mut impl Write, kind: u8, payload: &[u8]) -> Result<()> {
    let mut msg = vec![0xff; 16];
    msg.extend_from_slice(&u16::try_from(19 + payload.len())?.to_be_bytes());
    msg.push(kind);
    msg.extend_from_slice(payload);
    Ok(out.write_all(&msg)?)
}

fn open(asn: u32, router: Ipv4Addr) -> Vec<u8> {
    let mut msg = vec![4];
    msg.extend_from_slice(&u16::try_from(asn).unwrap_or(AS_TRANS).to_be_bytes());
    msg.extend_from_slice(&HOLD.to_be_bytes());
    msg.extend_from_slice(&router.octets());
    // IPv4 unicast, graceful-restart helper (End-of-RIB), four-octet ASN.
    msg.extend_from_slice(&[18, 2, 16, 1, 4, 0, 1, 0, 1, 64, 2, 0, 0, 65, 4]);
    msg.extend_from_slice(&asn.to_be_bytes());
    msg
}

fn negotiate(mut data: &[u8], expected: u32) -> Result<u16> {
    ensure!(byte(&mut data)? == 4, "Сервер не поддерживает BGP-4");
    let short = word(&mut data)?;
    let hold = word(&mut data)?;
    ensure!(hold == 0 || hold >= 3, "Некорректный таймер BGP");
    take(&mut data, 4)?;
    let len = byte(&mut data)?;
    ensure!(data.len() == usize::from(len), "Неверная длина BGP OPEN");
    let mut remote = u32::from(short);
    while !data.is_empty() {
        let (kind, mut caps) = tlv(&mut data)?;
        if kind != 2 {
            continue;
        }
        while !caps.is_empty() {
            let (code, value) = tlv(&mut caps)?;
            if code == 65 {
                remote = u32::from_be_bytes(value.try_into().context("Некорректный AS4")?);
                ensure!(
                    short == u16::try_from(remote).unwrap_or(AS_TRANS),
                    "Противоречивые номера AS в OPEN"
                );
            }
        }
    }
    ensure!(
        remote == expected,
        "Сервер сообщил AS{remote}, ожидался AS{expected}"
    );
    Ok(hold.min(HOLD))
}

fn prefixes(mut data: &[u8], routes: &mut HashSet<Ipv4Net>, withdraw: bool) -> Result<()> {
    while !data.is_empty() {
        let bits = byte(&mut data)?;
        ensure!(
            (1..=32).contains(&bits),
            "Сервер прислал недопустимую маску /{bits}"
        );
        let mut addr = [0; 4];
        let n = usize::from(bits.div_ceil(8));
        addr[..n].copy_from_slice(take(&mut data, n)?);
        let net = Ipv4Net::new(addr.into(), bits)?.trunc();
        if withdraw {
            routes.remove(&net);
        } else {
            routes.insert(net);
        }
    }
    Ok(())
}

fn update(mut data: &[u8], routes: &mut HashSet<Ipv4Net>) -> Result<bool> {
    if data == [0, 0, 0, 0] {
        return Ok(true);
    }
    let n = word(&mut data)?;
    prefixes(take(&mut data, n.into())?, routes, true)?;
    let n = word(&mut data)?;
    let mut attrs = take(&mut data, n.into())?;
    let mut mandatory = 0u8;
    let mut mp_announce = false;
    let mut mp_end = false;
    while !attrs.is_empty() {
        let flags = byte(&mut attrs)?;
        let kind = byte(&mut attrs)?;
        let size = if flags & 16 != 0 {
            word(&mut attrs)?
        } else {
            u16::from(byte(&mut attrs)?)
        };
        let mut value = take(&mut attrs, size.into())?;
        match kind {
            1 => {
                ensure!(value.len() == 1 && value[0] <= 2, "Некорректный ORIGIN");
                mandatory |= 1;
            }
            2 => {
                mandatory |= 2;
            }
            3 => {
                ensure!(value.len() == 4, "Некорректный NEXT_HOP");
                mandatory |= 4;
            }
            14 | 15 => {
                ensure!(
                    take(&mut value, 3)? == [0, 1, 1],
                    "Ожидались маршруты IPv4 unicast"
                );
                if kind == 14 {
                    let len = byte(&mut value)?;
                    take(&mut value, usize::from(len) + 1)?;
                    mp_announce = true;
                } else {
                    mp_end = value.is_empty() && n == 6 && data.is_empty();
                }
                prefixes(value, routes, kind == 15)?;
            }
            _ => {}
        }
    }
    ensure!(
        !mp_announce || mandatory & 3 == 3,
        "Не хватает атрибутов MP_REACH"
    );
    ensure!(
        data.is_empty() || mandatory == 7,
        "Не хватает атрибутов маршрута BGP"
    );
    prefixes(data, routes, false)?;
    Ok(mp_end)
}

// A peer may split the header or body across many TCP reads. Keep one deadline
// for the entire snapshot and send keepalives even during silent periods.
fn fill(
    stream: &mut BufReader<TcpStream>,
    mut buf: &mut [u8],
    deadline: Instant,
    hold: Option<u16>,
    last_sent: &mut Instant,
) -> Result<()> {
    while !buf.is_empty() {
        let now = Instant::now();
        ensure!(
            now < deadline,
            "Истекло время ожидания BGP. Полная таблица не получена"
        );
        if let Some(h) = hold
            && h > 0
            && last_sent.elapsed() >= Duration::from_secs(u64::from(h / 3))
        {
            send(stream.get_mut(), 4, &[])?;
            *last_sent = now;
        }
        match stream.read(buf) {
            Ok(0) => bail!("Сервер закрыл подключение до конца таблицы BGP"),
            Ok(n) => buf = &mut buf[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e).context("Соединение с BGP-сервером прервано"),
        }
    }
    Ok(())
}

fn receive(stream: &mut BufReader<TcpStream>, expected: u32) -> Result<Vec<IpNet>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let handshake_deadline = Instant::now() + Duration::from_secs(6);
    let mut frame = [0u8; MAX_FRAME];
    let mut routes = HashSet::new();
    let mut hold = None;
    let mut established = false;
    let mut last_sent = Instant::now();
    loop {
        let until = if established {
            deadline
        } else {
            handshake_deadline
        };
        fill(stream, &mut frame[..19], until, hold, &mut last_sent)?;
        ensure!(frame[..16] == [0xff; 16], "Некорректный заголовок BGP");
        let len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        ensure!(
            (19..=MAX_FRAME).contains(&len),
            "Неверный размер сообщения BGP"
        );
        fill(stream, &mut frame[19..len], until, hold, &mut last_sent)?;
        let body = &frame[19..len];
        match frame[18] {
            3 if body.len() >= 2 => bail!(
                "Сервер отклонил сессию BGP (код {}/{}). Проверьте номера AS и разрешение на подключение",
                body[0],
                body[1]
            ),
            1 if hold.is_none() => {
                hold = Some(negotiate(body, expected)?);
                send(stream.get_mut(), 4, &[])?;
                last_sent = Instant::now();
            }
            4 if hold.is_some() && body.is_empty() => {
                if !established {
                    established = true;
                    send(stream.get_mut(), 2, &[0, 0, 0, 0])?; // Empty local RIB.
                }
            }
            2 if established => {
                if update(body, &mut routes)? {
                    ensure!(!routes.is_empty(), "Сервер BGP вернул пустой список");
                    return Ok(routes.into_iter().map(IpNet::V4).collect());
                }
            }
            _ => bail!("Неожиданное сообщение BGP. Проверьте параметры сервера"),
        }
    }
}

impl Peer {
    pub fn snapshot(self) -> Result<Vec<IpNet>> {
        let mut socket = TcpStream::connect_timeout(&self.address.into(), Duration::from_secs(5))
            .with_context(|| format!("Нет подключения к {} по TCP", self.address))?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;
        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
        let std::net::IpAddr::V4(router) = socket.local_addr()?.ip() else {
            bail!("Нужен IPv4")
        };
        send(&mut socket, 1, &open(self.local, router))?;
        let mut stream = BufReader::new(socket);
        let result = receive(&mut stream, self.remote);
        let _ = send(stream.get_mut(), 3, &[6, 2]); // Administrative shutdown
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    fn read_message(stream: &mut TcpStream, kind: u8) -> Vec<u8> {
        let mut header = [0; 19];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(&header[..16], &[0xff; 16]);
        assert_eq!(header[18], kind);
        let size = u16::from_be_bytes([header[16], header[17]]) as usize;
        let mut body = vec![0; size - 19];
        stream.read_exact(&mut body).unwrap();
        body
    }

    fn local_peer(complete: bool) -> Result<Vec<IpNet>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let peer = Peer {
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr()?.port()),
            ..REFILTER
        };
        let server = thread::spawn(move || -> Result<()> {
            let (mut socket, _) = listener.accept()?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            let msg = read_message(&mut socket, 1);
            assert_eq!(negotiate(&msg, 64999)?, 240);
            // Independent OPEN with a 16-bit ASN, followed by two announcements.
            send(&mut socket, 1, &[4, 0xff, 0x84, 0, 90, 192, 0, 2, 1, 0])?;
            assert!(read_message(&mut socket, 4).is_empty());
            send(&mut socket, 4, &[])?;
            assert_eq!(read_message(&mut socket, 2), [0, 0, 0, 0]);
            send(
                &mut socket,
                2,
                &[
                    0, 0, 0, 18, 0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, 0xff, 0x84, 0x40, 3, 4, 192, 0,
                    2, 1, 24, 203, 0, 113, 25, 198, 51, 100, 128,
                ],
            )?;
            send(&mut socket, 2, &[0, 4, 24, 203, 0, 113, 0, 0])?;
            if complete {
                send(&mut socket, 2, &[0, 0, 0, 0])?;
                assert_eq!(read_message(&mut socket, 3), [6, 2]);
            }
            Ok(())
        });
        let received = peer.snapshot();
        server.join().unwrap()?;
        received
    }

    #[test]
    fn receives_ipv4_and_withdrawals_without_export() {
        assert_eq!(
            local_peer(true).unwrap(),
            ["198.51.100.128/25".parse::<IpNet>().unwrap()]
        );
        assert!(
            local_peer(false).is_err(),
            "an incomplete feed must not be published"
        );
    }

    #[test]
    fn rejects_wrong_as_truncation_and_default_route() {
        let msg = open(4200000001, Ipv4Addr::LOCALHOST);
        assert!(negotiate(&msg, 65412).is_err());
        assert_eq!(negotiate(&msg, 4200000001).unwrap(), 240);
        for i in 0..msg.len() {
            assert!(negotiate(&msg[..i], 4200000001).is_err());
        }
        for data in [
            &[0, 0, 0][..],
            &[0, 0, 0, 1, 0x90],
            &[0, 1, 33, 0, 0],
            &[0, 0, 0, 0, 0],
            &[0, 4, 32, 1, 2, 3, 0, 0],
        ] {
            assert!(update(data, &mut HashSet::new()).is_err());
        }
    }
    #[test]
    #[ignore = "queries the public Re:filter BGP server"]
    fn live_peer() -> Result<()> {
        let nets = REFILTER.snapshot()?;
        println!("BGP End-of-RIB: {} prefixes", nets.len());
        Ok(())
    }
}
