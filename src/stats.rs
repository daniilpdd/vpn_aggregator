use std::{
    io::{BufRead, BufReader, Read},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Handshake,
    Established,
    Expired,
}

#[derive(Debug, Clone, Copy)]
pub struct Stats {
    pub state: State,
    pub handshake: Option<u64>,
    pub rx: u64,
    pub tx: u64,
}

impl Stats {
    fn parse(line: &str) -> Option<Self> {
        let mut fields = line.split_ascii_whitespace();
        if fields.next()? != "WG1" {
            return None;
        }
        let state = fields.next()?;
        let nanos = fields.next()?.parse::<i64>().ok()?;
        let rx = fields.next()?.parse().ok()?;
        let tx = fields.next()?.parse().ok()?;
        if nanos < 0 || fields.next().is_some() {
            return None;
        }
        // PeerSessionEstablished can precede key confirmation on the responder.
        let state = match state {
            "0" => State::Idle,
            "1" => State::Handshake,
            "2" if nanos == 0 => State::Handshake,
            "2" => State::Established,
            "3" => State::Expired,
            _ => return None,
        };
        Some(Self {
            state,
            handshake: (nanos != 0).then_some(nanos as u64 / 1_000_000_000),
            rx,
            tx,
        })
    }
}

// One slot per child. A slow or minimized UI cannot accumulate a backlog.
#[derive(Clone, Default)]
pub(crate) struct Monitor(Arc<Mutex<Option<(Instant, Stats)>>>);

impl Monitor {
    pub fn start(&self, pipe: impl Read + Send + 'static) -> std::io::Result<()> {
        let slot = self.clone();
        std::thread::Builder::new()
            .name("wg-stats".into())
            .spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if let Some(stats) = Stats::parse(&line) {
                        *slot.0.lock().unwrap() = Some((Instant::now(), stats));
                    }
                }
                *slot.0.lock().unwrap() = None;
            })?;
        Ok(())
    }

    pub fn latest(&self) -> Option<Stats> {
        let (at, snapshot) = (*self.0.lock().unwrap())?;
        (at.elapsed() < Duration::from_secs(4)).then_some(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_confirmed_handshake_marks_connection() {
        for (line, state) in [
            ("WG1 0 0 0 0", State::Idle),
            ("WG1 1 0 0 148", State::Handshake),
            ("WG1 2 0 148 92", State::Handshake),
            ("WG1 3 1234000000000 140 92", State::Expired),
        ] {
            assert_eq!(Stats::parse(line).unwrap().state, state);
        }
        let s = Stats::parse("WG1 2 1700000000123456789 1234567890123 456").unwrap();
        assert_eq!(s.state, State::Established);
        assert_eq!(s.handshake, Some(1700000000));
        assert_eq!((s.rx, s.tx), (1234567890123, 456));
    }

    #[test]
    fn missing_stale_and_invalid_reports_are_not_connected() {
        for line in [
            "",
            "WG1 2 -1 1 2",
            "WG1 4 1000 2 3",
            "WG1 2 10 2",
            "WG1 2 10 2 3 unknown",
        ] {
            assert!(Stats::parse(line).is_none());
        }
        let monitor = Monitor::default();
        assert!(monitor.latest().is_none());
        *monitor.0.lock().unwrap() = Some((
            Instant::now() - Duration::from_secs(5),
            Stats::parse("WG1 2 1000000000 1 2").unwrap(),
        ));
        assert!(monitor.latest().is_none());
    }
}
