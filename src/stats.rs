#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Established,
    Expired,
}

#[derive(Clone, Copy, Debug)]
pub struct Stats {
    pub state: State,
    pub handshake: Option<u64>,
    pub rx: u64,
    pub tx: u64,
}

impl Stats {
    // WireGuardNT exposes the latest successful handshake, not a session timer.
    pub(crate) fn from_peer(filetime: u64, rx: u64, tx: u64, now: u64) -> Self {
        let handshake = (filetime / 10_000_000).checked_sub(11_644_473_600);
        let state = match handshake {
            Some(t) if now.checked_sub(t).is_some_and(|age| age < 180) => State::Established,
            Some(_) => State::Expired,
            None => State::Idle,
        };
        Self {
            state,
            handshake,
            rx,
            tx,
        }
    }
}

#[test]
fn handshake_requires_recent_filetime() {
    let t = 1_700_000_000;
    let ticks = (t + 11_644_473_600) * 10_000_000 + 42;
    let s = Stats::from_peer(ticks, 1 << 40, 4, t + 179);
    assert_eq!(
        (s.state, s.handshake, s.rx, s.tx),
        (State::Established, Some(t), 1 << 40, 4)
    );
    assert_eq!(Stats::from_peer(ticks, 0, 0, t + 180).state, State::Expired);
    assert_eq!(Stats::from_peer(ticks, 0, 0, t - 1).state, State::Expired);
    assert_eq!(Stats::from_peer(0, 0, 80, t).state, State::Idle);
}
