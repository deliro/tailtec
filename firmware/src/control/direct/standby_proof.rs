use core::{net::SocketAddrV4, time::Duration};

const PROBE_WAIT: Duration = Duration::from_secs(2);
const DIRECT_LEASE: Duration = Duration::from_secs(6);

#[derive(Default)]
pub struct Proof {
    pending: Option<([u8; 12], SocketAddrV4)>,
    next_probe_at: Duration,
    verified: Option<(SocketAddrV4, Duration)>,
}

impl Proof {
    pub fn should_probe(&self, now: Duration) -> bool {
        now >= self.next_probe_at
    }

    pub const fn sent(&mut self, transaction: [u8; 12], target: SocketAddrV4, now: Duration) {
        self.pending = Some((transaction, target));
        self.next_probe_at = now.saturating_add(PROBE_WAIT);
    }

    pub fn pong(&mut self, transaction: [u8; 12], source: SocketAddrV4, now: Duration) {
        if self.pending == Some((transaction, source)) && now < self.next_probe_at {
            self.verified = Some((source, now.saturating_add(DIRECT_LEASE)));
            // Consume the transaction while retaining its cooldown.
            self.pending = None;
        }
    }

    pub fn endpoint(&self, now: Duration) -> Option<SocketAddrV4> {
        self.verified
            .filter(|(_, expires)| now < *expires)
            .map(|(source, _)| source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_requires_a_fresh_one_use_pong_and_limits_probe_frequency() {
        let mut proof = Proof::default();
        let seconds = Duration::from_secs;
        let endpoint = SocketAddrV4::new([192, 0, 2, 42].into(), 41641);
        proof.sent([7; 12], endpoint, seconds(10));
        proof.pong([8; 12], endpoint, seconds(11));
        assert_eq!(proof.endpoint(seconds(11)), None);
        proof.pong([7; 12], endpoint, seconds(11));
        assert_eq!(proof.endpoint(seconds(11)), Some(endpoint));
        assert!(!proof.should_probe(seconds(11)));
        proof.pong([7; 12], endpoint, seconds(13));
        assert_eq!(proof.endpoint(seconds(17)), None);
    }

    #[test]
    fn current_transaction_from_another_endpoint_cannot_enable_direct_traffic() {
        let mut proof = Proof::default();
        let seconds = Duration::from_secs;
        let challenged = SocketAddrV4::new([192, 0, 2, 42].into(), 41641);
        let different = SocketAddrV4::new([192, 0, 2, 43].into(), 41641);
        proof.sent([7; 12], challenged, seconds(10));
        proof.pong([7; 12], different, seconds(11));
        assert_eq!(proof.endpoint(seconds(11)), None);
    }

    #[test]
    fn stale_discovery_response_cannot_enable_direct_traffic() {
        let mut proof = Proof::default();
        let seconds = Duration::from_secs;
        let endpoint = SocketAddrV4::new([192, 0, 2, 42].into(), 41641);
        proof.sent([7; 12], endpoint, seconds(10));
        proof.pong([7; 12], endpoint, seconds(12));
        assert_eq!(proof.endpoint(seconds(12)), None);
    }
}
