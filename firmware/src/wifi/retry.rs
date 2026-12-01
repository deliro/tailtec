use core::time::Duration;

const FAILURES_BEFORE_SWITCH: u8 = 3;

#[derive(Default)]
pub struct Failures(u8);

impl Failures {
    pub const fn next_profile(
        &mut self,
        network_failure: bool,
        current: usize,
        profile_count: usize,
    ) -> Option<usize> {
        if !network_failure {
            self.0 = 0;
            return None;
        }
        self.0 = self.0.saturating_add(1);
        if self.0 < FAILURES_BEFORE_SWITCH || profile_count < 2 {
            return None;
        }
        self.0 = 0;
        let next = current.saturating_add(1);
        Some(if next < profile_count { next } else { 0 })
    }
}

pub fn network_failure(error: &str) -> bool {
    matches!(
        error,
        "Roughtime quorum unavailable"
            | "key"
            | "DNS"
            | "TCP"
            | "timeout"
            | "TLS"
            | "HTTP read"
            | "HTTP write"
            | "HTTP flush"
            | "HTTP truncated"
            | "HTTP/2 I/O"
            | "HTTP/2 EOF"
            | "HTTP/2 reset"
            | "HTTP/2 GOAWAY"
            | "Noise EOF"
            | "Noise reset"
            | "Noise timeout"
            | "map timeout"
            | "map ended"
    )
}

const INITIAL_CONTROL_DELAY_SECS: u64 = 5;
const MAX_CONTROL_DELAY_SECS: u64 = 60;
const HEALTHY_MAP_AGE: Duration = Duration::from_mins(1);

#[derive(Clone, Copy)]
pub enum WatchFailure<'a> {
    Map(&'a str),
    Tunnel(&'a str),
}

#[derive(Clone, Copy)]
pub enum RetryStart {
    Immediate,
    Backoff,
}

impl RetryStart {
    pub fn after_failure(
        age: Option<Duration>,
        expires_in: Option<Duration>,
        failure: WatchFailure<'_>,
    ) -> Self {
        let error = match failure {
            WatchFailure::Map(error) => error,
            WatchFailure::Tunnel(_error) => return Self::Backoff,
        };
        if expires_in.is_some_and(|remaining| !remaining.is_zero())
            && age.is_some_and(|age| age >= HEALTHY_MAP_AGE)
            && matches!(
                error,
                "Noise EOF"
                    | "Noise reset"
                    | "Noise timeout"
                    | "HTTP/2 I/O"
                    | "HTTP/2 EOF"
                    | "map ended"
            )
        {
            return Self::Immediate;
        }
        Self::Backoff
    }
}

pub struct ControlBackoff(u64);

impl Default for ControlBackoff {
    fn default() -> Self {
        Self(INITIAL_CONTROL_DELAY_SECS)
    }
}

impl ControlBackoff {
    pub fn next_delay(&mut self, map_age_secs: Option<u64>, start: RetryStart) -> u64 {
        if map_age_secs.is_some_and(|age| age >= INITIAL_CONTROL_DELAY_SECS) {
            self.0 = INITIAL_CONTROL_DELAY_SECS;
        }
        if matches!(start, RetryStart::Immediate) {
            // A failed replacement has no validated map, so its first wait is five seconds.
            return 0;
        }
        let delay = self.0;
        self.0 = delay.saturating_mul(2).min(MAX_CONTROL_DELAY_SECS);
        delay
    }
}
