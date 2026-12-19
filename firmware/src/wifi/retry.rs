use core::time::Duration;

#[derive(Clone, Copy)]
pub enum StationAttemptError {
    Profile,
    Disconnect,
    Prepare,
    Association,
    Dhcp,
}

impl StationAttemptError {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Disconnect => "disconnect",
            Self::Prepare => "prepare",
            Self::Association => "association",
            Self::Dhcp => "DHCP",
        }
    }
}

#[cfg(any(feature = "heltec", test))]
pub const fn next_station_attempt(current: usize, has_next: bool) -> (usize, u64) {
    if has_next {
        (current.saturating_add(1), 0)
    } else {
        (0, 5)
    }
}

#[cfg(any(feature = "headless-xiao", test))]
pub mod station {
    use super::StationAttemptError;
    use core::{num::NonZeroUsize, time::Duration};

    const REQUIRED_SWEEPS: u8 = 2;
    const FIRST_DELAY: Duration = Duration::from_secs(5);
    const MAX_DELAY: Duration = Duration::from_secs(20);
    const RESTART_INTERVAL: Duration = Duration::from_mins(1);
    pub const STABLE_PERIOD: Duration = Duration::from_mins(1);

    #[derive(Debug, PartialEq, Eq)]
    pub enum Action {
        NoProfiles,
        WaitUntil(Duration),
        Associate(usize),
        Restart(usize),
    }

    #[derive(Debug, Clone, Copy)]
    pub enum RestartResult {
        Started,
        Uncertain,
    }

    #[derive(Clone, Copy)]
    struct Sweep {
        count: NonZeroUsize,
        profile: usize,
        remaining: usize,
        evidence: SweepEvidence,
    }

    #[derive(Clone, Copy)]
    enum SweepEvidence {
        NoNetworkFailure,
        NetworkFailure,
    }

    #[derive(Clone, Copy)]
    enum Radio {
        Started { eligible_at: Duration },
        Uncertain { retry_at: Duration },
    }

    #[derive(Clone, Copy)]
    pub struct Recovery {
        radio: Radio,
        sweep: Option<Sweep>,
        failed_sweeps: u8,
        delay: Duration,
        resume_at: Duration,
    }

    impl Default for Recovery {
        fn default() -> Self {
            Self {
                radio: Radio::Started {
                    eligible_at: Duration::ZERO,
                },
                sweep: None,
                failed_sweeps: 0,
                delay: FIRST_DELAY,
                resume_at: Duration::ZERO,
            }
        }
    }

    impl Recovery {
        pub fn begin(self, preferred: usize, profile_count: usize, at: Duration) -> Self {
            Self {
                sweep: NonZeroUsize::new(profile_count).map(|count| Sweep {
                    count,
                    profile: if preferred < count.get() {
                        preferred
                    } else {
                        0
                    },
                    remaining: count.get(),
                    evidence: SweepEvidence::NoNetworkFailure,
                }),
                resume_at: self.resume_at.max(at),
                ..self
            }
        }

        pub fn action(self, now: Duration) -> Action {
            let Some(sweep) = self.sweep else {
                return Action::NoProfiles;
            };
            if now < self.resume_at {
                return Action::WaitUntil(self.resume_at);
            }
            match self.radio {
                Radio::Uncertain { retry_at } if now < retry_at => Action::WaitUntil(retry_at),
                Radio::Uncertain { .. } => Action::Restart(sweep.profile),
                Radio::Started { eligible_at }
                    if sweep.remaining == sweep.count.get()
                        && self.failed_sweeps >= REQUIRED_SWEEPS
                        && now >= eligible_at =>
                {
                    Action::Restart(sweep.profile)
                }
                Radio::Started { .. } => Action::Associate(sweep.profile),
            }
        }

        pub fn attempt_failed(self, failure: StationAttemptError, now: Duration) -> Self {
            let Some(sweep) = self.sweep else {
                return self;
            };
            let evidence = match failure {
                StationAttemptError::Association | StationAttemptError::Dhcp => {
                    SweepEvidence::NetworkFailure
                }
                StationAttemptError::Profile => sweep.evidence,
                StationAttemptError::Disconnect | StationAttemptError::Prepare => {
                    return match self.radio {
                        Radio::Started { eligible_at } => Self {
                            radio: Radio::Uncertain {
                                retry_at: eligible_at,
                            },
                            ..self
                        },
                        Radio::Uncertain { .. } => self,
                    };
                }
            };
            let next = sweep.profile.saturating_add(1);
            let profile = if next < sweep.count.get() { next } else { 0 };
            if sweep.remaining > 1 {
                return Self {
                    sweep: Some(Sweep {
                        profile,
                        remaining: sweep.remaining.saturating_sub(1),
                        evidence,
                        ..sweep
                    }),
                    ..self
                };
            }
            let (failed_sweeps, delay) = match evidence {
                SweepEvidence::NetworkFailure => (
                    self.failed_sweeps.saturating_add(1),
                    self.delay.saturating_mul(2).min(MAX_DELAY),
                ),
                SweepEvidence::NoNetworkFailure => (0, FIRST_DELAY),
            };
            Self {
                sweep: Some(Sweep {
                    profile,
                    remaining: sweep.count.get(),
                    evidence: SweepEvidence::NoNetworkFailure,
                    ..sweep
                }),
                failed_sweeps,
                delay,
                resume_at: now.saturating_add(self.delay),
                ..self
            }
        }

        pub fn restarted(self, began: Duration, result: RestartResult) -> Self {
            let eligible_at = began.saturating_add(RESTART_INTERVAL);
            match result {
                RestartResult::Started => Self {
                    radio: Radio::Started { eligible_at },
                    failed_sweeps: 0,
                    sweep: self.sweep.map(|sweep| Sweep {
                        remaining: sweep.count.get(),
                        evidence: SweepEvidence::NoNetworkFailure,
                        ..sweep
                    }),
                    ..self
                },
                RestartResult::Uncertain => Self {
                    radio: Radio::Uncertain {
                        retry_at: eligible_at,
                    },
                    ..self
                },
            }
        }

        pub const fn sweep_failures(self) -> u8 {
            self.failed_sweeps
        }

        pub const fn dhcp_up(self) -> Self {
            Self {
                sweep: None,
                resume_at: Duration::ZERO,
                ..self
            }
        }

        pub fn observed_link(self, healthy_for: Duration) -> Self {
            if healthy_for >= STABLE_PERIOD {
                Self::default()
            } else {
                self
            }
        }
    }
}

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
