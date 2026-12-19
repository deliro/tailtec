use core::{net::Ipv4Addr, time::Duration};

// The control map accepts at most 32 peers. If its bound grows, excess
// candidates prevent escalation until we can account for the whole sweep.
const TRACKED_PEERS: usize = 32;
const SWITCH_COOLDOWN: Duration = Duration::from_mins(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attempt {
    Direct(Ipv4Addr),
    Relay(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectedAttempt {
    pub attempt: Attempt,
    pub eligible_generation: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    Try(Attempt),
    Complete,
    NoPeer,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DirectResult {
    Unavailable,
    Inconclusive,
}

#[derive(Default)]
enum Position {
    #[default]
    Start,
    Relay(Ipv4Addr, DirectResult),
    After(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SweepOutcome {
    InfrastructureUnavailable,
    Inconclusive,
}

#[derive(Default)]
pub struct Sweep {
    position: Position,
    failed: heapless::Vec<Ipv4Addr, TRACKED_PEERS>,
    generation: Option<u32>,
}

impl Sweep {
    pub fn select<I>(&self, peers: impl Fn() -> I) -> Selection
    where
        I: Iterator<Item = Ipv4Addr>,
    {
        let after = match self.position {
            Position::Start => None,
            Position::Relay(peer, _) if peers().any(|candidate| candidate == peer) => {
                return Selection::Try(Attempt::Relay(peer));
            }
            Position::Relay(peer, _) | Position::After(peer) => Some(peer),
        };
        let next = peers()
            .filter(|candidate| after.is_none_or(|peer| *candidate > peer))
            .min();
        match next {
            Some(peer) => Selection::Try(Attempt::Direct(peer)),
            None if after.is_some() => Selection::Complete,
            None => Selection::NoPeer,
        }
    }

    pub fn observe_generation(&mut self, generation: Option<u32>) {
        if self.generation != generation {
            self.generation = generation;
            self.failed.clear();
            if let Position::Relay(peer, _) = self.position {
                self.position = Position::Relay(peer, DirectResult::Inconclusive);
            }
        }
    }

    pub fn record(
        &mut self,
        selected: SelectedAttempt,
        generation: Option<u32>,
        result: Result<(), &str>,
    ) {
        self.observe_generation(generation);
        let eligible = generation.is_some() && selected.eligible_generation == generation;
        self.position = match selected.attempt {
            Attempt::Direct(peer) => {
                let result = match result {
                    Err("direct discovery timeout" | "direct candidates") if eligible => {
                        DirectResult::Unavailable
                    }
                    _ => DirectResult::Inconclusive,
                };
                Position::Relay(peer, result)
            }
            Attempt::Relay(peer) if result == Err("DERP standby reconnect") => {
                // A previously established route may reconnect after its final client leaves.
                Position::Relay(peer, DirectResult::Inconclusive)
            }
            Attempt::Relay(peer) => {
                if eligible
                    && matches!(self.position, Position::Relay(current, DirectResult::Unavailable) if current == peer)
                    && matches!(
                        result,
                        Err("DERP DNS" | "DERP TCP" | "DERP connect timeout")
                    )
                {
                    let _ = self.failed.push(peer);
                }
                Position::After(peer)
            }
        };
    }

    pub fn outcome(&self, mut peers: impl Iterator<Item = Ipv4Addr>) -> SweepOutcome {
        // Evaluate the current candidates, including a peer added during the sweep.
        // The caller omits peers the map explicitly marks offline.
        match peers.next() {
            Some(first)
                if self.failed.contains(&first) && peers.all(|p| self.failed.contains(&p)) =>
            {
                SweepOutcome::InfrastructureUnavailable
            }
            _ => SweepOutcome::Inconclusive,
        }
    }
}

#[derive(Default)]
pub struct SwitchCooldown {
    next_switch: Duration,
}

impl SwitchCooldown {
    pub const fn after_switch(at: Duration) -> Self {
        Self {
            next_switch: at.saturating_add(SWITCH_COOLDOWN),
        }
    }

    pub fn next_profile(
        &self,
        outcome: SweepOutcome,
        now: Duration,
        current: usize,
        profile_count: usize,
    ) -> Option<usize> {
        if outcome != SweepOutcome::InfrastructureUnavailable
            || profile_count < 2
            || now < self.next_switch
        {
            return None;
        }
        let next = current.saturating_add(1);
        Some(if next < profile_count { next } else { 0 })
    }
}
