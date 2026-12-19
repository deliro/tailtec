use embassy_time::{Duration, Instant, Timer, with_deadline};

// Only the explicitly selected firmware lab build uses accelerated deadlines.
#[allow(
    unexpected_cfgs,
    reason = "Host tests compile this module without firmware features."
)]
const LAB_TIMING: bool = cfg!(all(
    target_arch = "xtensa",
    feature = "xiao-clock-refresh-lab"
));
pub const REFRESH_AGE: Duration = Duration::from_secs(if LAB_TIMING { 120 } else { 12 * 60 * 60 });
pub const MAX_AGE: Duration = Duration::from_secs(if LAB_TIMING { 300 } else { 24 * 60 * 60 });
const RETRY_DELAY: Duration = Duration::from_secs(if LAB_TIMING { 15 } else { 60 });

type Anchor = (u64, Instant);

pub struct RefreshClock {
    anchor: Anchor,
    due: Instant,
}

impl RefreshClock {
    pub fn new(anchor: Anchor) -> Self {
        Self {
            anchor,
            due: anchor.1.saturating_add(REFRESH_AGE),
        }
    }

    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    pub async fn maintain(
        &mut self,
        mut fetch: impl AsyncFnMut() -> Result<Anchor, &'static str>,
        publish: impl Fn(Anchor),
    ) {
        loop {
            let expiry = self.anchor.1.saturating_add(MAX_AGE);
            if Instant::now() >= expiry {
                return;
            }
            Timer::at(self.due.min(expiry)).await;
            let now = Instant::now();
            if now >= expiry {
                return;
            }
            // Keep the rate limit when a station or map event cancels a probe.
            self.due = now.saturating_add(RETRY_DELAY);
            let result = with_deadline(expiry, fetch()).await;
            // A ready fetch can win Embassy's deadline race on the expiry poll.
            if Instant::now() >= expiry {
                return;
            }
            if let Ok(Ok(sample)) = result {
                *self = Self::new(sample);
                publish(sample);
            } else {
                self.due = Instant::now().saturating_add(RETRY_DELAY);
            }
        }
    }
}
