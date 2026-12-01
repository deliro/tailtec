const DEBOUNCE_MS: u64 = 20;
const SETUP_HOLD_MS: u64 = 2_000;
const DISPLAY_ON_MS: u64 = 60_000;
const SAMPLE_MS: u64 = 1_000;
pub const HISTORY_LEN: usize = 30;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Status,
    Errors,
}

pub struct Screen {
    page: Page,
    awake_until: u64,
    raw_pressed: bool,
    pressed: bool,
    raw_changed_at: u64,
    pressed_at: Option<u64>,
    switch_on_release: bool,
}

impl Screen {
    pub const fn new(now: u64, pressed: bool) -> Self {
        Self {
            page: Page::Status,
            awake_until: now.saturating_add(DISPLAY_ON_MS),
            raw_pressed: pressed,
            pressed,
            raw_changed_at: now,
            pressed_at: None,
            switch_on_release: false,
        }
    }

    pub const fn show_setup(&mut self, now: u64) {
        self.page = Page::Status;
        self.awake_until = now.saturating_add(DISPLAY_ON_MS);
        self.switch_on_release = false;
    }

    pub fn visible_page(&self, now: u64) -> Option<Page> {
        (now < self.awake_until).then_some(self.page)
    }

    /// Returns true once when a new press has been held long enough to open setup.
    pub fn poll(&mut self, now: u64, raw_pressed: bool) -> bool {
        if self.raw_pressed != raw_pressed {
            self.raw_pressed = raw_pressed;
            self.raw_changed_at = now;
        }
        let long = self.pressed_at.is_some_and(|start| {
            let held_until = if raw_pressed {
                now
            } else {
                self.raw_changed_at
            };
            held_until.saturating_sub(start) >= SETUP_HOLD_MS
        });
        if long {
            self.pressed_at = None;
            self.page = Page::Status;
        }
        if self.pressed != raw_pressed && now.saturating_sub(self.raw_changed_at) >= DEBOUNCE_MS {
            self.pressed = raw_pressed;
            if raw_pressed {
                self.pressed_at = Some(self.raw_changed_at);
                self.switch_on_release = self.visible_page(self.raw_changed_at).is_some();
                if !self.switch_on_release {
                    self.page = Page::Status;
                }
                self.awake_until = self.raw_changed_at.saturating_add(DISPLAY_ON_MS);
            } else if self.pressed_at.take().is_some() && self.switch_on_release {
                self.page = match self.page {
                    Page::Status => Page::Errors,
                    Page::Errors => Page::Status,
                };
            }
        }
        long
    }
}

pub type Rates = (u32, u32);

pub struct History {
    rates: [Rates; HISTORY_LEN],
    latest: Rates,
    next: usize,
    last_totals: (u32, u32),
    sampled_at: u64,
}

impl History {
    pub const fn new(now: u64, totals: (u32, u32)) -> Self {
        Self {
            rates: [(0, 0); HISTORY_LEN],
            latest: (0, 0),
            next: 0,
            last_totals: totals,
            sampled_at: now,
        }
    }

    pub const fn due(&self, now: u64) -> bool {
        now / SAMPLE_MS > self.sampled_at / SAMPLE_MS
    }

    /// Stores the rate in SI bits per second, normalizing for scheduler delay.
    /// Returns true when the current value or the order of graph columns changed.
    pub fn sample(&mut self, now: u64, totals: (u32, u32)) -> bool {
        let elapsed = now.saturating_sub(self.sampled_at);
        let rates = (
            bits_per_second(totals.0.wrapping_sub(self.last_totals.0), elapsed),
            bits_per_second(totals.1.wrapping_sub(self.last_totals.1), elapsed),
        );
        let changed = self.rates.iter().any(|sample| *sample != rates);
        if let Some(slot) = self.rates.get_mut(self.next) {
            *slot = rates;
        }
        self.latest = rates;
        self.next = self.next.saturating_add(1) % HISTORY_LEN;
        self.last_totals = totals;
        self.sampled_at = now;
        changed
    }

    pub const fn latest(&self) -> Rates {
        self.latest
    }

    pub fn samples(&self) -> impl Iterator<Item = Rates> + '_ {
        self.rates
            .iter()
            .copied()
            .cycle()
            .skip(self.next)
            .take(HISTORY_LEN)
    }
}

fn bits_per_second(bytes: u32, elapsed_ms: u64) -> u32 {
    u64::from(bytes)
        .saturating_mul(8_000)
        .checked_div(elapsed_ms)
        .map_or(0, |bps| u32::try_from(bps).unwrap_or(u32::MAX))
}
