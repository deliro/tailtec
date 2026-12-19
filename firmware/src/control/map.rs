use core::cell::{Cell, RefCell};

use embassy_time::{Duration, Instant};
use tailtec_core::{
    netmap::{MapError, MapSnapshot, MapUpdate},
    socks5::PORT as SOCKS_PORT,
};

pub const WATCHDOG: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
enum StreamUpdate {
    Current,
    Replacement,
}

#[derive(Clone, Copy)]
struct AuthenticatedClock {
    anchor: (u64, Instant),
    expires: Instant,
}

pub struct LiveMap {
    snapshot: RefCell<MapSnapshot>,
    clock: Cell<Option<AuthenticatedClock>>,
    valid_until: Cell<Option<Instant>>,
    received_initial: Cell<Option<Instant>>,
    received_self: Cell<Option<Instant>>,
    control_key: Cell<Option<[u8; 32]>>,
    revision: Cell<u32>,
    service_peers: Cell<Option<[u8; 32]>>,
    service_generation: Cell<u32>,
}

impl LiveMap {
    pub const fn new() -> Self {
        Self {
            snapshot: RefCell::new(MapSnapshot::new()),
            clock: Cell::new(None),
            valid_until: Cell::new(None),
            received_initial: Cell::new(None),
            received_self: Cell::new(None),
            control_key: Cell::new(None),
            revision: Cell::new(0),
            service_peers: Cell::new(None),
            service_generation: Cell::new(0),
        }
    }

    // Readers must finish synchronously and recheck on each packet.
    pub fn with_snapshot<T>(&self, read: impl FnOnce(&MapSnapshot) -> T) -> Option<T> {
        #[cfg(target_arch = "xtensa")]
        #[cfg(feature = "xiao-forward-profile")]
        let _scope = tailtec_core::wireguard::profile::map_read();
        if !self.is_available() {
            return None;
        }
        let snapshot = self.snapshot.try_borrow().ok()?;
        Some(read(&snapshot))
    }

    pub(super) const fn deadline(&self) -> Option<Instant> {
        self.valid_until.get()
    }

    pub fn is_available(&self) -> bool {
        let now = Instant::now();
        !self.clock_expired(now) && self.deadline().is_some_and(|deadline| now < deadline)
    }

    pub(crate) fn remaining_at(&self, now: Instant) -> Option<Duration> {
        self.valid_until
            .get()
            .and_then(|deadline| deadline.checked_duration_since(now))
    }

    pub fn revision(&self) -> Option<u32> {
        self.is_available().then(|| self.revision.get())
    }

    pub fn service_generation(&self) -> Option<u32> {
        (self.is_available() && self.service_peers.get().is_some())
            .then(|| self.service_generation.get())
    }

    pub fn start(&self) -> Result<(), &'static str> {
        self.valid_until.set(None);
        self.received_initial.set(None);
        self.received_self.set(None);
        self.control_key.set(None);
        self.service_peers.set(None);
        let mut snapshot = self.snapshot.try_borrow_mut().map_err(|_| "map busy")?;
        *snapshot = MapSnapshot::new();
        Ok(())
    }

    pub fn stop(&self, retain: bool) {
        self.clock.set(None);
        self.valid_until.set(None);
        self.received_initial.set(None);
        self.received_self.set(None);
        self.control_key.set(None);
        if !retain && let Ok(mut snapshot) = self.snapshot.try_borrow_mut() {
            snapshot.invalidate();
        }
    }

    pub fn clock_anchor(&self, initial: (u64, Instant)) -> (u64, Instant) {
        self.clock.get().map_or(initial, |clock| clock.anchor)
    }

    pub fn clock<T>(&self, initial: (u64, Instant), project: impl FnOnce(u64, Instant) -> T) -> T {
        let (unix, received) = self.clock_anchor(initial);
        project(unix, received)
    }

    fn clock_expired(&self, now: Instant) -> bool {
        self.clock.get().is_some_and(|clock| now >= clock.expires)
    }

    pub fn refresh_clock(&self, anchor: (u64, Instant), expires: Instant) {
        self.clock.set(Some(AuthenticatedClock { anchor, expires }));
        let Some(deadline) = self.deadline() else {
            return;
        };
        let Ok(map) = self.snapshot.try_borrow() else {
            self.valid_until.set(None);
            return;
        };
        if let Some(expiry) = map.node().and_then(|node| node.key_expiry) {
            // Authentication time may tighten the key cutoff. Only a map update
            // can renew the map watchdog or extend the previous cutoff.
            self.valid_until
                .set(key_deadline(expiry, anchor).map(|key| key.min(deadline)));
        }
        self.refresh_services(&map, anchor, Instant::now());
    }

    fn refresh_services(
        &self,
        snapshot: &MapSnapshot,
        (unix_secs, received): (u64, Instant),
        now: Instant,
    ) {
        let current_unix =
            unix_secs.saturating_add(now.saturating_duration_since(received).as_secs());
        let service_peers = snapshot.owner_tcp_standby_fingerprint(SOCKS_PORT, current_unix);
        if self.service_peers.replace(service_peers) != service_peers {
            self.service_generation
                .set(self.service_generation.get().wrapping_add(1));
        }
    }

    pub fn set_control_key(&self, key: [u8; 32]) {
        self.control_key.set(Some(key));
    }

    pub const fn received_initial(&self) -> Option<Instant> {
        self.received_initial.get()
    }

    pub fn received_self_after(&self, instant: Instant) -> bool {
        self.received_self
            .get()
            .is_some_and(|received| received > instant)
    }

    pub fn control_key(&self) -> Option<[u8; 32]> {
        if !self.is_available() {
            return None;
        }
        self.control_key.get()
    }

    pub fn publish(
        &self,
        update: MapUpdate,
        expected_key: &[u8; 32],
        clock: (u64, Instant),
    ) -> Result<Option<Instant>, &'static str> {
        self.publish_update(update, expected_key, clock, StreamUpdate::Current)
    }

    pub(super) fn replace(
        &self,
        update: MapUpdate,
        expected_key: &[u8; 32],
        clock: (u64, Instant),
    ) -> Result<Option<Instant>, &'static str> {
        self.publish_update(update, expected_key, clock, StreamUpdate::Replacement)
    }

    fn publish_update(
        &self,
        mut update: MapUpdate,
        expected_key: &[u8; 32],
        clock: (u64, Instant),
        source: StreamUpdate,
    ) -> Result<Option<Instant>, &'static str> {
        // A keepalive cannot authorize a new stream against an earlier snapshot.
        if matches!(source, StreamUpdate::Replacement) && update.keep_alive {
            return Ok(None);
        }
        let previous_deadline = self.valid_until.replace(None);
        let mut snapshot = self.snapshot.try_borrow_mut().map_err(|_| "map busy")?;
        if matches!(source, StreamUpdate::Replacement) {
            // A new map request has no session handle. Clear all stream-scoped
            // policy before applying its first full response, including omitted fields.
            update.control_time = update.control_time.max(snapshot.control_time());
            *snapshot = MapSnapshot::new();
        }
        let has_self = !update.keep_alive && update.node.is_some();
        if update
            .node
            .as_ref()
            .is_some_and(|node| &node.key != expected_key)
        {
            return Err("map identity");
        }
        let changed = !update.keep_alive;
        snapshot.apply(update).map_err(map_error)?;
        let Some(node) = snapshot.node() else {
            return Ok(None);
        };
        // Validate the cutoff at commit time as applying a full map takes time.
        let now = Instant::now();
        if self.clock_expired(now) || previous_deadline.is_some_and(|deadline| now >= deadline) {
            return Err("map stale");
        }
        let anchor = self.clock_anchor(clock);
        let expiry = node
            .key_expiry
            .map(|expiry| key_deadline(expiry, anchor).ok_or("time"))
            .transpose()?;
        if node.expired || expiry.is_some_and(|deadline| deadline <= now) {
            return Err("map expired");
        }
        let fresh_until = now.checked_add(WATCHDOG).ok_or("time")?;
        let deadline = expiry.map_or(fresh_until, |expiry| expiry.min(fresh_until));
        if changed {
            self.revision.set(self.revision.get().wrapping_add(1));
        }
        if self.received_initial.get().is_none() {
            self.received_initial.set(Some(now));
        }
        if has_self {
            self.received_self.set(Some(now));
        }
        self.refresh_services(&snapshot, anchor, now);
        self.valid_until.set(Some(deadline));
        Ok(Some(deadline))
    }
}

fn key_deadline(expiry: u64, (unix_secs, received): (u64, Instant)) -> Option<Instant> {
    Duration::try_from_secs(expiry.saturating_sub(unix_secs))
        .and_then(|elapsed| received.checked_add(elapsed))
}

pub const fn map_error(error: MapError) -> &'static str {
    match error {
        MapError::Capacity => "map capacity",
        MapError::Allocation => "memory",
        MapError::Invalid => "map invalid",
        MapError::MissingInitial => "map missing initial",
    }
}

pub fn report_map(snapshot: &MapSnapshot, bytes: usize, initial: bool) {
    let Some(summary) = snapshot.summary() else {
        return;
    };
    if initial && let Some(node) = snapshot.node() {
        for prefix in node.addresses.as_slice() {
            esp_println::println!("TAILTEC MAP ADDRESS {}/{}", prefix.address(), prefix.bits());
        }
    }
    esp_println::println!(
        "TAILTEC MAP {} bytes={} peers={} derp_regions={} rules={}",
        if initial { "SNAPSHOT" } else { "UPDATE" },
        bytes,
        summary.peers,
        summary.derp_regions,
        summary.rules
    );
}
