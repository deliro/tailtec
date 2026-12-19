//! Synchronous CPU0 scopes for the XIAO forwarding diagnostic.
use core::{
    marker::PhantomData,
    sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed},
};
use wireguard_sans_io::ChaChaImpl;
use xtensa_lx::timer::get_cycle_count;

// All scopes execute on the same local executor and end before it yields.
// Only outermost map reads inside the profiled tunnel contribute.
const OUTSIDE: u8 = 0;
const TUNNEL: u8 = 1;
const MAP: u8 = 2;
static LOCATION: AtomicU8 = AtomicU8::new(OUTSIDE);
static MAP_CYCLES: Counter = Counter::new();
pub(super) static ENCODE: Counter = Counter::new();
pub(super) static DECODE: Counter = Counter::new();
pub(super) static CONTROL: Counter = Counter::new();
static CHACHA: Counter = Counter::new();

pub(super) struct Counter(AtomicU32);

impl Counter {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    pub(super) fn enter(&'static self) -> Option<Elapsed> {
        (LOCATION.load(Relaxed) == MAP).then(|| Elapsed(self, get_cycle_count()))
    }
}

pub(super) struct Elapsed(&'static Counter, u32);

impl Drop for Elapsed {
    fn drop(&mut self) {
        self.0
            .0
            .fetch_add(get_cycle_count().wrapping_sub(self.1), Relaxed);
    }
}

struct Location(u8);
impl Drop for Location {
    fn drop(&mut self) {
        LOCATION.store(self.0, Relaxed);
    }
}

/// Keep this guard for exactly one synchronous poll of the tunnel future.
#[must_use]
pub fn tunnel_poll() -> impl Drop {
    Location(LOCATION.swap(TUNNEL, Relaxed))
}

/// The map interval includes protocol calls made in its closure.
#[must_use]
pub fn map_read() -> impl Sized {
    if LOCATION.load(Relaxed) != TUNNEL {
        return None;
    }
    LOCATION.store(MAP, Relaxed);
    Some((MAP_CYCLES.enter(), Location(TUNNEL)))
}

pub(super) struct Profiled<B>(PhantomData<B>);
impl<B: ChaChaImpl> ChaChaImpl for Profiled<B> {
    fn apply_keystream(key: &[u8; 32], nonce: &[u8; 12], counter: u32, buf: &mut [u8]) {
        let _scope = CHACHA.enter();
        B::apply_keystream(key, nonce, counter, buf);
    }

    fn name() -> &'static str {
        B::name()
    }
}

pub struct Cycles {
    pub map: u32,
    pub encode: u32,
    pub decode: u32,
    pub control: u32,
    pub chacha: u32,
}

#[must_use]
pub fn cycles() -> Cycles {
    Cycles {
        map: MAP_CYCLES.0.load(Relaxed),
        encode: ENCODE.0.load(Relaxed),
        decode: DECODE.0.load(Relaxed),
        control: CONTROL.0.load(Relaxed),
        chacha: CHACHA.0.load(Relaxed),
    }
}
