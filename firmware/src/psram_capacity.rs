//! Scoped storage for the additional XIAO listeners and socket tables.

use core::{
    cell::RefCell,
    future::Future,
    mem::MaybeUninit,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

use embassy_net::StackResources;
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};

use crate::network_status::SOCKS_CAPACITY;

pub const CAPACITY: usize = if cfg!(feature = "xiao-psram-adaptive-cap64") {
    64
} else if cfg!(feature = "xiao-psram-cap48") {
    48
} else {
    32
};
pub const EXTRA_LANES: usize = CAPACITY - SOCKS_CAPACITY as usize;
pub type StationResources = StackResources<{ 6 + CAPACITY }>;
pub type OverlayResources = StackResources<{ 1 + CAPACITY + crate::tunnel_bench::ADMIN_SOCKETS }>;

pub const LANE_BYTES: usize = 4096;
const ALIGNMENT: usize = 16;
const ALIGNMENT_BYTES: usize = ALIGNMENT - 1;
const STATION_BYTES: usize = size_of::<StationResources>().next_multiple_of(ALIGNMENT);
const OVERLAY_BYTES: usize = size_of::<OverlayResources>().next_multiple_of(ALIGNMENT);
const LANES_BYTES: usize = LANE_BYTES * EXTRA_LANES;
const CLOCK_BYTES: usize = 8 * 1024;
pub const BYTES: usize =
    STATION_BYTES + OVERLAY_BYTES + LANES_BYTES + CLOCK_BYTES + ALIGNMENT_BYTES;

static AVAILABLE: AtomicBool = AtomicBool::new(false);
pub static STATION: Slot = Slot::new();
pub static OVERLAY: Slot = Slot::new();
pub static LANES: Slot = Slot::new();
pub static CLOCK: Slot = Slot::new();

#[allow(
    unsafe_code,
    reason = "The verified external storage becomes uninitialized typed scratch memory."
)]
pub fn initialize(arena: &'static mut [u8]) -> Option<()> {
    let alignment = arena.as_ptr().align_offset(ALIGNMENT);
    let arena = arena.get_mut(alignment..)?;
    let (station, arena) = arena.split_at_mut_checked(STATION_BYTES)?;
    let (overlay, arena) = arena.split_at_mut_checked(OVERLAY_BYTES)?;
    let (lanes, arena) = arena.split_at_mut_checked(LANES_BYTES)?;
    let clock = arena.get_mut(..CLOCK_BYTES)?;
    for (slot, bytes) in [
        (&STATION, station),
        (&OVERLAY, overlay),
        (&LANES, lanes),
        (&CLOCK, clock),
    ] {
        // SAFETY: MaybeUninit<u8> accepts every byte. No normal byte slice
        // remains, so writes of typed values may leave padding uninitialized.
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast(), bytes.len()) };
        slot.0.lock(|pool| *pool.borrow_mut() = Some(bytes));
    }
    esp_println::println!(
        "TAILTEC PSRAM CAPACITY station={} overlay={} extra_lanes={} lane_slot={} bytes={}",
        STATION_BYTES,
        OVERLAY_BYTES,
        EXTRA_LANES,
        LANE_BYTES,
        BYTES
    );
    #[cfg(feature = "xiao-psram-adaptive")]
    esp_println::println!(
        "TAILTEC PSRAM CAPACITY LAYOUT lane_bytes={} align_used={} align_reserved={}",
        LANES_BYTES,
        alignment,
        ALIGNMENT_BYTES
    );
    AVAILABLE.store(true, Relaxed);
    Some(())
}

pub fn available() -> bool {
    AVAILABLE.load(Relaxed)
}

pub fn fallback(reason: &str) -> ! {
    esp_println::println!("TAILTEC PSRAM CAPACITY fallback={}", reason);
    // PSRAM initialization is skipped on the next, software-reset boot.
    esp_hal::system::software_reset();
}

type Storage = Option<&'static mut [MaybeUninit<u8>]>;
pub struct Slot(Mutex<CriticalSectionRawMutex, RefCell<Storage>>);

impl Slot {
    const fn new() -> Self {
        Self(Mutex::new(RefCell::new(None)))
    }

    pub fn lease(&'static self) -> Option<Lease> {
        if !available() {
            return None;
        }
        let storage = self
            .0
            .lock(|pool| pool.borrow_mut().take())
            .unwrap_or_else(|| fallback("storage unavailable"));
        Some(Lease {
            slot: self,
            storage,
        })
    }
}

pub struct Lease {
    slot: &'static Slot,
    storage: &'static mut [MaybeUninit<u8>],
}

impl Lease {
    pub const fn storage(&mut self) -> &mut [MaybeUninit<u8>] {
        self.storage
    }

    #[allow(
        unsafe_code,
        reason = "The async driver owns both the slot and the placement guard."
    )]
    pub async fn run<F: Future>(mut self, create: impl FnOnce() -> F) -> Option<F::Output> {
        let mut placed = place_future(self.storage(), create)?;
        // SAFETY: The guard drops the future in place before the owned lease
        // can return the storage. Forgetting the driver also keeps the lease
        // from returning that storage.
        Some(unsafe { placed.pin() }.await)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let bytes = core::mem::take(&mut self.storage);
        self.slot.0.lock(|pool| *pool.borrow_mut() = Some(bytes));
    }
}

pub struct Placed<'a, T>(&'a mut T);

pub fn place<T>(bytes: &mut [MaybeUninit<u8>], value: T) -> Option<Placed<'_, T>> {
    Some(Placed(typed_slot(bytes)?.write(value)))
}

impl<'a, const SOCK: usize> Placed<'a, StackResources<SOCK>> {
    pub fn stack(bytes: &'a mut [MaybeUninit<u8>]) -> Option<Self> {
        Some(Self(StackResources::init_in(typed_slot(bytes)?)))
    }
}

#[allow(
    unsafe_code,
    reason = "Checked alignment and bounds permit a typed borrow of external storage."
)]
fn typed_slot<T>(bytes: &mut [MaybeUninit<u8>]) -> Option<&mut MaybeUninit<T>> {
    // SAFETY: MaybeUninit imposes no validity requirement on the bytes.
    // The aligned middle is the only part accessed through the new type.
    let (_, values, _) = unsafe { bytes.align_to_mut::<MaybeUninit<T>>() };
    values.first_mut()
}

impl<T: Unpin> Placed<'_, T> {
    pub const fn get_mut(&mut self) -> &mut T {
        self.0
    }
}

impl<T> Placed<'_, T> {
    #[allow(
        unsafe_code,
        reason = "The value remains at its external RAM address until drop."
    )]
    /// The caller must retain and drop this guard before releasing the slot.
    pub const unsafe fn pin(&mut self) -> Pin<&mut T> {
        // SAFETY: Placed never moves the value, get_mut requires Unpin, and
        // the caller retains this guard until the value is dropped in place.
        unsafe { Pin::new_unchecked(self.0) }
    }
}

// Construct the state directly in the slot without storing it in the driver.
#[inline(never)]
fn place_future<F: Future>(
    bytes: &mut [MaybeUninit<u8>],
    create: impl FnOnce() -> F,
) -> Option<Placed<'_, F>> {
    place(bytes, create())
}

impl<T> Drop for Placed<'_, T> {
    #[allow(
        unsafe_code,
        reason = "The initialized value has one owner and drops in place."
    )]
    fn drop(&mut self) {
        // SAFETY: place initialized this unique borrow and the guard drops once.
        unsafe { core::ptr::drop_in_place(self.0) };
    }
}
