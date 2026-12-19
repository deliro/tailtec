//! On-demand memory measurements for autonomy trials on XIAO ESP32-S3.

use core::{
    ptr::{with_exposed_provenance, with_exposed_provenance_mut},
    sync::atomic::{AtomicUsize, Ordering},
};

use embassy_time::Instant;
use esp_alloc::MemoryCapability;
use esp_hal::xtensa_lx::{get_stack_pointer, interrupt};

const PAINT: u32 = 0xA65C_EB17;
const WORD: usize = size_of::<u32>();
// Leave space below the current window for Xtensa register spills. Both loops
// use the architectural SP after their function prologue.
const SPILL_MARGIN: usize = 128;
static PAINT_END: AtomicUsize = AtomicUsize::new(0);
static UNTOUCHED_END: AtomicUsize = AtomicUsize::new(0);

#[allow(
    unsafe_code,
    reason = "Bounds come from the ESP-HAL CPU0 stack linker script."
)]
fn stack_bounds() -> (usize, usize, usize) {
    unsafe extern "C" {
        static _stack_start_cpu0: u32;
        static _stack_end_cpu0: u32;
        static __stack_chk_guard: u32;
    }
    let top = (&raw const _stack_start_cpu0).expose_provenance();
    let bottom = (&raw const _stack_end_cpu0).expose_provenance();
    let guard = (&raw const __stack_chk_guard).expose_provenance();
    (bottom, guard.saturating_add(WORD), top)
}

/// Paint only the unused portion before HAL and RTOS startup on CPU0.
#[inline(never)]
#[allow(
    unsafe_code,
    reason = "The reserved unused stack has no Rust reference."
)]
pub fn initialize_stack() {
    interrupt::free(|| {
        let (bottom, start, top) = stack_bounds();
        let sp = get_stack_pointer().addr();
        let end = sp.saturating_sub(SPILL_MARGIN);
        if bottom >= start || start >= end || sp > top {
            return;
        }
        let mut address = start;
        while address < end {
            // SAFETY: Linker bounds and live SP restrict writes to the aligned,
            // inactive CPU0 stack, above the guard and below the spill margin.
            // Local interrupts are masked, and CPU1 never uses this stack.
            unsafe { with_exposed_provenance_mut::<u32>(address).write_volatile(PAINT) };
            address = address.saturating_add(WORD);
        }
        UNTOUCHED_END.store(end, Ordering::Relaxed);
        PAINT_END.store(end, Ordering::Relaxed);
    });
}

#[inline(never)]
#[allow(
    unsafe_code,
    reason = "Inspect only previously painted, inactive CPU0 stack words."
)]
fn stack_watermark() -> (usize, usize) {
    let (bottom, start, top) = stack_bounds();
    let sp = get_stack_pointer().addr();
    let painted_end = PAINT_END.load(Ordering::Relaxed);
    if !(bottom..=top).contains(&sp) || painted_end <= start {
        return (0, 0);
    }
    let end = UNTOUCHED_END
        .load(Ordering::Relaxed)
        .min(sp.saturating_sub(SPILL_MARGIN));
    let mut address = start;
    while address < end {
        // SAFETY: Only read a painted word below the current spill area. The
        // only other users are on CPU0. If an interrupt preempts the scan, it
        // releases any frames it adds before the next read takes place.
        if unsafe { with_exposed_provenance::<u32>(address).read_volatile() } != PAINT {
            break;
        }
        address = address.saturating_add(WORD);
    }
    // The current SP can also limit how far we can safely inspect. Keep
    // the smallest confirmed prefix over the boot.
    UNTOUCHED_END.store(address, Ordering::Relaxed);
    (
        painted_end.saturating_sub(start),
        address.saturating_sub(start),
    )
}

/// Sample the hardware counters as one group before serial formatting.
#[cfg(feature = "xiao-cache-profile")]
#[inline(never)]
fn report_cache() {
    let cache = esp_hal::peripherals::EXTMEM::regs();
    let control = cache.icache_ctrl().read();
    let ibus_accesses = cache.ibus_acs_cnt().read().bits();
    let ibus_misses = cache.ibus_acs_miss_cnt().read().bits();
    let dbus_accesses = cache.dbus_acs_cnt().read().bits();
    let dbus_flash_misses = cache.dbus_acs_flash_miss_cnt().read().bits();
    let dbus_psram_misses = cache.dbus_acs_spiram_miss_cnt().read().bits();
    let uptime_us = Instant::now().as_micros();
    esp_println::println!(
        "TAILTEC CACHE us={} i_enabled={} i_kib={} i_ways={} i_line_bytes={} ibus_access={} ibus_miss={} dbus_access={} dbus_flash_miss={} dbus_psram_miss={}",
        uptime_us,
        control.icache_enable().bit(),
        if control.icache_size_mode().bit() {
            32
        } else {
            16
        },
        if control.icache_way_mode().bit() {
            8
        } else {
            4
        },
        if control.icache_blocksize_mode().bit() {
            32
        } else {
            16
        },
        ibus_accesses,
        ibus_misses,
        dbus_accesses,
        dbus_flash_misses,
        dbus_psram_misses,
    );
}

/// Handle USB `L` without interrupting the Wi-Fi supervisor's current state.
#[inline(never)]
pub fn report_usb() {
    static LAST_SECOND: AtomicUsize = AtomicUsize::new(0);
    // Put the first interval at 1 so the sentinel also works before the first second.
    let second = usize::try_from(Instant::now().as_secs().saturating_add(1)).unwrap_or(usize::MAX);
    if LAST_SECOND.swap(second, Ordering::Relaxed) == second {
        return;
    }
    #[cfg(feature = "xiao-cache-profile")]
    report_cache();
    let memory = snapshot();
    esp_println::println!(
        "TAILTEC MEMORY TRIAL cpu0_stack_untouched={} cpu0_stack_painted={} internal_heap_free={} internal_block_upper_bound={}",
        memory.stack_untouched,
        memory.stack_painted,
        memory.internal_heap_free,
        memory.internal_block_upper_bound,
    );
    #[cfg(feature = "xiao-psram-adaptive")]
    crate::psram_windows::adaptive::report();
}

/// Byte counts sampled together on CPU0. The allocator exposes free bytes per
/// region, so the largest region's free space bounds any one allocation.
pub struct Snapshot {
    pub stack_untouched: usize,
    pub stack_painted: usize,
    pub internal_heap_free: usize,
    pub internal_block_upper_bound: usize,
}

#[inline(never)]
pub fn snapshot() -> Snapshot {
    let (painted, untouched) = stack_watermark();
    let heap = esp_alloc::HEAP.stats();
    let mut internal_free = 0usize;
    let mut largest_region_free = 0usize;
    for region in heap.region_stats.iter().flatten() {
        if region.capabilities.contains(MemoryCapability::Internal) {
            internal_free = internal_free.saturating_add(region.free);
            largest_region_free = largest_region_free.max(region.free);
        }
    }
    Snapshot {
        stack_untouched: untouched,
        stack_painted: painted,
        internal_heap_free: internal_free,
        internal_block_upper_bound: largest_region_free,
    }
}
