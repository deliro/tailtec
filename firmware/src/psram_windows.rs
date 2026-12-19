use core::{cell::RefCell, mem, slice};

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use esp_hal::{
    efuse::{PSRAM_CAP, PSRAM_CAP_3, PSRAM_VENDOR, read_field_le},
    peripherals::{EXTMEM, MMU_TABLE, PSRAM},
    psram::{FlashFreq, Psram, PsramConfig, PsramMode, PsramSize, SpiRamFreq},
};
use esp_storage::FlashStorage;
use heapless::Vec;
use zeroize::Zeroize;

use crate::{control::direct::BURST_BUFFER_BYTES, socks5::OverlayWindow};

#[cfg(feature = "xiao-psram-adaptive")]
pub mod adaptive;
#[cfg(feature = "xiao-psram-80")]
mod timing;
#[cfg(feature = "xiao-psram-xip")]
mod xip;

const FULL_TEST: bool = cfg!(feature = "xiao-psram-full-test");
const ADAPTIVE: bool = cfg!(feature = "xiao-psram-adaptive");
const PSRAM_BYTES: usize = 8 * 1024 * 1024;
const RESERVE_BYTES: usize = 1024 * 1024;
// The Wi-Fi burst clamp advertises about 23 KiB on LAN. Keep RX below the
// scaling threshold and increase the send ring, where there is no local clamp.
const OUTER_RX_BYTES: usize = if ADAPTIVE { 24 * 1024 } else { 32 * 1024 };
const OVERLAY_TX_BYTES: usize = if ADAPTIVE {
    8 * 1024
} else if FULL_TEST {
    64 * 1024
} else {
    32 * 1024
};
const OVERLAY_RX_BYTES: usize = if FULL_TEST { 16 * 1024 } else { 0 };
const OUTER_TX_BYTES: usize = if ADAPTIVE { 8 * 1024 } else { OVERLAY_RX_BYTES };
const LANE_BYTES: usize = OUTER_RX_BYTES + OVERLAY_TX_BYTES + OVERLAY_RX_BYTES + OUTER_TX_BYTES;
#[cfg(not(feature = "xiao-psram-cap32"))]
const LANES: usize = crate::network_status::SOCKS_CAPACITY as usize;
#[cfg(feature = "xiao-psram-cap32")]
const LANES: usize = crate::psram_capacity::CAPACITY;
#[cfg(not(feature = "xiao-psram-cap32"))]
const CAPACITY_BYTES: usize = 0;
#[cfg(feature = "xiao-psram-cap32")]
const CAPACITY_BYTES: usize = crate::psram_capacity::BYTES;
#[cfg(not(feature = "xiao-psram-adaptive"))]
const BANK_BYTES: usize = 0;
#[cfg(feature = "xiao-psram-adaptive")]
const BANK_BYTES: usize = adaptive::BYTES;
const SOCKS_BYTES: usize = LANES * LANE_BYTES;
const DIRECT_ROUTE_BYTES: usize = crate::control::ROUTE_BUFFER_BYTES;
const USED_BYTES: usize =
    SOCKS_BYTES + BANK_BYTES + BURST_BUFFER_BYTES + DIRECT_ROUTE_BYTES + CAPACITY_BYTES;
const MMU_PAGE_BYTES: usize = 64 * 1024;
const ARENA_BYTES: usize = if FULL_TEST {
    PSRAM_BYTES
} else {
    USED_BYTES.next_multiple_of(MMU_PAGE_BYTES)
};
const MMU_ENTRIES: usize = 512;
const ROM_PAGE: usize = MMU_ENTRIES - 1;
const ARENA_PAGES: usize = ARENA_BYTES / MMU_PAGE_BYTES;
const ARENA_FIRST_PAGE: usize = ROM_PAGE - ARENA_PAGES;
const FLASH_PAGES: usize = crate::flash_layout::FLASH_END as usize / MMU_PAGE_BYTES;
const DROM_START: usize = 0x3c00_0000;

#[allow(
    clippy::disallowed_macros,
    reason = "The checks run at compile time, before any firmware can be built."
)]
const _: () = {
    assert!(USED_BYTES <= ARENA_BYTES);
    assert!(ARENA_BYTES <= PSRAM_BYTES);
    assert!(
        !(ADAPTIVE || cfg!(feature = "xiao-psram-cap48"))
            || USED_BYTES <= PSRAM_BYTES - RESERVE_BYTES
    );
    assert!(ARENA_BYTES.is_multiple_of(MMU_PAGE_BYTES));
    assert!(ARENA_FIRST_PAGE >= FLASH_PAGES);
    assert!(OUTER_RX_BYTES < u16::MAX as usize);
    assert!(OVERLAY_RX_BYTES < u16::MAX as usize);
};

#[cfg(not(feature = "xiao-psram-adaptive"))]
struct Windows {
    outer_rx: &'static mut [u8],
    overlay_tx: &'static mut [u8],
    #[cfg(feature = "xiao-psram-full-test")]
    overlay_rx: &'static mut [u8],
    #[cfg(feature = "xiao-psram-full-test")]
    outer_tx: &'static mut [u8],
}

#[cfg(not(feature = "xiao-psram-adaptive"))]
impl Windows {
    const fn new(bytes: &'static mut [u8; LANE_BYTES]) -> Self {
        let (outer_rx, tail) = bytes.split_at_mut(OUTER_RX_BYTES);
        let (overlay_tx, upload) = tail.split_at_mut(OVERLAY_TX_BYTES);
        #[cfg(not(feature = "xiao-psram-full-test"))]
        let _ = upload;
        #[cfg(feature = "xiao-psram-full-test")]
        let (overlay_rx, outer_tx) = upload.split_at_mut(OVERLAY_RX_BYTES);
        Self {
            outer_rx,
            overlay_tx,
            #[cfg(feature = "xiao-psram-full-test")]
            overlay_rx,
            #[cfg(feature = "xiao-psram-full-test")]
            outer_tx,
        }
    }

    fn take_zeroized(&mut self) -> Self {
        let windows = Self {
            outer_rx: mem::take(&mut self.outer_rx),
            overlay_tx: mem::take(&mut self.overlay_tx),
            #[cfg(feature = "xiao-psram-full-test")]
            overlay_rx: mem::take(&mut self.overlay_rx),
            #[cfg(feature = "xiao-psram-full-test")]
            outer_tx: mem::take(&mut self.outer_tx),
        };
        windows.outer_rx.zeroize();
        windows.overlay_tx.zeroize();
        #[cfg(feature = "xiao-psram-full-test")]
        {
            windows.overlay_rx.zeroize();
            windows.outer_tx.zeroize();
        }
        windows
    }
}

#[cfg(feature = "xiao-psram-adaptive")]
struct Windows {
    bytes: &'static mut [u8],
}

#[cfg(feature = "xiao-psram-adaptive")]
impl Windows {
    const fn new(bytes: &'static mut [u8; LANE_BYTES]) -> Self {
        Self { bytes }
    }

    const fn window(&mut self) -> OverlayWindow<'_> {
        let (outer_rx, tail) = self.bytes.split_at_mut(OUTER_RX_BYTES);
        let (overlay_tx, tail) = tail.split_at_mut(OVERLAY_TX_BYTES);
        let (overlay_rx, outer_tx) = tail.split_at_mut(OVERLAY_RX_BYTES);
        OverlayWindow::Duplex {
            outer_rx,
            overlay_tx,
            overlay_rx,
            outer_tx,
        }
    }

    fn take_zeroized(&mut self) -> Self {
        let bytes = mem::take(&mut self.bytes);
        bytes.zeroize();
        Self { bytes }
    }
}

static STANDBY: Mutex<CriticalSectionRawMutex, RefCell<Option<&'static mut [u8]>>> =
    Mutex::new(RefCell::new(None));
mod direct_route;

static DIRECT_ROUTE: direct_route::Window<'static> = direct_route::Window::new();
static FREE: Mutex<CriticalSectionRawMutex, RefCell<Vec<Windows, LANES>>> =
    Mutex::new(RefCell::new(Vec::new()));

pub fn initialize(
    boot: crate::reboot::Boot,
    psram: PSRAM<'static>,
    flash: &mut FlashStorage<'_>,
    flash_optimized: bool,
    #[cfg(feature = "xiao-flash-dio80")] flash_candidate: (
        Option<u32>,
        crate::flash_timing::dio80::ReadMode,
    ),
) {
    if !boot.permits_performance() || !flash_optimized || !has_embedded_octal_psram() {
        esp_println::println!("TAILTEC PSRAM WINDOWS SRAM boot or hardware");
        return;
    }

    let first_page = match first_psram_page() {
        Some(page) => page,
        None if critical_section::with(|_| reserve_rom_aliases()) => ARENA_FIRST_PAGE,
        None => {
            esp_println::println!("TAILTEC PSRAM WINDOWS SRAM MMU space");
            report_mmu_layout();
            return;
        }
    };

    esp_println::println!(
        "TAILTEC PSRAM INIT octal 40 MHz MMU first={} pages={}",
        first_page,
        ARENA_PAGES
    );
    let psram = Psram::new(
        psram,
        PsramConfig {
            mode: PsramMode::OctalSpi,
            // Bound the mapping to the area covered by the memory test.
            size: PsramSize::Size(ARENA_BYTES),
            flash_frequency: FlashFreq::FlashFreq40m,
            ram_frequency: SpiRamFreq::Freq40m,
            ..PsramConfig::default()
        },
    );

    // HAL changes shared flash-bus settings during PSRAM probing, including
    // on failure. Restart once without PSRAM if the known flash path changed.
    if !crate::flash_timing::verify_dio40(flash) {
        reboot_without_psram("flash validation");
    }

    let (ptr, size) = psram.raw_parts();
    let expected_start = DROM_START.saturating_add(first_page.saturating_mul(MMU_PAGE_BYTES));
    if size != ARENA_BYTES || ptr.addr() != expected_start {
        reboot_without_psram("detection");
    }
    if !has_arena_mapping(first_page) {
        reboot_without_psram("MMU mapping");
    }
    #[cfg(feature = "xiao-psram-full-test")]
    let started = esp_hal::time::Instant::now();
    #[cfg(feature = "xiao-psram-80")]
    let calibration = timing::enable(ptr);
    #[cfg(feature = "xiao-flash-dio80")]
    crate::flash_timing::dio80::try_enable(flash_candidate.0, flash_candidate.1);
    let verified = test_arena(ptr);
    #[cfg(feature = "xiao-psram-80")]
    let mut verified = verified;
    #[cfg(feature = "xiao-psram-80")]
    if verified.is_none()
        && let Some(tuned) = calibration
    {
        tuned.rollback();
        esp_println::println!("TAILTEC PSRAM 80 full test failed, reverted to 40 MHz");
        verified = test_arena(ptr);
    }
    let Some(arena) = verified else {
        reboot_without_psram("memory test");
    };

    #[cfg(feature = "xiao-psram-full-test")]
    esp_println::println!(
        "TAILTEC PSRAM FULL TEST bytes={} reserved={} elapsed_ms={}",
        ARENA_BYTES,
        ARENA_BYTES.saturating_sub(USED_BYTES),
        started.elapsed().as_millis()
    );
    #[cfg(feature = "xiao-psram-xip")]
    let arena = xip::relocate(arena);
    install_arena(arena);
}

fn install_arena(arena: &'static mut [u8]) {
    let (windows, spare) = arena.split_at_mut(SOCKS_BYTES);
    #[cfg(feature = "xiao-psram-adaptive")]
    let Some((bank, spare)) = spare.split_first_chunk_mut::<BANK_BYTES>() else {
        reboot_without_psram("TX bank buffer size");
    };
    let Some((standby, capacity)) = spare.split_at_mut_checked(BURST_BUFFER_BYTES) else {
        reboot_without_psram("standby buffer size");
    };
    let Some((direct_route, capacity)) = capacity.split_at_mut_checked(DIRECT_ROUTE_BYTES) else {
        reboot_without_psram("direct route buffer size");
    };
    #[cfg(feature = "xiao-psram-cap32")]
    if crate::psram_capacity::initialize(capacity).is_none() {
        reboot_without_psram("capacity buffer size");
    }
    #[cfg(not(feature = "xiao-psram-cap32"))]
    let _ = capacity;
    STANDBY.lock(|slot| {
        *slot.borrow_mut() = Some(standby);
    });
    if DIRECT_ROUTE.install(direct_route).is_none() {
        reboot_without_psram("direct route already installed");
    }
    FREE.lock(|pool| {
        let mut pool = pool.borrow_mut();
        let (lanes, _) = windows.as_chunks_mut::<LANE_BYTES>();
        for lane in lanes {
            let _ = pool.push(Windows::new(lane));
        }
    });
    #[cfg(feature = "xiao-psram-adaptive")]
    {
        if adaptive::initialize(bank).is_none() {
            reboot_without_psram("TX bank already initialized");
        }
        esp_println::println!(
            "TAILTEC PSRAM ADAPTIVE LAYOUT lane_bytes={} guaranteed={} bank={} standby={} capacity={} remaining={}",
            LANE_BYTES,
            SOCKS_BYTES,
            BANK_BYTES,
            BURST_BUFFER_BYTES,
            CAPACITY_BYTES,
            PSRAM_BYTES.saturating_sub(USED_BYTES)
        );
        adaptive::report();
    }
    esp_println::println!(
        "TAILTEC PSRAM WINDOWS slots={} outer_rx={} overlay_tx={} bytes={}",
        LANES,
        OUTER_RX_BYTES,
        OVERLAY_TX_BYTES,
        SOCKS_BYTES
    );
    #[cfg(feature = "xiao-psram-full-test")]
    esp_println::println!(
        "TAILTEC PSRAM UPLOAD slots={} overlay_rx={} outer_tx={}",
        LANES,
        OVERLAY_RX_BYTES,
        OUTER_TX_BYTES
    );
    esp_println::println!("TAILTEC PSRAM STANDBY bytes={}", BURST_BUFFER_BYTES);
}

fn reboot_without_psram(reason: &str) -> ! {
    esp_println::println!("TAILTEC PSRAM WINDOWS SRAM {}", reason);
    esp_hal::system::software_reset()
}

fn has_embedded_octal_psram() -> bool {
    // The ESP32-S3 package eFuses encode 8 MiB as capacity 1 and AP_3v3
    // as vendor 1. Restrict the experimental hardware setup to that package.
    read_field_le::<u8>(PSRAM_CAP) == 1
        && read_field_le::<u8>(PSRAM_CAP_3) == 0
        && read_field_le::<u8>(PSRAM_VENDOR) == 1
}

fn first_psram_page() -> Option<usize> {
    // Both buses share the 512-entry MMU. HAL 1.2.2 places PSRAM after
    // the last valid mapping, ignoring the final ROM entry.
    let first = MMU_TABLE::regs()
        .entry_iter()
        .enumerate()
        .take(ROM_PAGE)
        .filter(|(_, entry)| !entry.read().invalid().bit())
        .map(|(index, _)| index.saturating_add(1))
        .last()?;
    (first.saturating_add(ARENA_PAGES) <= ROM_PAGE).then_some(first)
}

fn reserve_rom_aliases() -> bool {
    // The XIAO ROM direct-boot layout observed on hardware maps all entries
    // to flash, with the physical page equal to the virtual page index.
    // The linker bounds the entire image to the first 4 MiB. The validated
    // physical flash ends at FLASH_END. These high aliases are outside both.
    let entries = MMU_TABLE::regs().entry_iter();
    if entries.count() != MMU_ENTRIES
        || ARENA_FIRST_PAGE < FLASH_PAGES
        || !MMU_TABLE::regs()
            .entry_iter()
            .zip(0_u32..)
            .all(|(entry, physical_page)| entry.read().bits() == physical_page)
    {
        return false;
    }

    invalidate_rom_aliases();
    if first_psram_page() != Some(ARENA_FIRST_PAGE) {
        reboot_without_psram("MMU reservation");
    }
    true
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "The XIAO ROM aliases are unused and changed while the caches are stopped."
)]
fn invalidate_rom_aliases() {
    unsafe extern "C" {
        fn rom_Cache_Suspend_ICache() -> u32;
        fn rom_Cache_Suspend_DCache() -> u32;
        fn Cache_Resume_ICache(autoload: u32);
        fn Cache_Resume_DCache(autoload: u32);
        fn Cache_Invalidate_DCache_All();
    }
    let cache = EXTMEM::regs();
    loop {
        let state = cache.cache_state().read();
        if state.icache_state().bits() == 1 && state.dcache_state().bits() == 1 {
            break;
        }
    }
    let entries = MMU_TABLE::regs()
        .entry_iter()
        .skip(ARENA_FIRST_PAGE)
        .take(ARENA_PAGES);
    // SAFETY: CPU1 is stopped, interrupts are masked, and the caller verified
    // the complete ROM mapping. The range excludes the ROM's final slot.
    // The suspended interval uses only ROM, IRAM, registers and internal SRAM.
    unsafe {
        let i_auto = rom_Cache_Suspend_ICache();
        let d_auto = rom_Cache_Suspend_DCache();
        for entry in entries {
            entry.write(|w| w.invalid().set_bit());
        }
        Cache_Resume_DCache(d_auto);
        Cache_Invalidate_DCache_All();
        Cache_Resume_ICache(i_auto);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mapping {
    Invalid,
    Flash,
    Psram,
}

fn report_mmu_layout() {
    let entries = MMU_TABLE::regs().entry_iter();
    let mut range = None;
    let mut end = 0;
    for (index, entry) in entries.enumerate() {
        let entry = entry.read();
        let mapping = if entry.invalid().bit() {
            Mapping::Invalid
        } else if entry.access_spiram().bit() {
            Mapping::Psram
        } else {
            Mapping::Flash
        };
        if let Some((kind, start, first, last)) = range
            && kind != mapping
        {
            report_mmu_range(kind, start, index, first, last);
            range = None;
        }
        let bits = entry.bits();
        let (_, start, first, _) = range.unwrap_or((mapping, index, bits, bits));
        range = Some((mapping, start, first, bits));
        end = index.saturating_add(1);
    }
    if let Some((kind, start, first, last)) = range {
        report_mmu_range(kind, start, end, first, last);
    }
}

fn report_mmu_range(kind: Mapping, start: usize, end: usize, first: u32, last: u32) {
    let kind = match kind {
        Mapping::Invalid => "invalid",
        Mapping::Flash => "flash",
        Mapping::Psram => "psram",
    };
    esp_println::println!(
        "TAILTEC PSRAM MMU {} pages={}..{} raw_first=0x{:08x} raw_last=0x{:08x}",
        kind,
        start,
        end,
        first,
        last
    );
}

fn has_arena_mapping(first_page: usize) -> bool {
    MMU_TABLE::regs()
        .entry_iter()
        .skip(first_page)
        .take(ARENA_PAGES)
        .zip(0_u16..)
        .all(|(entry, physical_page)| {
            let entry = entry.read();
            !entry.invalid().bit()
                && entry.access_spiram().bit()
                && entry.paddr().bits() == physical_page
        })
}

#[allow(
    unsafe_code,
    reason = "The validated PSRAM mapping supplies uniquely owned TCP memory."
)]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "The address starts on an MMU page and word alignment is checked below."
)]
fn test_arena(ptr: *mut u8) -> Option<&'static mut [u8]> {
    const WORDS: usize = ARENA_BYTES / size_of::<u32>();
    const ADDRESS_MASK: u32 = 0x6ab5_a54d;
    let words = ptr.cast::<u32>();
    if !words.is_aligned() {
        return None;
    }
    let patterns = if FULL_TEST {
        &[ADDRESS_MASK, !ADDRESS_MASK][..]
    } else {
        &[ADDRESS_MASK]
    };
    for &mask in patterns {
        let indices = 0..WORDS;
        for (index, value) in indices.clone().zip(0_u32..) {
            // SAFETY: Initialization validates aligned, distinct MMU pages.
            // This is the only access to the unused arena before publication.
            unsafe { words.add(index).write_volatile(value ^ mask) };
        }
        for (index, value) in indices.zip(0_u32..) {
            // SAFETY: The first pass initialized this in-bounds word. Reading
            // the full arena exceeds the cache size and checks for aliasing.
            if unsafe { words.add(index).read_volatile() } != value ^ mask {
                return None;
            }
        }
    }
    // SAFETY: All arena bytes are initialized. The pool is the sole owner
    // and splits this range into disjoint windows before sockets can use it.
    let arena = unsafe { slice::from_raw_parts_mut(ptr, ARENA_BYTES) };
    let initialized = if FULL_TEST { USED_BYTES } else { ARENA_BYTES };
    arena.get_mut(..initialized)?.fill(0);
    Some(arena)
}

pub struct Lease(Windows);

pub fn lease() -> Option<Lease> {
    FREE.lock(|pool| pool.borrow_mut().pop()).map(Lease)
}

impl Lease {
    #[cfg(feature = "xiao-psram-adaptive")]
    pub const fn window(&mut self) -> OverlayWindow<'_> {
        self.0.window()
    }

    #[cfg(not(feature = "xiao-psram-adaptive"))]
    pub const fn window(&mut self) -> OverlayWindow<'_> {
        #[cfg(feature = "xiao-psram-full-test")]
        let window = OverlayWindow::Duplex {
            overlay_rx: self.0.overlay_rx,
            overlay_tx: self.0.overlay_tx,
            outer_rx: self.0.outer_rx,
            outer_tx: self.0.outer_tx,
        };
        #[cfg(not(feature = "xiao-psram-full-test"))]
        let window = OverlayWindow::Expanded {
            overlay_tx: self.0.overlay_tx,
            outer_rx: self.0.outer_rx,
        };
        window
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let windows = self.0.take_zeroized();
        FREE.lock(|pool| {
            let _ = pool.borrow_mut().push(windows);
        });
    }
}

pub struct StandbyLease(&'static mut [u8]);

impl StandbyLease {
    pub fn take() -> Option<Self> {
        STANDBY.lock(|slot| slot.borrow_mut().take()).map(Self)
    }

    pub const fn bytes(&mut self) -> &mut [u8] {
        self.0
    }
}

impl Drop for StandbyLease {
    fn drop(&mut self) {
        let bytes = mem::take(&mut self.0);
        STANDBY.lock(|slot| {
            *slot.borrow_mut() = Some(bytes);
        });
    }
}

pub type DirectRouteLease = direct_route::Lease<'static, 'static>;

pub fn direct_route_window() -> Option<DirectRouteLease> {
    DIRECT_ROUTE.take()
}
