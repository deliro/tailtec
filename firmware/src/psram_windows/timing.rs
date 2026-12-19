use core::{hint::black_box, ptr::with_exposed_provenance_mut};

use esp_hal::peripherals::{SPI0, SPI1};

use crate::flash_timing::{mapped_probe_matches, settings_fingerprint};

const DIVIDER_2: u32 = 0x0001_0001;
const DIVIDER_4: u32 = 0x0003_0103;
const SAMPLE_WORDS: u32 = 1024;

#[derive(Clone, Copy)]
struct Point {
    mode: u8,
    delay: u8,
    dummy: u8,
}

// ESP-IDF v5.4.4, ESP32-S3 MSPI tuning configuration for Octal PSRAM at
// 80 MHz DDR with a 160 MHz MSPI parent. Order follows sampling phase.
const POINTS: [Point; 14] = [
    Point {
        mode: 0,
        delay: 0,
        dummy: 0,
    },
    Point {
        mode: 4,
        delay: 2,
        dummy: 2,
    },
    Point {
        mode: 2,
        delay: 1,
        dummy: 2,
    },
    Point {
        mode: 4,
        delay: 1,
        dummy: 2,
    },
    Point {
        mode: 1,
        delay: 0,
        dummy: 1,
    },
    Point {
        mode: 4,
        delay: 0,
        dummy: 2,
    },
    Point {
        mode: 0,
        delay: 0,
        dummy: 1,
    },
    Point {
        mode: 4,
        delay: 2,
        dummy: 3,
    },
    Point {
        mode: 2,
        delay: 1,
        dummy: 3,
    },
    Point {
        mode: 4,
        delay: 1,
        dummy: 3,
    },
    Point {
        mode: 1,
        delay: 0,
        dummy: 2,
    },
    Point {
        mode: 4,
        delay: 0,
        dummy: 3,
    },
    Point {
        mode: 0,
        delay: 0,
        dummy: 2,
    },
    Point {
        mode: 4,
        delay: 2,
        dummy: 4,
    },
];

struct Snapshot {
    clock0: u32,
    clock1: u32,
    core: u32,
    din_mode: u32,
    din_num: u32,
    cali: u32,
}

impl Snapshot {
    fn read() -> Self {
        let spi0 = SPI0::regs();
        Self {
            clock0: spi0.clock().read().bits(),
            clock1: SPI1::regs().clock().read().bits(),
            core: spi0.core_clk_sel().read().bits(),
            din_mode: spi0.spi_smem_din_mode().read().bits(),
            din_num: spi0.spi_smem_din_num().read().bits(),
            cali: spi0.spi_smem_timing_cali().read().bits(),
        }
    }
}

pub(super) struct Calibrated(Snapshot);

impl Calibrated {
    pub(super) fn rollback(self) {
        critical_section::with(|_| restore(&self.0));
    }
}

#[derive(Clone, Copy, Default)]
struct Window {
    length: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct Scan {
    bitmap: u16,
    selected: Option<usize>,
}

pub(super) fn enable(ptr: *mut u8) -> Option<Calibrated> {
    let original = Snapshot::read();
    let spi0 = SPI0::regs();
    if original.clock0 != DIVIDER_2
        || original.clock1 != DIVIDER_2
        || spi0.core_clk_sel().read().core_clk_sel().bits() != 0
        || spi0.sram_clk().read().bits() != DIVIDER_2
        || !ptr.addr().is_multiple_of(super::MMU_PAGE_BYTES)
    {
        esp_println::println!("TAILTEC PSRAM 80 unsupported initial timing");
        return None;
    }
    let address = ptr.addr();
    let raw = settings_fingerprint()?;
    // Pass a stack-resident copy to the routine that suspends the ICache.
    let points = POINTS;
    let active = critical_section::with(|_| scan(address, black_box(&points), &original));
    esp_println::println!(
        "TAILTEC PSRAM 80 scan pass=0x{:04x} selected={:?}",
        active.bitmap,
        active.selected
    );
    active.selected?;
    let tuned = Calibrated(original);
    if settings_fingerprint() != Some(raw) || !mapped_probe_matches() {
        tuned.rollback();
        esp_println::println!("TAILTEC PSRAM 80 flash read-back failed, reverted to 40 MHz");
        return None;
    }
    esp_println::println!("TAILTEC PSRAM OCTAL 80 under full-memory test");
    Some(tuned)
}

#[allow(
    unsafe_code,
    reason = "The ROM routines suspend caches and write back the isolated PSRAM sample."
)]
unsafe extern "C" {
    fn rom_Cache_Suspend_ICache() -> u32;
    fn rom_Cache_Suspend_DCache() -> u32;
    fn Cache_Resume_ICache(state: u32);
    fn Cache_Resume_DCache(state: u32);
    fn Cache_Invalidate_DCache_All();
    fn Cache_WriteBack_All();
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Boot calibration owns a validated PSRAM mapping and runs in IRAM with interrupts masked."
)]
fn scan(address: usize, points: &[Point; 14], original: &Snapshot) -> Scan {
    let sample = with_exposed_provenance_mut::<u32>(address);
    for index in 0..SAMPLE_WORDS {
        // SAFETY: The first 4 KiB of the mapped arena belong entirely to
        // this trial. Networking has not borrowed the arena.
        unsafe { sample.add(index as usize).write_volatile(pattern(index)) };
    }
    // SAFETY: Flush the sample at known 40 MHz. No other CPU or network
    // consumer owns PSRAM. All transition routines run in IRAM or ROM.
    let i_auto = unsafe {
        Cache_WriteBack_All();
        let i_auto = rom_Cache_Suspend_ICache();
        let d_auto = rom_Cache_Suspend_DCache();

        let spi0 = SPI0::regs();
        // Keep flash at 40 MHz on both controllers when doubling the parent.
        spi0.clock().write(|w| w.bits(DIVIDER_4));
        SPI1::regs().clock().write(|w| w.bits(DIVIDER_4));
        spi0.core_clk_sel().modify(|_, w| w.core_clk_sel().bits(2));
        // SRAM divider remains 2, resulting in 80 MHz DDR.
        Cache_Resume_DCache(d_auto);
        i_auto
    };

    let mut bitmap = 0;
    let mut best = Window::default();
    let mut current = 0usize;
    for (index, point) in points.iter().copied().enumerate() {
        set_point(point);
        if compare_cold(address) && compare_cold(address) && compare_cold(address) {
            bitmap |= 1u16 << index;
            current = current.saturating_add(1);
            if current > best.length {
                best = Window {
                    length: current,
                    end: index,
                };
            }
        } else {
            current = 0;
        }
    }

    // IDF's 160 MHz DDR selection accepts a contiguous run of 3–5 points.
    // Keep an interior point with margin on both sides; a failed calibration
    // retains the verified 40 MHz configuration instead of assuming a tap.
    let selected = match best.length {
        3 | 4 => Some(best.end.saturating_sub(1)),
        5 => Some(best.end.saturating_sub(2)),
        _ => None,
    };
    let selected = selected.filter(|index| {
        let Some(point) = points.get(*index).copied() else {
            return false;
        };
        set_point(point);
        compare_cold(address)
    });
    if selected.is_none() {
        // SAFETY: Keep ICache stopped while restoring the previous timing.
        unsafe {
            let d_auto = rom_Cache_Suspend_DCache();
            restore_registers(original);
            Cache_Resume_DCache(d_auto);
            Cache_Invalidate_DCache_All();
        }
    }
    // SAFETY: The original cache state belongs to this single CPU invocation.
    unsafe { Cache_Resume_ICache(i_auto) };
    Scan { bitmap, selected }
}

#[inline]
const fn pattern(index: u32) -> u32 {
    index.wrapping_mul(0x9e37_79b9).rotate_left(index & 31) ^ 0xa53c_d1e8
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Read the validated, initialized, word-aligned calibration sample."
)]
fn compare_cold(address: usize) -> bool {
    // SAFETY: All sample writes were flushed before changing clocks.
    unsafe { Cache_Invalidate_DCache_All() };
    let sample = with_exposed_provenance_mut::<u32>(address);
    (0..SAMPLE_WORDS).all(|index| {
        // SAFETY: The caller owns the initialized trial page.
        unsafe { sample.add(index as usize).read_volatile() == pattern(index) }
    })
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Program the ESP32-S3 PSRAM delay fields with caches suspended."
)]
fn set_point(point: Point) {
    let spi0 = SPI0::regs();
    // SAFETY: ICache is stopped, interrupts are masked, and changing the
    // receive phase of the idle PSRAM peripheral requires DCache stopped.
    unsafe {
        let d_auto = rom_Cache_Suspend_DCache();
        // Nine identical fields: eight data lines and DQS.
        spi0.spi_smem_din_mode().modify(|r, w| {
            w.bits((r.bits() & !0x07ff_ffff) | u32::from(point.mode).wrapping_mul(0x0124_9249))
        });
        spi0.spi_smem_din_num().modify(|r, w| {
            w.bits((r.bits() & !0x0003_ffff) | u32::from(point.delay).wrapping_mul(0x0001_5555))
        });
        spi0.spi_smem_timing_cali().modify(|_, w| {
            w.spi_smem_timing_clk_ena()
                .set_bit()
                .spi_smem_timing_cali()
                .bit(point.dummy != 0)
                .spi_smem_extra_dummy_cyclelen()
                .bits(point.dummy)
        });
        Cache_Resume_DCache(d_auto);
    }
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Restore the prior clock and sample configuration via the ROM cache transition."
)]
fn restore(original: &Snapshot) {
    // SAFETY: Called before publishing PSRAM and with interrupts masked.
    unsafe {
        let i_auto = rom_Cache_Suspend_ICache();
        let d_auto = rom_Cache_Suspend_DCache();
        restore_registers(original);
        Cache_Resume_DCache(d_auto);
        Cache_Invalidate_DCache_All();
        Cache_Resume_ICache(i_auto);
    }
}

#[esp_hal::ram]
#[allow(
    unsafe_code,
    reason = "Restore only volatile MSPI registers saved at startup."
)]
fn restore_registers(original: &Snapshot) {
    let spi0 = SPI0::regs();
    // SAFETY: Both caches are suspended. Set the lower parent before reducing
    // the flash divider, so neither SPI0 nor SPI1 exceeds the original 40 MHz.
    unsafe {
        spi0.core_clk_sel().write(|w| w.bits(original.core));
        spi0.clock().write(|w| w.bits(original.clock0));
        SPI1::regs().clock().write(|w| w.bits(original.clock1));
        spi0.spi_smem_din_mode()
            .write(|w| w.bits(original.din_mode));
        spi0.spi_smem_din_num().write(|w| w.bits(original.din_num));
        spi0.spi_smem_timing_cali().write(|w| w.bits(original.cali));
    }
}
