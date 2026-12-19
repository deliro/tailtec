//! Distinguish an owner-requested reset from watchdog and failure recovery.

use esp_hal::rtc_cntl::SocResetReason;
use portable_atomic::{
    AtomicU32,
    Ordering::{Relaxed, SeqCst},
};

const PLANNED: u32 = 0x5401_A9C7;

// The HAL preserves only this word across software resets and initializes it
// after loss of power. The digital reset reason also has to match.
#[esp_hal::ram(unstable(rtc_slow, persistent))]
static REQUEST: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
pub enum Boot {
    Hardware,
    Planned,
    Recovery,
}

impl Boot {
    pub fn capture() -> Self {
        let requested = REQUEST.load(Relaxed);
        REQUEST.store(0, SeqCst);
        match esp_hal::system::reset_reason() {
            Some(
                SocResetReason::ChipPowerOn
                | SocResetReason::CoreUsbJtag
                | SocResetReason::CoreUsbUart,
            ) => Self::Hardware,
            Some(SocResetReason::CoreSw | SocResetReason::CpuSw) if requested == PLANNED => {
                Self::Planned
            }
            _ => Self::Recovery,
        }
    }

    #[cfg(any(feature = "xiao-psram-windows", feature = "xiao-wifi-cpu1"))]
    pub const fn permits_performance(self) -> bool {
        matches!(self, Self::Hardware | Self::Planned)
    }
}

pub fn planned() -> ! {
    esp_hal::xtensa_lx::interrupt::free(|| {
        REQUEST.store(PLANNED, SeqCst);
        esp_hal::system::software_reset();
    })
}

pub fn discard_request() {
    REQUEST.store(0, SeqCst);
}
