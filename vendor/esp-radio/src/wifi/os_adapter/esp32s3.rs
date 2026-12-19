#[cfg(feature = "tailtec-wifi-rx-stats")]
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use crate::{
    hal::{interrupt::Priority, peripherals::WIFI},
    interrupt_dispatch::Handler,
    sys::c_types::c_void,
};

static ISR_INTERRUPT_1: Handler = Handler::new();
#[cfg(feature = "tailtec-wifi-rx-stats")]
static IRQ_CORES: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "tailtec-wifi-rx-stats")]
pub(crate) fn irq_cores() -> u32 {
    IRQ_CORES.load(Relaxed)
}

#[cfg(feature = "tailtec-wifi-rx-stats")]
#[inline(always)]
fn record_irq_core() {
    let bit = 1 << (crate::hal::system::Cpu::current() as u32);
    if IRQ_CORES.load(Relaxed) & bit == 0 {
        IRQ_CORES.fetch_or(bit, Relaxed);
    }
}

pub(crate) fn chip_ints_on(mask: u32) {
    unsafe { crate::hal::xtensa_lx::interrupt::enable_mask(mask) };
}

pub(crate) fn chip_ints_off(mask: u32) {
    crate::hal::xtensa_lx::interrupt::disable_mask(mask);
}

pub(crate) unsafe extern "C" fn set_intr(
    _cpu_no: i32,
    intr_source: u32,
    intr_num: u32,
    _intr_prio: i32,
) {
    unsafe extern "C" {
        fn intr_matrix_set(cpu_no: u32, model_num: u32, intr_num: u32);
    }
    // Match the calling core used by the HAL's MAC/PWR enable in set_isr.
    #[cfg(feature = "tailtec-wifi-cpu1")]
    let cpu = crate::hal::system::Cpu::current() as u32;
    #[cfg(not(feature = "tailtec-wifi-cpu1"))]
    let cpu = 0;
    unsafe { intr_matrix_set(cpu, intr_source, intr_num) };
}

/// **************************************************************************
/// Name: esp_set_isr
///
/// Description:
///   Register interrupt function
///
/// Input Parameters:
///   n   - Interrupt ID
///   f   - Interrupt function
///   arg - Function private data
///
/// Returned Value:
///   None
///
/// *************************************************************************
pub unsafe extern "C" fn set_isr(n: i32, f: *mut c_void, arg: *mut c_void) {
    trace!("set_isr - interrupt {} function {:?} arg {:?}", n, f, arg);

    match n {
        0 | 1 => ISR_INTERRUPT_1.set(f, arg),
        _ => panic!("set_isr - unsupported interrupt number {}", n),
    }

    unsafe {
        WIFI::steal().enable_mac_interrupt(Priority::Priority1);
        WIFI::steal().enable_pwr_interrupt(Priority::Priority1);
    }
}

#[unsafe(no_mangle)]
#[crate::hal::ram]
extern "C" fn WIFI_MAC() {
    #[cfg(feature = "tailtec-wifi-rx-stats")]
    record_irq_core();
    ISR_INTERRUPT_1.dispatch();
}

#[unsafe(no_mangle)]
#[crate::hal::ram]
extern "C" fn WIFI_PWR() {
    #[cfg(feature = "tailtec-wifi-rx-stats")]
    record_irq_core();
    ISR_INTERRUPT_1.dispatch();
}

pub(crate) fn shutdown_wifi_isr() {
    unsafe {
        WIFI::steal().disable_mac_interrupt_on_all_cores();
        WIFI::steal().disable_pwr_interrupt_on_all_cores();
    }
}
