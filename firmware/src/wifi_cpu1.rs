#[cfg(not(feature = "xiao-wg-dual"))]
use allocator_api2::boxed::Box;
#[cfg(not(feature = "xiao-wg-dual"))]
use esp_alloc::InternalMemory;
use esp_hal::system::{Cpu, is_running};
#[cfg(not(feature = "xiao-wg-dual"))]
use esp_hal::{
    peripherals::{CPU_CTRL, FROM_CPU_INTR1},
    system::Stack,
};
use esp_radio::wifi::{ControllerConfig, WifiTaskCpu};

#[cfg(not(feature = "xiao-wg-dual"))]
pub fn start(
    cpu: CPU_CTRL<'static>,
    interrupt: FROM_CPU_INTR1<'static>,
    boot: crate::reboot::Boot,
) {
    if !boot.permits_performance() {
        return;
    }
    // The second core's main task sleeps after this closure returns. The native radio
    // creates its own independent task stack through the esp-rtos adapter.
    let Ok(stack) = Box::try_new_in(Stack::<4096>::new(), InternalMemory) else {
        return;
    };
    esp_rtos::start_second_core(cpu, interrupt, Box::leak(stack), || ());
}

pub fn configure(config: ControllerConfig, boot: crate::reboot::Boot) -> ControllerConfig {
    let app = Cpu::current();
    let (affinity, task) = if boot.permits_performance() && is_running(Cpu::AppCpu) {
        (WifiTaskCpu::SecondCore, Cpu::AppCpu)
    } else {
        (WifiTaskCpu::InitializingCore, app)
    };
    esp_println::println!(
        "TAILTEC WIFI AFFINITY task={} application={}",
        task as u32,
        app as u32
    );
    config.with_wifi_task_cpu(affinity)
}
