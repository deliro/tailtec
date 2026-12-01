#![no_std]
#![no_main]

extern crate alloc;

mod clock_sync;
mod control;
mod dashboard;
mod dhcp;
mod display;
mod flash_layout;
mod flash_timing;
mod http;
mod identity;
mod memory;
mod net_runner;
mod network_status;
mod portal;
mod socks5;
mod storage;
mod tcp_echo;
mod traffic;
mod tunnel_bench;
mod wifi;

use core::{
    cell::{Cell, RefCell},
    future::poll_fn,
    panic::PanicInfo,
    pin::pin,
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::Timer;
use esp_hal::{
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    i2c::master::{Config, I2c},
    rtc_cntl::{Rtc, RwdtStage, SocResetReason},
    time::{Duration, Rate},
};

esp_bootloader_direct_boot::direct_boot!();

#[derive(Clone, PartialEq, Eq)]
enum Status {
    Boot,
    Idle,
    Connecting,
    Connected,
    Recovering,
    Setup(wifi::Credentials, bool),
    Testing,
}

#[derive(Clone, PartialEq, Eq)]
struct DisplayState {
    status: Status,
    last_error: Option<&'static str>,
}

struct Ui {
    setup: Signal<NoopRawMutex, ()>,
    sample_rssi: Signal<NoopRawMutex, ()>,
    rssi: Cell<Option<i32>>,
    map: control::map::LiveMap,
    splice: &'static embassy_net::tcp::TcpSplice,
    display: RefCell<DisplayState>,
}

impl Ui {
    fn new() -> Self {
        static SPLICE: static_cell::ConstStaticCell<embassy_net::tcp::TcpSplice> =
            static_cell::ConstStaticCell::new(embassy_net::tcp::TcpSplice::new());
        Self {
            setup: Signal::new(),
            sample_rssi: Signal::new(),
            rssi: Cell::new(None),
            map: control::map::LiveMap::new(),
            splice: SPLICE.take(),
            display: RefCell::new(DisplayState {
                status: Status::Boot,
                last_error: None,
            }),
        }
    }

    fn status(&self, status: Status) {
        if status != Status::Connected {
            self.rssi.set(None);
        }
        self.display.borrow_mut().status = status;
    }

    fn error(&self, error: &'static str) {
        self.display.borrow_mut().last_error = Some(error);
    }
}

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "Bounded network futures reside in the static Embassy task; the running stack is measured separately."
)]
#[esp_rtos::main]
async fn main(spawner: embassy_executor::Spawner) {
    let _ = spawner;
    let peripherals =
        esp_hal::init(esp_hal::Config::default().with_cpu_clock(esp_hal::clock::CpuClock::max()));
    let mut watchdog = Rtc::new(peripherals.RTC_TIMER).rwdt;
    // The station task normally yields during network waits. Allow time for
    // synchronous radio initialization, flash erases and cryptographic checks.
    watchdog.set_timeout(RwdtStage::Stage0, Duration::from_secs(30));
    watchdog.feed();
    watchdog.enable();
    let mut flash = esp_storage::FlashStorage::new(peripherals.FLASH);
    flash_layout::prepare_rom_geometry(&flash);
    // A watchdog reset during the flash switch gets one boot at ROM defaults.
    let flash_optimized = esp_hal::system::reset_reason() != Some(SocResetReason::SysRtcWdt)
        && flash_timing::optimize(&mut flash);
    // Keep the main stack clear of the static network buffers. The HAL can
    // also use SRAM freed by the 32 KiB data cache.
    // Twenty compact outer RX rings grow by 896 bytes each.
    esp_alloc::heap_allocator!(size: 2560);
    esp_alloc::heap_allocator!(size: 72 * 1024);
    esp_alloc::heap_allocator!(#[esp_hal::ram(unstable(dcache_reclaimed))] size: 32 * 1024);
    let timer = esp_hal::timer::timg::TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timer.timer0, peripherals.FROM_CPU_INTR0);
    esp_println::println!("TAILTEC BOOT");
    if flash_optimized {
        esp_println::println!("TAILTEC FLASH DIO 40");
    } else {
        esp_println::println!("TAILTEC FLASH ROM DEFAULT");
    }
    if esp_hal::system::reset_reason() == Some(SocResetReason::SysRtcWdt) {
        esp_println::println!("TAILTEC RESET WATCHDOG");
    }
    esp_println::println!("Tailtec Heltec V3.2: boot");
    let _power = Output::new(peripherals.GPIO36, Level::Low, OutputConfig::default());
    let mut reset = Output::new(peripherals.GPIO21, Level::Low, OutputConfig::default());
    Timer::after_millis(50).await;
    reset.set_high();
    Timer::after_millis(50).await;
    let button = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );
    let bus = match I2c::new(
        peripherals.I2C0,
        Config::default().with_frequency(Rate::from_khz(400)),
    ) {
        Ok(bus) => Some(
            bus.with_sda(peripherals.GPIO17)
                .with_scl(peripherals.GPIO18)
                .into_async(),
        ),
        Err(error) => {
            esp_println::println!("I2C setup failed: {:?}", error);
            None
        }
    };

    let serial = esp_hal::uart::UartRx::new(peripherals.UART0, esp_hal::uart::Config::default());
    if serial.is_err() {
        esp_println::println!("TAILTEC ERROR BOOT UART");
    }
    let rx = serial
        .ok()
        .map(|serial| serial.with_rx(peripherals.GPIO44).into_async());
    let ui = Ui::new();
    let network = wifi::check(peripherals.WIFI, flash, rx, &ui, watchdog);
    let mut app = pin!(embassy_futures::join::join(
        network,
        display::run(button, bus, &ui)
    ));
    poll_fn(|cx| wifi::poll_watch(app.as_mut(), cx)).await;
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    if let Some(location) = info.location() {
        let file = location.file().rsplit('/').next().unwrap_or("unknown");
        esp_println::println!("TAILTEC BOARD PANIC {} {}", file, location.line());
    }
    esp_println::println!("Tailtec: panic");
    esp_hal::system::software_reset()
}
