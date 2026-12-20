#![no_std]
#![no_main]

extern crate alloc;

// Keep the normal firmware's poll expressions unchanged.
macro_rules! profile_poll {
    ($phase:ident, $poll:expr) => {{
        #[cfg(feature = "xiao-forward-profile")]
        let start = xtensa_lx::timer::get_cycle_count();
        let result = $poll;
        #[cfg(feature = "xiao-forward-profile")]
        crate::forward_profile::$phase.record(start);
        result
    }};
}

#[cfg(feature = "headless-xiao")]
mod admin;
mod clock_sync;
mod control;
#[cfg(not(feature = "headless-xiao"))]
mod dashboard;
mod dhcp;
#[cfg(not(feature = "headless-xiao"))]
mod display;
#[cfg(feature = "headless-xiao")]
mod embedded_profiles;
mod flash_layout;
mod flash_timing;
#[cfg(feature = "xiao-forward-profile")]
mod forward_profile;
mod http;
mod identity;
mod memory;
mod net_runner;
mod network_status;
mod portal;
#[cfg(feature = "xiao-psram-cap32")]
mod psram_capacity;
#[cfg(feature = "xiao-psram-windows")]
mod psram_windows;
#[cfg(feature = "headless-xiao")]
mod reboot;
mod serial;
mod socks5;
mod storage;
#[cfg(feature = "xiao-tcp-stage-diagnostics")]
mod tcp_diagnostics;
mod tcp_echo;
mod traffic;
mod tunnel_bench;
#[cfg(feature = "xiao-wg-dual")]
mod wg_dual;
mod wifi;
#[cfg(feature = "xiao-wifi-cpu1")]
mod wifi_cpu1;

#[cfg(not(feature = "headless-xiao"))]
use core::cell::{Cell, RefCell};
use core::{future::poll_fn, panic::PanicInfo, pin::pin};
#[cfg(not(feature = "headless-xiao"))]
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
#[cfg(not(feature = "headless-xiao"))]
use embassy_time::Timer;
#[cfg(not(feature = "headless-xiao"))]
use esp_hal::{
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    i2c::master::{Config, I2c},
    time::Rate,
};
use esp_hal::{
    rtc_cntl::{Rtc, RwdtStage, SocResetReason},
    time::Duration,
};

esp_bootloader_direct_boot::direct_boot!();

#[cfg(not(feature = "headless-xiao"))]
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

#[cfg(not(feature = "headless-xiao"))]
#[derive(Clone, PartialEq, Eq)]
struct DisplayState {
    status: Status,
    last_error: Option<&'static str>,
}

struct Services {
    map: control::map::LiveMap,
    splice: &'static embassy_net::tcp::TcpSplice,
    #[cfg(not(feature = "headless-xiao"))]
    ui: Ui,
}

impl Services {
    fn new() -> Self {
        static SPLICE: static_cell::ConstStaticCell<embassy_net::tcp::TcpSplice> =
            static_cell::ConstStaticCell::new(embassy_net::tcp::TcpSplice::new());
        Self {
            map: control::map::LiveMap::new(),
            splice: SPLICE.take(),
            #[cfg(not(feature = "headless-xiao"))]
            ui: Ui::new(),
        }
    }
}

#[cfg(not(feature = "headless-xiao"))]
struct Ui {
    setup: Signal<NoopRawMutex, ()>,
    sample_rssi: Signal<NoopRawMutex, ()>,
    rssi: Cell<Option<i32>>,
    display: RefCell<DisplayState>,
}

#[cfg(not(feature = "headless-xiao"))]
impl Ui {
    const fn new() -> Self {
        Self {
            setup: Signal::new(),
            sample_rssi: Signal::new(),
            rssi: Cell::new(None),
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
    #[cfg(feature = "xiao-memory-diagnostics")]
    memory::trials::initialize_stack();
    let peripherals =
        esp_hal::init(esp_hal::Config::default().with_cpu_clock(esp_hal::clock::CpuClock::max()));
    #[cfg(feature = "headless-xiao")]
    let boot = reboot::Boot::capture();
    let mut watchdog = Rtc::new(peripherals.RTC_TIMER).rwdt;
    // The station task normally yields during network waits. Allow time for
    // synchronous radio initialization, flash erases and cryptographic checks.
    watchdog.set_timeout(RwdtStage::Stage0, Duration::from_secs(30));
    watchdog.feed();
    watchdog.enable();
    let mut flash = esp_storage::FlashStorage::new(peripherals.FLASH);
    #[cfg(feature = "xiao-flash-dio80")]
    let flash_id = flash_timing::dio80::flash_id();
    #[cfg(feature = "xiao-flash-qio80")]
    let flash_mode = flash_timing::dio80::preferred_mode(flash_id);
    #[cfg(all(feature = "xiao-flash-dio80", not(feature = "xiao-flash-qio80")))]
    let flash_mode = flash_timing::dio80::ReadMode::DualIo;
    flash_layout::prepare_rom_geometry(&flash);
    // A watchdog reset during the flash switch gets one boot at ROM defaults.
    let flash_optimized = esp_hal::system::reset_reason() != Some(SocResetReason::SysRtcWdt)
        && flash_timing::optimize(&mut flash);
    #[cfg(feature = "xiao-psram-windows")]
    psram_windows::initialize(
        boot,
        peripherals.PSRAM,
        &mut flash,
        flash_optimized,
        #[cfg(feature = "xiao-flash-dio80")]
        (flash_id, flash_mode),
    );
    #[cfg(feature = "xiao-psram-full-test")]
    watchdog.feed();
    // Keep the main stack clear of the static network buffers. The HAL can
    // also use SRAM freed by the 32 KiB data cache.
    // Twenty compact outer RX rings grow by 896 bytes each.
    esp_alloc::heap_allocator!(size: 2560);
    #[cfg(not(feature = "xiao-psram-80"))]
    esp_alloc::heap_allocator!(size: 72 * 1024);
    // Keep the measured CPU0 control-path margin with the IRAM timing scan.
    #[cfg(feature = "xiao-psram-80")]
    esp_alloc::heap_allocator!(size: if cfg!(feature = "xiao-flash-dio80") {
        71 * 1024 - 512
    } else {
        71 * 1024
    });
    // Keep the 32 KiB reclaimed region available for control HTTPS.
    #[cfg(feature = "xiao-kem-workspace")]
    control::reserve_kem_workspace();
    esp_alloc::heap_allocator!(#[esp_hal::ram(unstable(dcache_reclaimed))] size: 32 * 1024);
    let timer = esp_hal::timer::timg::TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timer.timer0, peripherals.FROM_CPU_INTR0);
    #[cfg(feature = "xiao-wg-dual")]
    let flash = {
        wg_dual::start(peripherals.CPU_CTRL, peripherals.FROM_CPU_INTR1);
        flash.multicore_auto_park()
    };
    #[cfg(all(feature = "xiao-wifi-cpu1", not(feature = "xiao-wg-dual")))]
    let flash = {
        wifi_cpu1::start(peripherals.CPU_CTRL, peripherals.FROM_CPU_INTR1, boot);
        flash.multicore_auto_park()
    };
    esp_println::println!("TAILTEC BOOT");
    if flash_optimized {
        #[cfg(not(feature = "xiao-flash-dio80"))]
        esp_println::println!("TAILTEC FLASH DIO 40");
        #[cfg(feature = "xiao-flash-dio80")]
        {
            let (mode, mhz) = flash_timing::dio80::cached_mode();
            esp_println::println!("TAILTEC FLASH {} {}", mode, mhz);
        }
    } else {
        esp_println::println!("TAILTEC FLASH ROM DEFAULT");
    }
    if esp_hal::system::reset_reason() == Some(SocResetReason::SysRtcWdt) {
        esp_println::println!("TAILTEC RESET WATCHDOG");
    }
    #[cfg(feature = "headless-xiao")]
    if matches!(boot, reboot::Boot::Planned) {
        esp_println::println!("TAILTEC RESET PLANNED");
    }
    #[cfg(feature = "headless-xiao")]
    {
        esp_println::println!("Tailtec XIAO ESP32-S3: boot");
        let services = Services::new();
        let usb = serial::UsbRx::new(peripherals.USB_DEVICE);
        #[cfg(feature = "xiao-legacy-diagnostics")]
        let rx = Some(usb);
        #[cfg(not(feature = "xiao-legacy-diagnostics"))]
        let rx = {
            if let Ok(task) = serial::run_admin(usb) {
                spawner.spawn(task);
            }
            None
        };
        let mut network = pin!(wifi::check(
            peripherals.WIFI,
            flash,
            rx,
            &services,
            watchdog,
            #[cfg(feature = "xiao-wifi-cpu1")]
            boot,
        ));
        poll_fn(|cx| wifi::poll_watch(network.as_mut(), cx)).await;
    }
    #[cfg(not(feature = "headless-xiao"))]
    {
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

        let serial =
            esp_hal::uart::UartRx::new(peripherals.UART0, esp_hal::uart::Config::default());
        if serial.is_err() {
            esp_println::println!("TAILTEC ERROR BOOT UART");
        }
        let rx = serial
            .ok()
            .map(|serial| serial.with_rx(peripherals.GPIO44).into_async());
        let services = Services::new();
        let network = wifi::check(peripherals.WIFI, flash, rx, &services, watchdog);
        let mut app = pin!(embassy_futures::join::join(
            network,
            display::run(button, bus, &services)
        ));
        poll_fn(|cx| wifi::poll_watch(app.as_mut(), cx)).await;
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    if let Some(location) = info.location() {
        let file = location.file().rsplit('/').next().unwrap_or("unknown");
        esp_println::println!("TAILTEC BOARD PANIC {} {}", file, location.line());
    }
    esp_println::println!("Tailtec: panic");
    #[cfg(feature = "headless-xiao")]
    reboot::discard_request();
    esp_hal::system::software_reset()
}
