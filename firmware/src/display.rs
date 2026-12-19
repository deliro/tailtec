mod cpu;
mod frame;
mod temperature;

use core::{cell::RefCell, ops::Range};

use embassy_futures::join::join;
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_hal::{
    Async,
    gpio::Input,
    i2c::master::{Error as I2cError, I2c, Operation},
};
use ssd1306::{I2CDisplayInterface, Ssd1306Async, command::AddrMode, prelude::*};

use crate::{
    DisplayState, Services, Status, Ui,
    dashboard::{History, Page, Screen},
    network_status::{self, Path},
    traffic,
};

use frame::{Frame, PAGES, WIDTH, coordinate};

const TRANSACTION_TIMEOUT: Duration = Duration::from_millis(100);
const PAGE_TIMEOUT: Duration = Duration::from_millis(125);
const OLED_ADDRESS: u8 = 0x3c;
const COMMAND: u8 = 0x00;
const DATA: u8 = 0x40;
const METRICS_INTERVAL: Duration = Duration::from_secs(1);

type Oled<'a> = I2c<'a, Async>;
type Visibility = Signal<NoopRawMutex, ()>;

#[derive(PartialEq, Eq)]
struct Network {
    wifi_ready: bool,
    wifi_signal: Option<WifiSignal>,
    tailscale: Tailscale,
    socks: u8,
    socks_capacity: u8,
}

#[derive(PartialEq, Eq)]
enum WifiSignal {
    VeryWeak,
    Weak,
    Fair,
    Strong,
}

#[derive(PartialEq, Eq)]
enum Tailscale {
    Offline,
    Online,
    Direct,
    Derp,
}

impl Network {
    fn read(services: &Services) -> Self {
        let network = network_status::snapshot();
        let tailscale = if network.wifi_ready && services.map.is_available() {
            match network.path {
                Some(Path::Direct) => Tailscale::Direct,
                Some(Path::Derp) => Tailscale::Derp,
                None => Tailscale::Online,
            }
        } else {
            Tailscale::Offline
        };
        Self {
            wifi_ready: network.wifi_ready,
            wifi_signal: services.ui.rssi.get().map(|rssi| match rssi {
                -67.. => WifiSignal::Strong,
                -75.. => WifiSignal::Fair,
                -85.. => WifiSignal::Weak,
                _ => WifiSignal::VeryWeak,
            }),
            tailscale,
            socks: network.socks_active,
            socks_capacity: network.socks_capacity,
        }
    }
}

#[derive(Default, PartialEq, Eq)]
struct Metrics {
    temperature: Option<i32>,
    cpu_percent: Option<u32>,
}

struct MetricsSampler {
    cpu: Option<cpu::Sample>,
    next_sample: Instant,
    values: Metrics,
}

impl MetricsSampler {
    fn new() -> Self {
        Self {
            cpu: None,
            next_sample: Instant::now(),
            values: Metrics::default(),
        }
    }

    fn update(&mut self, now: Instant, visible: bool, ui: &Ui) -> bool {
        if !visible {
            if self.cpu.take().is_some() {
                cpu::Sample::stop();
                self.values = Metrics::default();
                ui.sample_rssi.reset();
                ui.rssi.set(None);
            }
            return false;
        }
        let Some(previous) = &self.cpu else {
            self.cpu = Some(cpu::Sample::start(now));
            self.next_sample = now.saturating_add(METRICS_INTERVAL);
            ui.sample_rssi.signal(());
            return true;
        };
        if now < self.next_sample {
            return false;
        }
        let sample = cpu::Sample::read(now);
        let values = Metrics {
            temperature: temperature::read_celsius(),
            cpu_percent: sample.busy_percent(previous),
        };
        self.cpu = Some(sample);
        self.next_sample = now.saturating_add(METRICS_INTERVAL);
        ui.sample_rssi.signal(());
        let changed = self.values != values;
        self.values = values;
        changed
    }
}

#[allow(
    clippy::large_futures,
    reason = "The two fixed OLED frames live in the static Embassy task."
)]
pub async fn run(button: Input<'_>, bus: Option<I2c<'_, Async>>, services: &Services) {
    let ms = Instant::now().as_millis();
    let view = RefCell::new(View {
        page: None,
        history: History::new(ms, traffic::totals()),
        network: Network::read(services),
        changed_at: ms,
    });
    let visibility = Visibility::new();
    join(
        poll_controls(button, services, &view, &visibility),
        run_oled(bus, &services.ui, &view, &visibility),
    )
    .await;
}

struct View {
    page: Option<Page>,
    history: History,
    network: Network,
    changed_at: u64,
}

async fn poll_controls(
    button: Input<'_>,
    services: &Services,
    view: &RefCell<View>,
    visibility: &Visibility,
) {
    let ui = &services.ui;
    let mut screen = Screen::new(Instant::now().as_millis(), button.is_low());
    let mut setup_active = false;
    let mut alive_at = Instant::now().saturating_add(Duration::from_secs(5));
    loop {
        let now = Instant::now();
        let ms = now.as_millis();
        {
            let mut view = view.borrow_mut();
            if view.history.due(ms) {
                let next = Network::read(services);
                if view.history.sample(ms, traffic::totals()) || next != view.network {
                    view.changed_at = ms;
                }
                view.network = next;
            }
            let state = ui.display.borrow();
            let in_setup = matches!(state.status, Status::Setup(..));
            if in_setup && !setup_active {
                screen.show_setup(ms);
            }
            setup_active = in_setup;
            if screen.poll(ms, button.is_low())
                && !matches!(state.status, Status::Setup(..) | Status::Testing)
            {
                ui.setup.signal(());
            }
            let page = screen.visible_page(ms);
            if page != view.page {
                view.page = page;
                visibility.signal(());
            }
        }
        if now >= alive_at {
            esp_println::println!("Tailtec: alive");
            alive_at = now.saturating_add(Duration::from_secs(5));
        }
        Timer::after_millis(20).await;
    }
}

async fn run_oled(
    bus: Option<I2c<'_, Async>>,
    ui: &Ui,
    view: &RefCell<View>,
    visibility: &Visibility,
) {
    let Some(bus) = bus else {
        return;
    };
    let Some(mut device) = initialize(bus).await else {
        return;
    };
    let mut metrics = MetricsSampler::new();
    let mut last_view: Option<(Page, DisplayState, u64)> = None;
    let mut powered = false;
    let mut retry_at = Instant::now();
    let mut front = Front {
        frame: Frame::new(),
        valid: [false; PAGES],
    };
    let mut back = Frame::new();
    loop {
        let now = Instant::now();
        let (page, refresh) = {
            let view = view.borrow();
            let state = ui.display.borrow();
            let status_visible =
                view.page == Some(Page::Status) && !matches!(state.status, Status::Setup(..));
            if metrics.update(now, status_visible, ui) {
                last_view = None;
            }
            let refresh = if let Some(page) = view.page
                && now >= retry_at
                && (!powered
                    || last_view
                        .as_ref()
                        .is_none_or(|(old_page, old_state, old_sample)| {
                            *old_page != page
                                || old_state != &*state
                                || page == Page::Status
                                    && !matches!(state.status, Status::Setup(..))
                                    && *old_sample != view.changed_at
                        })) {
                back.render(&state, page, &view.network, &view.history, &metrics.values);
                last_view = Some((page, state.clone(), view.changed_at));
                Some(page)
            } else {
                None
            };
            (view.page, refresh)
        };

        if let Some(page) = refresh {
            match flush(&mut device, &mut front, &back, view, page).await {
                Ok(true) if !powered => {
                    powered = set_power(&mut device, true).await;
                    if !powered {
                        esp_println::println!("OLED wake failed");
                        retry_at = Instant::now().saturating_add(Duration::from_secs(1));
                    }
                }
                Ok(true) => (),
                Ok(false) => last_view = None,
                Err(index) => {
                    esp_println::println!("OLED update failed on page {}", index);
                    last_view = None;
                    retry_at = Instant::now().saturating_add(Duration::from_secs(1));
                }
            }
        } else if page.is_none() && powered && now >= retry_at {
            powered = !set_power(&mut device, false).await;
            if powered {
                esp_println::println!("OLED sleep failed");
                retry_at = Instant::now().saturating_add(Duration::from_secs(1));
            }
        }
        if page.is_none() && !powered {
            visibility.wait().await;
        } else {
            Timer::after_millis(20).await;
        }
    }
}

async fn initialize(bus: Oled<'_>) -> Option<Oled<'_>> {
    let mut device = Ssd1306Async::new(
        I2CDisplayInterface::new_custom_address(bus, OLED_ADDRESS),
        DisplaySize128x64,
        DisplayRotation::Rotate0,
    );
    let result = with_timeout(TRANSACTION_TIMEOUT, async {
        device.init_with_addr_mode(AddrMode::Horizontal).await?;
        device.set_display_on(false).await
    })
    .await;
    if matches!(result, Ok(Ok(()))) {
        Some(device.release().release())
    } else {
        esp_println::println!("OLED init failed");
        None
    }
}

async fn set_power(device: &mut Oled<'_>, on: bool) -> bool {
    let command = if on { 0xaf } else { 0xae };
    matches!(
        with_timeout(
            TRANSACTION_TIMEOUT,
            device.write_async(OLED_ADDRESS, &[COMMAND, command]),
        )
        .await,
        Ok(Ok(()))
    )
}

struct Front {
    frame: Frame,
    valid: [bool; PAGES],
}

async fn flush(
    device: &mut Oled<'_>,
    front: &mut Front,
    back: &Frame,
    view: &RefCell<View>,
    page: Page,
) -> Result<bool, usize> {
    for (index, ((old, new), valid)) in front
        .frame
        .0
        .iter_mut()
        .zip(&back.0)
        .zip(&mut front.valid)
        .enumerate()
    {
        if view.borrow().page != Some(page) {
            return Ok(false);
        }
        let Some(range) = changed_columns(*valid, old, new) else {
            continue;
        };
        let Some(data) = new.get(range.clone()) else {
            continue;
        };
        // A timeout can leave a partly written page. Keep the other known pages.
        let result = with_timeout(PAGE_TIMEOUT, write_page(device, index, range, data)).await;
        *valid = matches!(result, Ok(Ok(())));
        if !*valid {
            return Err(index);
        }
        *old = *new;
    }
    Ok(view.borrow().page == Some(page))
}

async fn write_page(
    device: &mut Oled<'_>,
    index: usize,
    columns: Range<usize>,
    data: &[u8],
) -> Result<(), I2cError> {
    // Set both horizontal-mode address ranges with one command transaction.
    let page = coordinate(index);
    let start = coordinate(columns.start);
    let end = coordinate(columns.end.saturating_sub(1));
    device
        .write_async(OLED_ADDRESS, &[COMMAND, 0x21, start, end, 0x22, page, page])
        .await?;
    // Adjacent writes share the address phase. Prefix the slice without a copy.
    device
        .transaction_async(
            OLED_ADDRESS,
            &mut [Operation::Write(&[DATA]), Operation::Write(data)],
        )
        .await
}

fn changed_columns(
    synchronized: bool,
    old: &[u8; WIDTH],
    new: &[u8; WIDTH],
) -> Option<Range<usize>> {
    if !synchronized {
        return Some(0..WIDTH);
    }
    let mut changed = old.iter().zip(new).map(|(before, after)| before != after);
    let start = changed.clone().position(|different| different)?;
    let end = changed.rposition(|different| different)?.saturating_add(1);
    Some(start..end)
}
