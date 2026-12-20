use core::{
    cell::Cell,
    fmt::Write as _,
    future::{Future, pending, poll_fn},
    net::Ipv4Addr,
    pin::{Pin, pin},
    task::{Context, Poll},
};

#[cfg(not(feature = "headless-xiao"))]
use core::convert::Infallible;

use embassy_futures::join::join3;
use embassy_futures::select::{Either, Either3, Either4, select, select3, select4};
use embassy_net::{
    Config, ConfigV4, DhcpConfig, Ipv4Cidr, Stack, StackResources, StaticConfigV4,
    dns::DnsQueryType,
    driver::{Capabilities, Driver, HardwareAddress, LinkState},
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_hal::{
    peripherals::WIFI,
    rng::{Rng, Trng},
    rtc_cntl::Rwdt,
};
use esp_radio::wifi::{
    self, AuthenticationMethodConfig, ConnectionError, ControllerConfig, DisconnectReason,
    Interface, StationAssociationError, WifiController, WifiError, ap::AccessPointConfig,
    sta::StationConfig,
};
use esp_storage::FlashStorage;
use heapless::String;
use rsa::sha2::{Digest, Sha256};
use tailtec_core::{
    disco::Discovery,
    map_poll::MapRequest,
    registration::{MAX_AUTH_URL_BYTES, RegisterRequest},
};
use zeroize::Zeroizing;

mod boot_storage;
mod clock_refresh;
#[cfg(feature = "headless-xiao")]
mod profile_order;
mod retry;
mod service_retry;

use retry::StationAttemptError;
#[cfg(feature = "headless-xiao")]
use retry::station::{Action, Recovery, RestartResult, STABLE_PERIOD};

use crate::control::{
    map::LiveMap,
    noise::{MapMode, MapRun, Registration},
};
use crate::storage::{Profile, Profiles, Storage};
use crate::{
    Services, clock_sync, control, dhcp, http, identity,
    net_runner::{RunnerPoll, RunnerWakeSlot},
    network_status, portal,
    serial::Serial,
    tunnel_bench::{SOCKS_PORT, SocksMode},
};
#[cfg(not(feature = "headless-xiao"))]
use crate::{Status, Ui};

const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(5);
const SETUP_TIMEOUT: Duration = Duration::from_secs(300);
const MAP_WATCH_DURATION: Duration = Duration::from_secs(300);

type StationCredentials<'a> = (&'a str, &'a str);

fn station_profiles(profiles: Option<&Profiles>) -> impl Iterator<Item = StationCredentials<'_>> {
    let saved = profiles
        .into_iter()
        .flat_map(Profiles::iter)
        .map(|profile| (profile.ssid(), profile.password()));
    #[cfg(feature = "headless-xiao")]
    {
        profile_order::with_fallbacks(saved, crate::embedded_profiles::iter())
    }
    #[cfg(not(feature = "headless-xiao"))]
    saved
}

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub ssid: String<20>,
    pub(super) password: String<8>,
}

impl Credentials {
    fn new(mac: [u8; 6]) -> Option<Self> {
        const CODE_COUNT: u32 = 100_000_000;
        const SAMPLE_LIMIT: u32 = u32::MAX - u32::MAX % CODE_COUNT;
        let [_, _, _, _, high, low] = mac;
        let mut ssid = String::new();
        write!(ssid, "Tailtec-{high:02X}{low:02X}").ok()?;
        // The initialized Wi-Fi radio supplies the hardware RNG's entropy source.
        let rng = Trng::try_new().ok()?;
        // The accepted range is a multiple of CODE_COUNT, so each code is equally likely.
        let code = loop {
            let sample = rng.random();
            if sample < SAMPLE_LIMIT {
                break sample % CODE_COUNT;
            }
        };
        let mut password = String::new();
        write!(password, "{code:08}").ok()?;
        Some(Self { ssid, password })
    }

    fn config(&self) -> Result<wifi::Config, &'static str> {
        let config = AccessPointConfig::default()
            .with_ssid(self.ssid.as_str().try_into().map_err(|_| "setup SSID")?)
            .with_authentication(AuthenticationMethodConfig::Wpa2Personal(
                self.password
                    .as_str()
                    .try_into()
                    .map_err(|_| "setup password")?,
            ))
            .with_max_connections(1);
        Ok(wifi::Config::AccessPoint(config))
    }
}

#[derive(Clone, Copy)]
enum State {
    Idle,
    Provisioning,
    Connected(usize),
    Reconnecting(Retry),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reconnect {
    Boot,
    Recovery,
    Diagnostic,
    Control,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Retry {
    reason: Reconnect,
    profile_index: usize,
    at: Instant,
}

impl Retry {
    fn now(reason: Reconnect) -> Self {
        Self {
            reason,
            profile_index: 0,
            at: Instant::now(),
        }
    }
}

#[cfg(feature = "headless-xiao")]
enum RecoveryCheck {
    Pending,
    Complete,
}

enum Command {
    Setup,
    Profile,
    #[cfg(feature = "headless-xiao")]
    AdminProfile,
    SelectSaved,
    Recover,
    Control(ControlProbe),
    WatchMap(WatchMode),
    StopMap,
}

#[derive(Clone, Copy)]
enum WatchMode {
    Autonomous,
    Map,
    Direct,
    Derp,
    Paths,
    UdpRx,
    TcpDirect(bool),
    TcpDerp(bool),
    Socks(control::tunnel::Mode, SocksMode),
}

impl WatchMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Autonomous => "AUTO",
            Self::Map => "MAP",
            Self::Direct => "DIRECT",
            Self::Derp => "DERP",
            Self::Paths => "PATHS",
            Self::UdpRx => "UDP RX",
            Self::TcpDirect(_) | Self::TcpDerp(_) => "TCP",
            Self::Socks(..) => "SOCKS",
        }
    }
}

enum WatchEnd {
    StationDown,
    Input(Command),
    Finished {
        received_map: Option<Instant>,
        retry_start: retry::RetryStart,
        network_failure: bool,
    },
    RefreshTime,
    SwitchServiceProfile(usize),
}

struct Autonomous {
    at: Instant,
    backoff: retry::ControlBackoff,
    overlay_poll: RunnerPoll,
    clock: Option<clock_refresh::RefreshClock>,
    discovery: Option<Discovery>,
    prefer_tls: bool,
    failures: retry::Failures,
    service_switch: service_retry::SwitchCooldown,
}

impl Autonomous {
    fn now() -> Self {
        static OVERLAY_WAKE: RunnerWakeSlot = RunnerWakeSlot::new();
        Self {
            at: Instant::now(),
            backoff: retry::ControlBackoff::default(),
            overlay_poll: OVERLAY_WAKE.take(),
            clock: None,
            discovery: None,
            prefer_tls: false,
            failures: retry::Failures::default(),
            service_switch: service_retry::SwitchCooldown::default(),
        }
    }

    fn restart(&mut self) {
        self.at = Instant::now();
        self.backoff = retry::ControlBackoff::default();
        self.prefer_tls = false;
        self.failures = retry::Failures::default();
    }

    fn back_off(&mut self, received_map: Option<Instant>, retry_start: retry::RetryStart) {
        if received_map.is_some() {
            self.prefer_tls = true;
        }
        let age_secs = received_map.map(|began| began.elapsed().as_secs());
        let delay_secs = self.backoff.next_delay(age_secs, retry_start);
        if delay_secs == 0 {
            esp_println::println!("TAILTEC CONTROL IMMEDIATE RETRY");
        }
        self.at = Instant::now().saturating_add(Duration::from_secs(delay_secs));
    }

    fn next_network(
        &mut self,
        received_map: Option<Instant>,
        retry_start: retry::RetryStart,
        network_failure: bool,
        profile_index: usize,
        profiles: Option<&Profiles>,
    ) -> Option<State> {
        self.back_off(received_map, retry_start);
        let count = station_profiles(profiles).count();
        let next = self
            .failures
            .next_profile(network_failure, profile_index, count)?;
        esp_println::println!("TAILTEC WIFI SWITCH AFTER CONTROL FAILURES");
        self.restart();
        Some(State::Reconnecting(Retry {
            reason: Reconnect::Control,
            profile_index: next,
            at: Instant::now().saturating_add(RETRY_DELAY),
        }))
    }

    async fn prepare_clock(&mut self, stack: Stack<'_>) -> Result<(u64, Instant), &'static str> {
        if let Some(anchor) = self.clock.as_ref().map(clock_refresh::RefreshClock::anchor)
            && anchor.1.elapsed() < clock_refresh::MAX_AGE
        {
            return Ok(anchor);
        }
        let anchor = clock_sync::fetch(stack).await?;
        self.clock = Some(clock_refresh::RefreshClock::new(anchor));
        esp_println::println!("TAILTEC AUTO TIME OK");
        Ok(anchor)
    }

    async fn prepare_request<'a>(
        &mut self,
        stack: Stack<'_>,
        identity: Option<&'a identity::DeviceIdentity>,
    ) -> Result<(&'a identity::DeviceIdentity, WatchRequest), &'static str> {
        Timer::at(self.at).await;
        let identity = identity.ok_or("identity")?;
        let clock = self.prepare_clock(stack).await?;
        if self.discovery.is_none() {
            self.discovery = Some(control::direct::new_discovery()?);
        }
        Ok((
            identity,
            WatchRequest {
                clock,
                peer: None,
                tcp_port: SOCKS_PORT,
                udp_rx: None,
            },
        ))
    }
}

struct WatchRequest {
    clock: (u64, Instant),
    peer: Option<Ipv4Addr>,
    tcp_port: u16,
    udp_rx: Option<(u16, [u8; 16])>,
}

#[derive(Clone, Copy)]
enum ControlProbe {
    Key,
    Noise,
    Register,
    Map,
}

impl ControlProbe {
    const fn label(self) -> &'static str {
        match self {
            Self::Key => "CONTROL",
            Self::Noise => "NOISE",
            Self::Register => "REGISTER",
            Self::Map => "MAP",
        }
    }
}

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "Bounded control and UDP packet storage lives in one statically allocated Embassy task."
)]
pub async fn check(
    device: WIFI<'_>,
    flash: FlashStorage<'_>,
    mut rx: Serial<'_>,
    services: &Services,
    watchdog: Rwdt,
    #[cfg(feature = "xiao-wifi-cpu1")] boot: crate::reboot::Boot,
) {
    static STATION_WAKE: RunnerWakeSlot = RunnerWakeSlot::new();
    let config = ControllerConfig::default()
        // Cap vendor-owned frames at one full tunnel TCP receive burst.
        .with_dynamic_rx_buf_num(20)
        .with_rx_queue_size(crate::control::direct::WIFI_RX_QUEUE)
        .with_tx_queue_size(16);
    #[cfg(feature = "xiao-psram-adaptive-cap64")]
    let config = {
        // Keep the native RX Block Ack window (six frames) below both RX
        // limits. Match the application queues to the native dynamic pools.
        const FRAMES: u8 = 8;
        esp_println::println!(
            "TAILTEC WIFI BUFFERS static_rx={} dynamic_rx={} dynamic_tx={}",
            FRAMES,
            FRAMES,
            FRAMES
        );
        config
            .with_static_rx_buf_num(FRAMES)
            .with_dynamic_rx_buf_num(u16::from(FRAMES))
            .with_rx_queue_size(usize::from(FRAMES))
            .with_dynamic_tx_buf_num(u16::from(FRAMES))
            .with_tx_queue_size(usize::from(FRAMES))
    };
    #[cfg(feature = "xiao-wifi-cpu1")]
    let config = crate::wifi_cpu1::configure(config, boot);
    let Ok(mut radio) = WifiController::new(device, config) else {
        esp_println::println!("TAILTEC ERROR BOOT radio");
        #[cfg(not(feature = "headless-xiao"))]
        services.ui.status(Status::Idle);
        #[cfg(not(feature = "headless-xiao"))]
        services.ui.error("Radio setup failed");
        return;
    };
    let Some(interface) = Interface::try_station() else {
        esp_println::println!("TAILTEC ERROR BOOT station");
        #[cfg(not(feature = "headless-xiao"))]
        services.ui.status(Status::Idle);
        #[cfg(not(feature = "headless-xiao"))]
        services.ui.error("Station unavailable");
        return;
    };
    #[cfg(not(feature = "headless-xiao"))]
    let mac = interface.mac_address();
    // DHCP, DNS, the live map, both transports, Roughtime, and SOCKS egress.
    let mut resources =
        StackResources::<{ 6 + crate::network_status::SOCKS_CAPACITY as usize }>::new();
    let driver = BudgetedStation {
        interface,
        rx_left: control::direct::STATION_RX_PER_POLL,
    };
    let config = Config::dhcpv4(DhcpConfig::default());
    let seed = random_seed();
    #[cfg(feature = "xiao-psram-cap32")]
    let mut station_slot = crate::psram_capacity::STATION.lease();
    #[cfg(feature = "xiao-psram-cap32")]
    let mut extended = station_slot.as_mut().map(|slot| {
        use crate::psram_capacity::{Placed, StationResources, fallback};
        Placed::<StationResources>::stack(slot.storage())
            .unwrap_or_else(|| fallback("station resource size"))
    });
    #[cfg(feature = "xiao-psram-cap32")]
    let (stack, mut runner) = match extended.as_mut() {
        Some(extended) => embassy_net::new(driver, config, extended.get_mut(), seed),
        None => embassy_net::new(driver, config, &mut resources, seed),
    };
    #[cfg(not(feature = "xiao-psram-cap32"))]
    let (stack, mut runner) = embassy_net::new(driver, config, &mut resources, seed);
    let mut runner = pin!(runner.run());
    let mut station = pin!(serve(
        &mut radio,
        stack,
        &mut rx,
        flash,
        #[cfg(not(feature = "headless-xiao"))]
        mac,
        services,
    ));
    let mut runner_poll = STATION_WAKE.take();
    let runner_poll = runner_poll.lease();
    join3(
        poll_fn(|cx| {
            runner_poll.defer();
            poll_watch(station.as_mut(), cx)
        }),
        watch_station(stack, watchdog),
        poll_fn(|cx| profile_poll!(STATION, runner_poll.poll(runner.as_mut(), cx.waker()))),
    )
    .await;
}

// Let the application drain its UDP socket between batches from the radio.
// The native Wi-Fi queue still holds packets for the next runner poll.
struct BudgetedStation {
    interface: Interface,
    rx_left: usize,
}

impl Driver for BudgetedStation {
    type RxToken<'a> = <Interface as Driver>::RxToken<'a>;
    type TxToken<'a> = <Interface as Driver>::TxToken<'a>;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_left == 0 {
            cx.waker().wake_by_ref();
            return None;
        }
        let tokens = Driver::receive(&mut self.interface, cx)?;
        self.rx_left = self.rx_left.saturating_sub(1);
        Some(tokens)
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        Driver::transmit(&mut self.interface, cx)
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        // Embassy calls link_state after polling ingress and egress.
        self.rx_left = control::direct::STATION_RX_PER_POLL;
        Driver::link_state(&mut self.interface, cx)
    }

    fn capabilities(&self) -> Capabilities {
        Driver::capabilities(&self.interface)
    }

    fn hardware_address(&self) -> HardwareAddress {
        Driver::hardware_address(&self.interface)
    }
}

async fn watch_station(stack: Stack<'_>, mut watchdog: Rwdt) -> ! {
    loop {
        // Sample both the radio link and DHCP even while a command owns the station.
        network_status::set_wifi_ready(stack.is_link_up() && stack.is_config_up());
        // A blocked station poll or failed Wi-Fi initialization leaves the hardware armed.
        watchdog.feed();
        Timer::after_millis(250).await;
    }
}

#[cfg(not(feature = "headless-xiao"))]
async fn sample_rssi(radio: &WifiController<'_>, stack: Stack<'_>, ui: &Ui) -> Infallible {
    loop {
        ui.sample_rssi.wait().await;
        let rssi = if stack.is_link_up() {
            radio.rssi().ok()
        } else {
            None
        };
        ui.rssi.set(rssi);
    }
}

async fn wait_station_down(stack: Stack<'_>) {
    select(stack.wait_link_down(), stack.wait_config_down()).await;
}

fn station_time() -> core::time::Duration {
    core::time::Duration::from_micros(Instant::now().as_micros())
}

#[cfg(feature = "headless-xiao")]
async fn station_until_stable(
    stack: Stack<'_>,
    recovery: &mut Recovery,
    healthy_since: &mut Option<Instant>,
) {
    if let Some(since) = *healthy_since {
        let deadline = since.saturating_add(Duration::from_secs(STABLE_PERIOD.as_secs()));
        if matches!(
            select(wait_station_down(stack), Timer::at(deadline)).await,
            Either::Second(())
        ) {
            *recovery = recovery.observed_link(core::time::Duration::from_micros(
                since.elapsed().as_micros(),
            ));
            *healthy_since = None;
            esp_println::println!("TAILTEC WIFI {} STABLE", Instant::now().as_millis());
            wait_station_down(stack).await;
        }
    } else {
        wait_station_down(stack).await;
    }
}

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "Bounded control and UDP packet storage lives in one statically allocated Embassy task."
)]
#[allow(
    clippy::too_many_lines,
    reason = "The supervisor owns station resources and polls each state's future separately."
)]
async fn serve(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    flash: FlashStorage<'_>,
    #[cfg(not(feature = "headless-xiao"))] mac: [u8; 6],
    services: &Services,
) {
    let (identity, mut storage, mut profiles) = {
        let mut loading = pin!(boot_storage::load(flash));
        poll_fn(|cx| poll_watch(loading.as_mut(), cx)).await
    };
    let mut state = boot_state(profiles.as_ref(), services);
    let mut watch_mode = WatchMode::Autonomous;
    let mut autonomous = Autonomous::now();
    #[cfg(feature = "headless-xiao")]
    let mut recovery = Recovery::default();
    #[cfg(feature = "headless-xiao")]
    let mut sweep_request = None;
    #[cfg(feature = "headless-xiao")]
    let mut healthy_since = None;
    #[cfg(feature = "headless-xiao")]
    let mut diagnostic = RecoveryCheck::Complete;
    'station: loop {
        let command = match state {
            State::Idle => {
                #[cfg(not(feature = "headless-xiao"))]
                services.ui.status(Status::Idle);
                read_input(rx, state, services).await
            }
            #[cfg(feature = "headless-xiao")]
            State::Provisioning => {
                state = resume(profiles.as_ref());
                continue;
            }
            #[cfg(not(feature = "headless-xiao"))]
            State::Provisioning => {
                let result = {
                    let mut setup = pin!(provision(
                        radio,
                        stack,
                        storage.as_mut(),
                        rx,
                        mac,
                        services,
                        &mut profiles
                    ));
                    poll_fn(|cx| poll_watch(setup.as_mut(), cx)).await
                };
                match result {
                    Ok(Some((saved, index))) => {
                        profiles = Some(saved);
                        state = State::Connected(index);
                    }
                    result => {
                        if let Err(error) = result {
                            #[cfg(not(feature = "headless-xiao"))]
                            services.ui.error(error);
                            esp_println::println!("TAILTEC ERROR PROVISIONING {}", error);
                        }
                        state = resume(profiles.as_ref());
                    }
                }
                continue;
            }
            State::Connected(index) => 'connected: {
                #[cfg(not(feature = "headless-xiao"))]
                services.ui.status(Status::Connected);
                #[cfg(feature = "headless-xiao")]
                if matches!(diagnostic, RecoveryCheck::Pending) {
                    let result = select3(
                        station_until_stable(stack, &mut recovery, &mut healthy_since),
                        read_input(rx, state, services),
                        probe_station(stack),
                    )
                    .await;
                    diagnostic = RecoveryCheck::Complete;
                    match result {
                        Either3::First(()) => {
                            esp_println::println!("TAILTEC ERROR RECOVERY Wi-Fi");
                            state = station_lost(index);
                            autonomous.restart();
                        }
                        Either3::Second(command) => {
                            diagnostic = RecoveryCheck::Pending;
                            break 'connected command;
                        }
                        Either3::Third(Ok(())) => esp_println::println!("TAILTEC OK RECOVERY"),
                        Either3::Third(Err(error)) => {
                            esp_println::println!("TAILTEC ERROR RECOVERY {}", error);
                        }
                    }
                    continue 'station;
                }

                let mode = core::mem::replace(&mut watch_mode, WatchMode::Autonomous);
                let end = {
                    let mut watch = pin!(watch_map(
                        stack,
                        rx,
                        mode,
                        services,
                        identity.as_ref(),
                        &mut autonomous,
                        WatchStation {
                            index,
                            profile_count: station_profiles(profiles.as_ref()).count(),
                        },
                    ));
                    let watch = poll_fn(|cx| poll_watch(watch.as_mut(), cx));
                    #[cfg(feature = "headless-xiao")]
                    let end = match select(
                        station_until_stable(stack, &mut recovery, &mut healthy_since),
                        watch,
                    )
                    .await
                    {
                        Either::First(()) => {
                            services.map.stop(false);
                            WatchEnd::StationDown
                        }
                        Either::Second(end) => end,
                    };
                    #[cfg(not(feature = "headless-xiao"))]
                    let end = match select(watch, sample_rssi(radio, stack, &services.ui)).await {
                        Either::First(end) => end,
                        Either::Second(never) => match never {},
                    };
                    end
                };
                match end {
                    WatchEnd::StationDown => {
                        state = station_lost(index);
                        autonomous.restart();
                        continue 'station;
                    }
                    WatchEnd::Input(command) => break 'connected command,
                    WatchEnd::SwitchServiceProfile(profile_index) => {
                        esp_println::println!("TAILTEC WIFI SWITCH AFTER ROUTE FAILURES");
                        autonomous.service_switch =
                            service_retry::SwitchCooldown::after_switch(station_time());
                        autonomous.restart();
                        state = State::Reconnecting(Retry {
                            reason: Reconnect::Control,
                            profile_index,
                            at: Instant::now().saturating_add(RETRY_DELAY),
                        });
                        continue 'station;
                    }
                    WatchEnd::Finished {
                        received_map,
                        retry_start,
                        network_failure,
                    } if matches!(mode, WatchMode::Autonomous) => {
                        state = autonomous
                            .next_network(
                                received_map,
                                retry_start,
                                network_failure,
                                index,
                                profiles.as_ref(),
                            )
                            .unwrap_or(state);
                        continue 'station;
                    }
                    WatchEnd::Finished { .. } | WatchEnd::RefreshTime => {
                        autonomous.restart();
                        continue 'station;
                    }
                }
            }
            #[cfg(feature = "headless-xiao")]
            State::Reconnecting(retry) => {
                healthy_since = None;
                let profiles = profiles.as_ref();
                if sweep_request != Some(retry) {
                    recovery = recovery.begin(
                        retry.profile_index,
                        station_profiles(profiles).count(),
                        core::time::Duration::from_micros(retry.at.as_micros()),
                    );
                    sweep_request = Some(retry);
                }
                match recovery.action(station_time()) {
                    Action::NoProfiles => {
                        state = State::Idle;
                        continue;
                    }
                    Action::WaitUntil(at) => {
                        let micros = u64::try_from(at.as_micros()).unwrap_or(u64::MAX);
                        match select(
                            Timer::at(Instant::from_micros(micros)),
                            read_input(rx, state, services),
                        )
                        .await
                        {
                            Either::First(()) => continue,
                            Either::Second(command) => command,
                        }
                    }
                    Action::Restart(index) => {
                        let began = station_time();
                        // This transition and its outcome are synchronous under the station owner.
                        // USB can cancel a wait, including association, but cannot split restart.
                        recovery = recovery.restarted(began, restart_station(radio, stack, index));
                        continue;
                    }
                    Action::Associate(index) => {
                        let Some(profile) = station_profiles(profiles).nth(index) else {
                            state = State::Idle;
                            continue;
                        };
                        esp_println::println!(
                            "TAILTEC WIFI {} TRY profile={}",
                            Instant::now().as_millis(),
                            index
                        );
                        let mut attempt = pin!(reconnect(radio, stack, profile));
                        match select(
                            poll_fn(|cx| poll_watch(attempt.as_mut(), cx)),
                            read_input(rx, state, services),
                        )
                        .await
                        {
                            Either::First(Ok(())) => {
                                recovery = recovery.dhcp_up();
                                sweep_request = None;
                                healthy_since = Some(Instant::now());
                                if matches!(retry.reason, Reconnect::Diagnostic) {
                                    diagnostic = RecoveryCheck::Pending;
                                }
                                report_station_connected(retry.reason);
                                state = State::Connected(index);
                                continue;
                            }
                            Either::First(Err(error)) => {
                                let before = recovery.sweep_failures();
                                let now = station_time();
                                esp_println::println!(
                                    "TAILTEC WIFI {} FAIL profile={} phase={}",
                                    now.as_millis(),
                                    index,
                                    error.label()
                                );
                                recovery = recovery.attempt_failed(error, now);
                                if recovery.sweep_failures() != before
                                    && let Action::WaitUntil(at) = recovery.action(now)
                                {
                                    esp_println::println!(
                                        "TAILTEC WIFI {} SWEEP failed={} pause_ms={}",
                                        now.as_millis(),
                                        recovery.sweep_failures(),
                                        at.saturating_sub(now).as_millis()
                                    );
                                }
                                continue;
                            }
                            Either::Second(command) => command,
                        }
                    }
                }
            }
            #[cfg(not(feature = "headless-xiao"))]
            State::Reconnecting(retry) => {
                services.ui.status(match retry.reason {
                    Reconnect::Boot => Status::Connecting,
                    Reconnect::Recovery | Reconnect::Diagnostic | Reconnect::Control => {
                        Status::Recovering
                    }
                });
                let mut attempt = pin!(reconnect(
                    radio,
                    stack,
                    profiles.as_ref(),
                    retry,
                    #[cfg(not(feature = "headless-xiao"))]
                    &services.ui,
                ));
                match select(
                    poll_fn(|cx| poll_watch(attempt.as_mut(), cx)),
                    read_input(rx, state, services),
                )
                .await
                {
                    Either::First(next) => {
                        state = next;
                        continue;
                    }
                    Either::Second(command) => command,
                }
            }
        };

        autonomous.restart();
        #[cfg(feature = "headless-xiao")]
        if let (State::Connected(index), Command::Control(probe)) = (state, &command) {
            let mut probe = pin!(check_control(
                stack,
                rx,
                *probe,
                identity.as_ref(),
                &services.map
            ));
            if matches!(
                select(
                    station_until_stable(stack, &mut recovery, &mut healthy_since),
                    poll_fn(|cx| poll_watch(probe.as_mut(), cx)),
                )
                .await,
                Either::First(())
            ) {
                state = station_lost(index);
            }
            continue;
        }
        let mut dispatch = pin!(dispatch_command(
            command,
            radio,
            stack,
            rx,
            storage.as_mut(),
            &mut profiles,
            state,
            services,
            identity.as_ref(),
            &mut watch_mode,
        ));
        let outcome = poll_fn(|cx| poll_watch(dispatch.as_mut(), cx)).await;
        state = outcome.state();
        #[cfg(feature = "headless-xiao")]
        if matches!(outcome, CommandOutcome::ProfileAttempt(_)) {
            sweep_request = None;
            if matches!(state, State::Connected(_)) {
                recovery = recovery.dhcp_up();
                healthy_since = Some(Instant::now());
            }
        }
    }
}

enum CommandOutcome {
    State(State),
    ProfileAttempt(State),
}

impl CommandOutcome {
    const fn state(&self) -> State {
        match *self {
            Self::State(state) | Self::ProfileAttempt(state) => state,
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "UART commands borrow individual station resources from the supervisor."
)]
#[allow(
    clippy::large_futures,
    reason = "Wi-Fi command futures share storage in the static station task."
)]
async fn dispatch_command(
    command: Command,
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    storage: Option<&mut Storage<'_>>,
    profiles: &mut Option<Profiles>,
    state: State,
    services: &Services,
    identity: Option<&identity::DeviceIdentity>,
    watch_mode: &mut WatchMode,
) -> CommandOutcome {
    if matches!(command, Command::Profile | Command::Recover)
        || (!cfg!(feature = "headless-xiao") && matches!(command, Command::Setup))
    {
        services.map.stop(false);
    }
    let next = match command {
        Command::Setup => {
            #[cfg(feature = "headless-xiao")]
            {
                esp_println::println!("TAILTEC ERROR PROVISIONING use USB profile command");
                state
            }
            #[cfg(not(feature = "headless-xiao"))]
            State::Provisioning
        }
        Command::Profile => {
            let Some(profile) = read_profile(rx).await else {
                return CommandOutcome::State(state);
            };
            #[cfg(not(feature = "headless-xiao"))]
            services.ui.status(Status::Testing);
            let result = check_and_save(radio, stack, storage, profile).await;
            let next = save_profile_result(result, profiles, state, services);
            if matches!(next, State::Idle) {
                let _ = disconnect(radio).await;
            }
            return CommandOutcome::ProfileAttempt(next);
        }
        #[cfg(feature = "headless-xiao")]
        Command::AdminProfile => {
            use crate::admin::ProfileRequest;
            use tailtec_core::admin::ProfileOutcome;

            let Some(ProfileRequest { profile, receipt }) = crate::admin::take_profile() else {
                return CommandOutcome::State(state);
            };
            services.map.stop(false);
            let result = check_and_save(radio, stack, storage, profile).await;
            receipt.finish(if result.is_ok() {
                ProfileOutcome::Saved
            } else {
                ProfileOutcome::Failed
            });
            let next = save_profile_result(result, profiles, state, services);
            if matches!(next, State::Idle) {
                let _ = disconnect(radio).await;
            }
            return CommandOutcome::ProfileAttempt(next);
        }
        Command::SelectSaved => {
            return select_saved_network(radio, stack, rx, profiles.as_ref(), state, services)
                .await;
        }
        Command::Recover => {
            #[cfg(feature = "headless-xiao")]
            {
                request_recovery(state)
            }
            #[cfg(not(feature = "headless-xiao"))]
            {
                request_recovery(radio, state).await
            }
        }
        Command::Control(probe) => {
            check_control(stack, rx, probe, identity, &services.map).await;
            state
        }
        Command::WatchMap(mode) => {
            *watch_mode = mode;
            state
        }
        Command::StopMap => state,
    };
    CommandOutcome::State(next)
}

fn save_profile_result(
    result: Result<(Profiles, usize), &'static str>,
    profiles: &mut Option<Profiles>,
    state: State,
    services: &Services,
) -> State {
    #[cfg(feature = "headless-xiao")]
    let _ = services;
    match result {
        Ok((saved, index)) => {
            *profiles = Some(saved);
            esp_println::println!("TAILTEC OK DHCP DNS TCP HTTP");
            State::Connected(index)
        }
        Err(error) => {
            #[cfg(not(feature = "headless-xiao"))]
            services.ui.error(error);
            esp_println::println!("TAILTEC ERROR {}", error);
            if matches!(state, State::Reconnecting(_)) {
                state
            } else {
                resume(profiles.as_ref())
            }
        }
    }
}

fn boot_state(profiles: Option<&Profiles>, services: &Services) -> State {
    #[cfg(feature = "headless-xiao")]
    let _ = services;
    if station_profiles(profiles).next().is_some() {
        return State::Reconnecting(Retry::now(Reconnect::Boot));
    }
    match profiles {
        #[cfg(feature = "headless-xiao")]
        Some(_) => State::Idle,
        #[cfg(not(feature = "headless-xiao"))]
        Some(_) => {
            esp_println::println!("TAILTEC BOOT NO PROFILES");
            State::Provisioning
        }
        None => {
            esp_println::println!("TAILTEC ERROR BOOT storage");
            #[cfg(not(feature = "headless-xiao"))]
            services.ui.error("Wi-Fi storage error");
            State::Idle
        }
    }
}

#[cfg(feature = "headless-xiao")]
fn request_recovery(state: State) -> State {
    if let State::Connected(index) = state {
        esp_println::println!("TAILTEC RECOVERY DOWN");
        return State::Reconnecting(Retry {
            profile_index: index,
            ..Retry::now(Reconnect::Diagnostic)
        });
    }
    if matches!(state, State::Idle) {
        esp_println::println!("TAILTEC ERROR RECOVERY profile");
    }
    state
}

#[cfg(not(feature = "headless-xiao"))]
async fn request_recovery(radio: &mut WifiController<'_>, state: State) -> State {
    match state {
        State::Idle => esp_println::println!("TAILTEC ERROR RECOVERY profile"),
        State::Connected(index) => match disconnect(radio).await {
            Ok(()) => {
                esp_println::println!("TAILTEC RECOVERY DOWN");
                return State::Reconnecting(Retry {
                    profile_index: index,
                    ..Retry::now(Reconnect::Diagnostic)
                });
            }
            Err(error) => esp_println::println!("TAILTEC ERROR RECOVERY {}", error),
        },
        State::Provisioning | State::Reconnecting(_) => (),
    }
    state
}

fn station_lost(index: usize) -> State {
    esp_println::println!("TAILTEC RECOVERY DOWN");
    State::Reconnecting(Retry {
        profile_index: index,
        ..Retry::now(Reconnect::Recovery)
    })
}

fn report_station_connected(reason: Reconnect) {
    match reason {
        Reconnect::Boot => esp_println::println!("TAILTEC OK BOOT DHCP"),
        Reconnect::Recovery => esp_println::println!("TAILTEC OK RECOVERY DHCP"),
        Reconnect::Diagnostic => {
            #[cfg(feature = "headless-xiao")]
            esp_println::println!("TAILTEC OK RECOVERY DHCP");
            #[cfg(not(feature = "headless-xiao"))]
            esp_println::println!("TAILTEC OK RECOVERY");
        }
        Reconnect::Control => esp_println::println!("TAILTEC OK WIFI SWITCH DHCP"),
    }
}

fn resume(profiles: Option<&Profiles>) -> State {
    if station_profiles(profiles).next().is_some() {
        State::Reconnecting(Retry::now(Reconnect::Recovery))
    } else {
        State::Idle
    }
}

#[cfg(feature = "headless-xiao")]
async fn read_input(rx: &mut Serial<'_>, state: State, _: &Services) -> Command {
    match select(crate::admin::wait_profile(), read_command(rx, state)).await {
        Either::First(()) => Command::AdminProfile,
        Either::Second(command) => command,
    }
}

#[cfg(not(feature = "headless-xiao"))]
async fn read_input(rx: &mut Serial<'_>, state: State, services: &Services) -> Command {
    match select(services.ui.setup.wait(), read_command(rx, state)).await {
        Either::First(()) => Command::Setup,
        Either::Second(command) => command,
    }
}

#[cfg_attr(
    feature = "headless-xiao",
    allow(
        dead_code,
        reason = "The XIAO supervisor does not allocate or run the Heltec portal future."
    )
)]
async fn provision(
    radio: &mut WifiController<'_>,
    station: Stack<'_>,
    mut storage: Option<&mut Storage<'_>>,
    rx: &mut Serial<'_>,
    mac: [u8; 6],
    services: &Services,
    profiles: &mut Option<Profiles>,
) -> Result<Option<(Profiles, usize)>, &'static str> {
    #[cfg(feature = "headless-xiao")]
    let _ = services;
    if cfg!(feature = "headless-xiao") {
        return Err("setup unavailable");
    }
    let credentials = Credentials::new(mac).ok_or("setup randomness")?;
    let ap_config = credentials.config()?;
    let deadline = Instant::now().saturating_add(SETUP_TIMEOUT);
    disconnect(radio).await?;
    let mut previous_failed = false;

    let outcome = loop {
        if Instant::now() >= deadline {
            break Ok(None);
        }
        if let Err(error) = radio.set_config(&ap_config) {
            esp_println::println!("TAILTEC WIFI setup {:?}", error);
            break Err("setup access point");
        }
        #[cfg(not(feature = "headless-xiao"))]
        services
            .ui
            .status(Status::Setup(credentials.clone(), previous_failed));
        esp_println::println!("TAILTEC PROVISIONING READY");
        let profile = match listen_for_profile(
            rx,
            previous_failed,
            deadline,
            storage.as_deref_mut(),
            profiles,
        )
        .await
        {
            Ok(Some(profile)) => profile,
            Ok(None) => break Ok(None),
            Err(error) => break Err(error),
        };
        #[cfg(not(feature = "headless-xiao"))]
        services.ui.status(Status::Testing);
        match check_and_save(radio, station, storage.as_deref_mut(), profile).await {
            Ok(saved) => {
                esp_println::println!("TAILTEC OK DHCP DNS TCP HTTP");
                esp_println::println!("TAILTEC OK PROVISIONING");
                return Ok(Some(saved));
            }
            Err(error) => {
                #[cfg(not(feature = "headless-xiao"))]
                services.ui.error(error);
                previous_failed = true;
                esp_println::println!("TAILTEC ERROR {}", error);
            }
        }
    };

    // A probe whose flash write failed can still be connected to the candidate network.
    let stopped = disconnect(radio).await;
    // Switching out of AP mode closes the radio network on expiry or a service failure.
    if let Err(error) = radio.set_config(&wifi::Config::Station(StationConfig::default())) {
        esp_println::println!("TAILTEC WIFI stop setup {:?}", error);
        return Err("setup stop");
    }
    esp_println::println!("TAILTEC PROVISIONING CLOSED");
    outcome.and_then(|value| stopped.map(|()| value))
}

async fn listen_for_profile(
    rx: &mut Serial<'_>,
    previous_failed: bool,
    deadline: Instant,
    storage: Option<&mut Storage<'_>>,
    profiles: &mut Option<Profiles>,
) -> Result<Option<Profile>, &'static str> {
    let interface = Interface::try_access_point().ok_or("setup interface")?;
    // Embassy reserves a DNS socket even for a static-address stack. Setup adds HTTP and DHCP.
    let mut resources = StackResources::<3>::new();
    let seed = random_seed();
    let (stack, mut runner) = embassy_net::new(
        interface,
        Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(dhcp::SERVER_ADDRESS, dhcp::PREFIX_LEN),
            gateway: None,
            dns_servers: heapless::Vec::new(),
        }),
        &mut resources,
        seed,
    );
    let has_profiles = Cell::new(profiles.as_ref().is_some_and(|saved| !saved.is_empty()));
    let services = select4(
        Timer::at(deadline),
        portal::serve(stack, previous_failed, storage, profiles, &has_profiles),
        dhcp::serve(stack),
        read_usb_setup_profile(rx, &has_profiles),
    );
    match select(services, runner.run()).await {
        Either::First(Either4::First(())) => Ok(None),
        Either::First(Either4::Second(profile) | Either4::Fourth(profile)) => Ok(Some(profile)),
        Either::First(Either4::Third(result)) => result.and(Err("setup DHCP stopped")),
        Either::Second(never) => match never {},
    }
}

async fn read_usb_setup_profile(rx: &mut Serial<'_>, has_profiles: &Cell<bool>) -> Profile {
    loop {
        match read_command(rx, State::Provisioning).await {
            Command::Recover => esp_println::println!("TAILTEC ERROR RECOVERY profile"),
            Command::SelectSaved => {
                let reason = if has_profiles.get() {
                    "setup active"
                } else {
                    "profile not saved"
                };
                esp_println::println!("TAILTEC ERROR WIFI PROFILE {}", reason);
            }
            Command::Profile => {
                if let Some(profile) = read_profile(rx).await {
                    return profile;
                }
            }
            Command::Control(_) | Command::Setup | Command::WatchMap(_) | Command::StopMap => (),
            // Admin requests are received by the station supervisor, not the legacy USB reader.
            #[cfg(feature = "headless-xiao")]
            Command::AdminProfile => (),
        }
    }
}

pub fn random_seed() -> u64 {
    let rng = Rng::new();
    (u64::from(rng.random()) << 32) | u64::from(rng.random())
}

async fn select_saved_network(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    profiles: Option<&Profiles>,
    state: State,
    services: &Services,
) -> CommandOutcome {
    let result = read_saved_ssid(rx).await.and_then(|ssid| {
        if !cfg!(feature = "headless-xiao") && profiles.is_none() {
            return Err("storage");
        }
        station_profiles(profiles)
            .enumerate()
            .find(|(_, (saved_ssid, _))| *saved_ssid == ssid.as_str())
            .ok_or("profile not saved")
    });
    let (index, profile) = match result {
        Ok(profile) => profile,
        Err(error) => {
            esp_println::println!("TAILTEC ERROR WIFI PROFILE {}", error);
            return CommandOutcome::State(state);
        }
    };
    services.map.stop(false);
    #[cfg(not(feature = "headless-xiao"))]
    services.ui.status(Status::Testing);
    let result = configure_and_probe(radio, stack, profile)
        .await
        .and_then(|()| stack.config_v4().ok_or("DHCP"));
    let next = match result {
        Ok(config) => {
            esp_println::println!("TAILTEC OK WIFI PROFILE {}", config.address.address());
            State::Connected(index)
        }
        Err(error) => {
            #[cfg(not(feature = "headless-xiao"))]
            services.ui.error(error);
            esp_println::println!("TAILTEC ERROR WIFI PROFILE {}", error);
            resume(profiles)
        }
    };
    CommandOutcome::ProfileAttempt(next)
}

async fn read_saved_ssid(rx: &mut Serial<'_>) -> Result<String<32>, &'static str> {
    let rx = rx.as_mut().ok_or("UART")?;
    let mut field = [0; 32];
    rx.read_buffered(&mut field).map_err(|_| "UART")?;
    esp_println::println!("TAILTEC WIFI PROFILE READY");
    with_timeout(Duration::from_secs(5), rx.read_exact_async(&mut field))
        .await
        .map_err(|_| "SSID")?
        .map_err(|_| "UART")?;
    let ssid = core::str::from_utf8(&field)
        .map_err(|_| "SSID")?
        .trim_end_matches('\0');
    if ssid.is_empty() || ssid.contains('\0') {
        return Err("SSID");
    }
    String::try_from(ssid).map_err(|_| "SSID")
}

async fn check_and_save(
    radio: &mut WifiController<'_>,
    station: Stack<'_>,
    storage: Option<&mut Storage<'_>>,
    profile: Profile,
) -> Result<(Profiles, usize), &'static str> {
    let store = storage.ok_or("storage")?;
    configure_and_probe(radio, station, (profile.ssid(), profile.password())).await?;
    let ssid = String::<32>::try_from(profile.ssid()).map_err(|_| "profile")?;
    let saved = store.save(profile).map_err(|error| {
        esp_println::println!("TAILTEC WIFI storage {:?}", error);
        "storage"
    })?;
    let index = saved
        .iter()
        .position(|profile| profile.ssid() == ssid.as_str())
        .ok_or("storage")?;
    Ok((saved, index))
}

#[cfg(feature = "headless-xiao")]
async fn reconnect(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    profile: StationCredentials<'_>,
) -> Result<(), StationAttemptError> {
    configure_station(radio, stack, profile).await
}

#[cfg(not(feature = "headless-xiao"))]
async fn reconnect(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    profiles: Option<&Profiles>,
    retry: Retry,
    #[cfg(not(feature = "headless-xiao"))] ui: &Ui,
) -> State {
    let mut candidates = station_profiles(profiles).skip(retry.profile_index);
    let Some(profile) = candidates.next() else {
        return State::Idle;
    };
    Timer::at(retry.at).await;
    let result = if matches!(retry.reason, Reconnect::Diagnostic) {
        configure_and_probe(radio, stack, profile).await
    } else {
        configure_station(radio, stack, profile)
            .await
            .map_err(StationAttemptError::label)
    };
    match result {
        Ok(()) => {
            report_station_connected(retry.reason);
            State::Connected(retry.profile_index)
        }
        Err(error) => {
            #[cfg(not(feature = "headless-xiao"))]
            ui.error(error);
            match retry.reason {
                Reconnect::Boot => esp_println::println!("TAILTEC RETRY BOOT {}", error),
                Reconnect::Recovery | Reconnect::Diagnostic => {
                    esp_println::println!("TAILTEC RETRY RECOVERY {}", error);
                }
                Reconnect::Control => esp_println::println!("TAILTEC RETRY WIFI SWITCH {}", error),
            }
            let (profile_index, delay_secs) =
                retry::next_station_attempt(retry.profile_index, candidates.next().is_some());
            State::Reconnecting(Retry {
                profile_index,
                at: Instant::now().saturating_add(Duration::from_secs(delay_secs)),
                ..retry
            })
        }
    }
}

async fn read_command(rx: &mut Serial<'_>, state: State) -> Command {
    let Some(rx) = rx else {
        return pending().await;
    };
    loop {
        #[cfg(feature = "headless-xiao")]
        let byte = rx.command_byte().await;
        #[cfg(not(feature = "headless-xiao"))]
        let byte = {
            let mut input = [0];
            match rx.read_async(&mut input).await {
                Ok(1) => {
                    let [byte] = input;
                    byte
                }
                Ok(_) => continue,
                Err(_) => {
                    Timer::after_millis(20).await;
                    continue;
                }
            }
        };
        match byte {
            #[cfg(feature = "xiao-forward-profile")]
            b'p' => crate::forward_profile::report(),
            #[cfg(all(feature = "xiao-wg-dual", not(feature = "xiao-forward-profile")))]
            b'p' => crate::wg_dual::report(),
            #[cfg(feature = "xiao-wifi-rx-stats")]
            b'm' => report_radio_rx(),
            #[cfg(feature = "xiao-memory-diagnostics")]
            b'L' => crate::memory::trials::report_usb(),
            #[cfg(feature = "headless-xiao")]
            b'T' => return Command::Setup,
            b'?' => return Command::Profile,
            b'S' => return Command::SelectSaved,
            b'R' if !matches!(state, State::Reconnecting(_)) => {
                return Command::Recover;
            }
            b'X' => return Command::StopMap,
            b'W' | b'D' | b'P' | b'F' | b'U' | b'E' | b'H' | b'I' | b'J' | b'Y' | b'Z' | b'Q'
            | b'V' | b'A' | b'B' => {
                let mode = match byte {
                    b'W' => WatchMode::Map,
                    b'D' => WatchMode::Direct,
                    b'P' => WatchMode::Derp,
                    b'F' => WatchMode::Paths,
                    b'U' => WatchMode::UdpRx,
                    b'E' => WatchMode::TcpDirect(false),
                    b'H' => WatchMode::TcpDerp(false),
                    b'I' => WatchMode::TcpDirect(true),
                    b'J' => WatchMode::TcpDerp(true),
                    b'Y' => WatchMode::Socks(control::tunnel::Mode::Direct, SocksMode::Standard),
                    b'Q' => WatchMode::Socks(control::tunnel::Mode::Direct, SocksMode::Negative),
                    b'V' => WatchMode::Socks(control::tunnel::Mode::Derp, SocksMode::Negative),
                    b'A' => WatchMode::Socks(control::tunnel::Mode::Direct, SocksMode::Concurrent),
                    b'B' => WatchMode::Socks(control::tunnel::Mode::Derp, SocksMode::Concurrent),
                    _ => WatchMode::Socks(control::tunnel::Mode::Derp, SocksMode::Standard),
                };
                if matches!(state, State::Connected(_)) {
                    return Command::WatchMap(mode);
                }
                esp_println::println!("TAILTEC ERROR {} Wi-Fi", mode.label());
            }
            b'K' | b'N' | b'G' | b'M' => {
                let probe = match byte {
                    b'K' => ControlProbe::Key,
                    b'N' => ControlProbe::Noise,
                    b'G' => ControlProbe::Register,
                    _ => ControlProbe::Map,
                };
                if matches!(state, State::Connected(_)) {
                    return Command::Control(probe);
                }
                // Do not cancel the in-progress connection attempt.
                esp_println::println!("TAILTEC ERROR {} Wi-Fi", probe.label());
            }
            _ => (),
        }
    }
}

async fn check_control(
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    probe: ControlProbe,
    identity: Option<&identity::DeviceIdentity>,
    live: &LiveMap,
) {
    let label = probe.label();
    let result = match read_control_time(stack, rx, label).await {
        Ok((time, received)) => match probe {
            ControlProbe::Key => check_control_key(stack, time, received).await,
            ControlProbe::Noise => check_noise(stack, time, received, identity).await,
            ControlProbe::Register => check_registration(stack, rx, time, received, identity).await,
            ControlProbe::Map => check_map(stack, (time, received), identity, live).await,
        },
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        esp_println::println!("TAILTEC ERROR {} {}", label, error);
    }
}

async fn read_control_time(
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    label: &str,
) -> Result<(u64, Instant), &'static str> {
    if !stack.is_link_up() || !stack.is_config_up() {
        return Err("Wi-Fi");
    }
    let rx = rx.as_mut().ok_or("UART")?;
    let mut field = [0; 8];
    rx.read_buffered(&mut field).map_err(|_| "UART")?;
    esp_println::println!("TAILTEC {} READY", label);
    if !matches!(
        with_timeout(Duration::from_secs(5), rx.read_exact_async(&mut field)).await,
        Ok(Ok(()))
    ) {
        return Err("time");
    }
    let received = Instant::now();
    // Trust the USB host's wall clock for this bench request only.
    let time = u64::from_be_bytes(field);
    if !(1_767_225_600..4_102_444_800).contains(&time) {
        return Err("time");
    }
    Ok((time, received))
}

async fn check_control_key(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
) -> Result<(), &'static str> {
    let before = esp_alloc::HEAP.stats();
    let result = match select(
        stack.wait_link_down(),
        control::check(stack, time, received),
    )
    .await
    {
        Either::First(()) => Err("Wi-Fi"),
        Either::Second(result) => result,
    };
    let after = esp_alloc::HEAP.stats();
    esp_println::println!(
        "TAILTEC CONTROL HEAP total={} used_before={} used_after={} peak_since_boot={}",
        after.size,
        before.current_usage,
        after.current_usage,
        after.max_usage
    );
    let keys = result?;
    esp_println::println!(
        "TAILTEC CONTROL PUBLIC KEY SHA256 {}",
        hex(Sha256::digest(keys.public).into())
    );
    esp_println::println!("TAILTEC OK CONTROL KEY");
    Ok(())
}

async fn check_noise(
    stack: Stack<'_>,
    time: u64,
    received: Instant,
    identity: Option<&identity::DeviceIdentity>,
) -> Result<(), &'static str> {
    let identity = identity.ok_or("identity")?;
    let hash = match select(
        stack.wait_link_down(),
        control::noise::handshake(stack, time, received, identity.machine_private_key()),
    )
    .await
    {
        Either::First(()) => return Err("Wi-Fi"),
        Either::Second(result) => result?,
    };
    esp_println::println!(
        "TAILTEC NOISE MACHINE PUBLIC KEY SHA256 {}",
        hex(Sha256::digest(identity.machine_public_key()).into())
    );
    esp_println::println!(
        "TAILTEC NOISE NODE PUBLIC KEY SHA256 {}",
        hex(Sha256::digest(identity.node_public_key()).into())
    );
    esp_println::println!("TAILTEC NOISE HANDSHAKE HASH {}", hex(hash));
    esp_println::println!("TAILTEC OK NOISE");
    Ok(())
}

async fn check_map(
    stack: Stack<'_>,
    clock: (u64, Instant),
    identity: Option<&identity::DeviceIdentity>,
    live: &LiveMap,
) -> Result<(), &'static str> {
    let identity = identity.ok_or("identity")?;
    let before = esp_alloc::HEAP.stats();
    let result = match select(
        stack.wait_link_down(),
        poll_map(stack, clock, identity, live, MapMode::Snapshot),
    )
    .await
    {
        Either::First(()) => Err("Wi-Fi"),
        Either::Second(result) => result,
    };
    let retained = live
        .with_snapshot(tailtec_core::netmap::MapSnapshot::allocated_bytes)
        .unwrap_or(0);
    live.stop(result.is_ok());
    let after = esp_alloc::HEAP.stats();
    esp_println::println!(
        "TAILTEC MAP HEAP total={} used_before={} used_after={} peak_since_boot={} retained={}",
        after.size,
        before.current_usage,
        after.current_usage,
        after.max_usage,
        retained
    );
    result?;
    esp_println::println!("TAILTEC OK MAP");
    Ok(())
}

#[derive(Clone, Copy)]
struct WatchStation {
    index: usize,
    profile_count: usize,
}

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "Bounded control and UDP packet storage lives in one statically allocated Embassy task."
)]
#[allow(
    clippy::too_many_lines,
    reason = "The watcher owns and polls the map, peer and authenticated clock together."
)]
async fn watch_map(
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    mode: WatchMode,
    services: &Services,
    identity: Option<&identity::DeviceIdentity>,
    autonomous: &mut Autonomous,
    station: WatchStation,
) -> WatchEnd {
    let state = State::Connected(station.index);
    let automatic = matches!(mode, WatchMode::Autonomous);
    let request = if automatic {
        let mut preparing = pin!(autonomous.prepare_request(stack, identity));
        match select3(
            wait_station_down(stack),
            read_input(rx, state, services),
            poll_fn(|cx| poll_watch(preparing.as_mut(), cx)),
        )
        .await
        {
            Either3::First(()) => return WatchEnd::StationDown,
            Either3::Second(command) => return WatchEnd::Input(command),
            Either3::Third(result) => result,
        }
    } else if let Some(identity) = identity {
        read_watch_request(stack, rx, mode)
            .await
            .map(|request| (identity, request))
    } else {
        Err("identity")
    };
    let (identity, request) = match request {
        Ok(pair) => pair,
        Err(error) => return watch_error(services, mode, error, None, retry::RetryStart::Backoff),
    };
    let map_mode = if automatic {
        MapMode::Autonomous {
            prefer_tls: autonomous.prefer_tls,
        }
    } else {
        MapMode::Diagnostic
    };
    if automatic {
        let anchor = request.clock;
        services
            .map
            .refresh_clock(anchor, anchor.1.saturating_add(clock_refresh::MAX_AGE));
    }
    let mut clock = pin!(watch_clock(
        stack,
        autonomous.clock.as_mut().filter(|_| automatic),
        &services.map,
    ));
    let mut map = pin!(poll_map(
        stack,
        request.clock,
        identity,
        &services.map,
        map_mode
    ));
    let peer_watch = PeerWatch {
        discovery: autonomous.discovery.as_ref().filter(|_| automatic),
        overlay_poll: &mut autonomous.overlay_poll,
        service_switch: &autonomous.service_switch,
        station,
    };
    let mut peer = pin!(probe_peer(
        stack, identity, services, mode, request, peer_watch
    ));
    let result = select4(
        select(
            wait_station_down(stack),
            poll_fn(|cx| poll_watch(clock.as_mut(), cx)),
        ),
        read_input(rx, state, services),
        poll_fn(|cx| poll_watch(map.as_mut(), cx)),
        poll_fn(|cx| poll_watch(peer.as_mut(), cx)),
    )
    .await;
    let (received_map, retry_start) = finish_map(
        &services.map,
        match &result {
            Either4::Third(Err(error)) => Some(retry::WatchFailure::Map(error)),
            Either4::Fourth(Err(PeerProbeError::Route(error))) => {
                Some(retry::WatchFailure::Tunnel(error))
            }
            _ => None,
        },
    );
    let finished = WatchEnd::Finished {
        received_map,
        retry_start: retry::RetryStart::Backoff,
        network_failure: false,
    };
    match result {
        Either4::First(Either::First(())) => {
            if !automatic {
                esp_println::println!("TAILTEC ERROR {} Wi-Fi", mode.label());
            }
            WatchEnd::StationDown
        }
        Either4::Second(command) => {
            if !automatic {
                esp_println::println!("TAILTEC MAP STOPPED");
            }
            WatchEnd::Input(command)
        }
        Either4::Third(Err(error)) | Either4::Fourth(Err(PeerProbeError::Route(error))) => {
            watch_error(services, mode, error, received_map, retry_start)
        }
        Either4::Fourth(Err(PeerProbeError::SwitchProfile(index))) => {
            WatchEnd::SwitchServiceProfile(index)
        }
        Either4::First(Either::Second(())) if automatic => WatchEnd::RefreshTime,
        Either4::First(Either::Second(())) | Either4::Third(Ok(())) => {
            if !automatic {
                esp_println::println!("TAILTEC MAP STOPPED");
            }
            finished
        }
        Either4::Fourth(Ok(())) => finished,
    }
}

async fn watch_clock(
    stack: Stack<'_>,
    clock: Option<&mut clock_refresh::RefreshClock>,
    map: &LiveMap,
) {
    if let Some(clock) = clock {
        clock
            .maintain(
                async || {
                    clock_sync::fetch_live(stack).await.inspect_err(|error| {
                        esp_println::println!("TAILTEC AUTO TIME REFRESH RETRY {}", error);
                    })
                },
                |sample| {
                    map.refresh_clock(sample, sample.1.saturating_add(clock_refresh::MAX_AGE));
                    esp_println::println!("TAILTEC AUTO TIME REFRESHED");
                },
            )
            .await;
        esp_println::println!("TAILTEC AUTO TIME EXPIRED");
    } else {
        Timer::after(MAP_WATCH_DURATION).await;
    }
}

fn finish_map(
    live: &LiveMap,
    failure: Option<retry::WatchFailure<'_>>,
) -> (Option<Instant>, retry::RetryStart) {
    let now = Instant::now();
    let received_map = live.received_initial();
    let retry_start = failure.map_or(retry::RetryStart::Backoff, |failure| {
        retry::RetryStart::after_failure(
            received_map
                .and_then(|received| now.checked_duration_since(received))
                .map(Into::into),
            live.remaining_at(now).map(Into::into),
            failure,
        )
    });
    live.stop(false);
    (received_map, retry_start)
}

// Keep per-state scratch out of the stack frames that stay active during a tunnel poll.
#[inline(never)]
pub fn poll_watch<F: Future>(future: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    future.poll(cx)
}

fn watch_error(
    services: &Services,
    mode: WatchMode,
    error: &'static str,
    received_map: Option<Instant>,
    retry_start: retry::RetryStart,
) -> WatchEnd {
    #[cfg(feature = "headless-xiao")]
    let _ = services;
    if matches!(mode, WatchMode::Autonomous) {
        #[cfg(not(feature = "headless-xiao"))]
        services.ui.error(match error {
            "map authorization" => "Tailscale approval",
            "map expired" => "Tailscale key expired",
            other => other,
        });
        esp_println::println!("TAILTEC AUTO RETRY {}", error);
    } else {
        esp_println::println!("TAILTEC ERROR {} {}", mode.label(), error);
    }
    WatchEnd::Finished {
        received_map,
        retry_start,
        network_failure: received_map.is_none() && retry::network_failure(error),
    }
}

async fn read_watch_request(
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    mode: WatchMode,
) -> Result<WatchRequest, &'static str> {
    let clock = read_control_time(stack, rx, mode.label()).await?;
    if matches!(mode, WatchMode::Map) {
        return Ok(WatchRequest {
            clock,
            peer: None,
            tcp_port: 0,
            udp_rx: None,
        });
    }
    let rx = rx.as_mut().ok_or("UART")?;
    let mut address = [0; 4];
    with_timeout(Duration::from_secs(5), rx.read_exact_async(&mut address))
        .await
        .map_err(|_| "peer address")?
        .map_err(|_| "UART")?;
    let tcp_port = if matches!(
        mode,
        WatchMode::TcpDirect(_) | WatchMode::TcpDerp(_) | WatchMode::Socks(..)
    ) {
        let mut port = [0; 2];
        with_timeout(Duration::from_secs(5), rx.read_exact_async(&mut port))
            .await
            .map_err(|_| "TCP port")?
            .map_err(|_| "UART")?;
        u16::from_be_bytes(port)
    } else {
        0
    };
    let udp_rx = if matches!(mode, WatchMode::UdpRx) {
        let mut port = [0; 2];
        let mut token = [0; 16];
        with_timeout(Duration::from_secs(5), async {
            rx.read_exact_async(&mut port).await?;
            rx.read_exact_async(&mut token).await
        })
        .await
        .map_err(|_| "UDP RX parameters")?
        .map_err(|_| "UART")?;
        Some((u16::from_be_bytes(port), token))
    } else {
        None
    };
    Ok(WatchRequest {
        clock,
        peer: Some(Ipv4Addr::from(address)),
        tcp_port,
        udp_rx,
    })
}

enum PeerProbeError {
    Route(&'static str),
    SwitchProfile(usize),
}

impl From<&'static str> for PeerProbeError {
    fn from(error: &'static str) -> Self {
        Self::Route(error)
    }
}

struct PeerWatch<'a> {
    discovery: Option<&'a Discovery>,
    overlay_poll: &'a mut RunnerPoll,
    service_switch: &'a service_retry::SwitchCooldown,
    station: WatchStation,
}

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    clippy::too_many_lines,
    reason = "Diagnostic and autonomous routes share their bounded buffers in the static task."
)]
async fn probe_peer(
    stack: Stack<'_>,
    identity: &identity::DeviceIdentity,
    services: &Services,
    mode: WatchMode,
    request: WatchRequest,
    PeerWatch {
        discovery,
        overlay_poll,
        service_switch,
        station,
    }: PeerWatch<'_>,
) -> Result<(), PeerProbeError> {
    let live = &services.map;
    let WatchRequest {
        clock,
        peer,
        tcp_port,
        udp_rx,
    } = request;
    while live.with_snapshot(|_| ()).is_none() {
        Timer::after_millis(100).await;
    }
    let mut sweep = service_retry::Sweep::default();
    loop {
        let mut selected_attempt = None;
        let (peer, path, service) = match mode {
            WatchMode::Autonomous => {
                let attempt =
                    next_socks_attempt(live, clock, &mut sweep, service_switch, station).await?;
                selected_attempt = Some(attempt);
                let (peer, path) = match attempt.attempt {
                    service_retry::Attempt::Direct(peer) => (peer, control::tunnel::Mode::Direct),
                    service_retry::Attempt::Relay(peer) => (peer, control::tunnel::Mode::Derp),
                };
                (
                    peer,
                    path,
                    crate::tunnel_bench::Service::Socks(SocksMode::Autonomous),
                )
            }
            WatchMode::Map => return pending().await,
            WatchMode::Direct => {
                let peer = peer.ok_or("peer address")?;
                control::direct::probe(stack, clock.0, clock.1, identity, live, peer).await?;
                return Ok(());
            }
            WatchMode::Derp => {
                let peer = peer.ok_or("peer address")?;
                control::derp::probe(stack, identity, live, clock, peer).await?;
                esp_println::println!("TAILTEC OK TUNNEL DERP");
                return Ok(());
            }
            WatchMode::Paths => {
                let peer = peer.ok_or("peer address")?;
                control::direct::probe_paths(stack, clock.0, clock.1, identity, live, peer).await?;
                esp_println::println!("TAILTEC OK TUNNEL PATHS");
                return Ok(());
            }
            WatchMode::UdpRx => {
                let peer = peer.ok_or("peer address")?;
                let (port, token) = udp_rx.ok_or("UDP RX parameters")?;
                control::direct::probe_udp_rx(stack, identity, live, clock, peer, port, token)
                    .await?;
                return Ok(());
            }
            WatchMode::TcpDirect(recovery) | WatchMode::TcpDerp(recovery) => {
                let service = crate::tunnel_bench::Service::Echo { recovery };
                let path = if matches!(mode, WatchMode::TcpDirect(_)) {
                    control::tunnel::Mode::Direct
                } else {
                    control::tunnel::Mode::Derp
                };
                (peer.ok_or("peer address")?, path, service)
            }
            WatchMode::Socks(path, mode) => (
                peer.ok_or("peer address")?,
                path,
                crate::tunnel_bench::Service::Socks(mode),
            ),
        };
        let bench = crate::tunnel_bench::Bench {
            port: tcp_port,
            service,
            path,
            discovery,
            splice: services.splice,
        };
        let result =
            crate::tunnel_bench::probe(stack, identity, live, clock, peer, bench, overlay_poll)
                .await;
        let Some(attempt) = selected_attempt else {
            return result.map_err(PeerProbeError::Route);
        };
        if let Err(error) = result {
            esp_println::println!("TAILTEC AUTO SOCKS RETRY {}", error);
        }
        sweep.record(attempt, live.service_generation(), result);
        if matches!(path, control::tunnel::Mode::Derp) {
            Timer::after(RETRY_DELAY).await;
        }
    }
}

async fn next_socks_attempt(
    live: &LiveMap,
    clock: (u64, Instant),
    sweep: &mut service_retry::Sweep,
    cooldown: &service_retry::SwitchCooldown,
    station: WatchStation,
) -> Result<service_retry::SelectedAttempt, PeerProbeError> {
    use service_retry::Selection;

    loop {
        let now = live.clock(clock, control::direct::clock).unix_secs;
        let next = live.with_snapshot(|map| {
            let generation = live.service_generation();
            sweep.observe_generation(generation);
            let standby = || map.owner_tcp_standby_peers(SOCKS_PORT, now);
            let has_standby = standby().next().is_some();
            let selection = if has_standby {
                sweep.select(standby)
            } else {
                // Keep a listener available for peers that can wake and reconnect.
                sweep.select(|| map.owner_tcp_peers(SOCKS_PORT, now))
            };
            if selection == Selection::Complete {
                let outcome = sweep.outcome(standby());
                if let Some(index) = cooldown.next_profile(
                    outcome,
                    station_time(),
                    station.index,
                    station.profile_count,
                ) {
                    return Err(PeerProbeError::SwitchProfile(index));
                }
            }
            let eligible_generation = if has_standby { generation } else { None };
            Ok((selection, eligible_generation))
        });
        match next {
            Some(Ok((Selection::Try(attempt), eligible_generation))) => {
                return Ok(service_retry::SelectedAttempt {
                    attempt,
                    eligible_generation,
                });
            }
            Some(Err(error)) => return Err(error),
            Some(Ok((Selection::Complete, _))) => *sweep = service_retry::Sweep::default(),
            Some(Ok((Selection::NoPeer, _))) | None => Timer::after_millis(250).await,
        }
    }
}

async fn poll_map(
    stack: Stack<'_>,
    clock: (u64, Instant),
    identity: &identity::DeviceIdentity,
    live: &LiveMap,
    mode: MapMode,
) -> Result<(), &'static str> {
    let node_key = identity.node_public_key();
    let log_id = control::backend_log_id(identity);
    let run = MapRun {
        request: MapRequest {
            version: control::noise::PROTOCOL_VERSION,
            node_key: &node_key,
            backend_log_id: &log_id,
            hostname: "tailtec",
        },
        live,
        clock,
        mode,
    };
    control::noise::poll_map(stack, identity.machine_private_key(), &run).await
}

async fn check_registration(
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    time: u64,
    received: Instant,
    identity: Option<&identity::DeviceIdentity>,
) -> Result<(), &'static str> {
    let mut url = Zeroizing::new([0; MAX_AUTH_URL_BYTES]);
    let followup = read_followup(rx, &mut url).await?;
    let identity = identity.ok_or("identity")?;
    let node_public_key = identity.node_public_key();
    let log_id = control::backend_log_id(identity);
    let request = RegisterRequest {
        version: control::noise::PROTOCOL_VERSION,
        node_key: &node_public_key,
        old_node_key: None,
        network_lock_key: None,
        backend_log_id: &log_id,
        hostname: "tailtec",
        followup,
    };
    let result = match select(
        stack.wait_link_down(),
        control::noise::register(
            stack,
            time,
            received,
            identity.machine_private_key(),
            &request,
        ),
    )
    .await
    {
        Either::First(()) => return Err("Wi-Fi"),
        Either::Second(result) => result?,
    };
    match &result {
        Registration::OpenAuthUrl(url) => {
            esp_println::println!("TAILTEC REGISTER AUTH URL {}", url.as_str()?);
        }
        Registration::Authorized => esp_println::println!("TAILTEC OK REGISTER AUTHORIZED"),
        Registration::AwaitingMachineApproval => {
            esp_println::println!("TAILTEC REGISTER PENDING APPROVAL");
        }
        Registration::NodeKeyExpired => return Err("node key expired"),
        Registration::TailnetLockSignatureRequired => {
            return Err("tailnet lock signature required");
        }
        Registration::Rejected => return Err("rejected"),
    }
    drop(result);
    Ok(())
}

async fn read_followup<'a>(
    rx: &mut Serial<'_>,
    buffer: &'a mut [u8; MAX_AUTH_URL_BYTES],
) -> Result<Option<&'a str>, &'static str> {
    let rx = rx.as_mut().ok_or("UART")?;
    with_timeout(Duration::from_secs(5), async {
        let mut size = [0; 2];
        rx.read_exact_async(&mut size).await.map_err(|_| "UART")?;
        let size = usize::from(u16::from_be_bytes(size));
        if size == 0 {
            return Ok(None);
        }
        let url = buffer.get_mut(..size).ok_or("followup")?;
        rx.read_exact_async(url).await.map_err(|_| "UART")?;
        let url = core::str::from_utf8(url).map_err(|_| "followup")?;
        Ok(Some(url))
    })
    .await
    .map_err(|_| "followup")?
}

fn hex(bytes: [u8; 32]) -> String<64> {
    let mut digest = String::new();
    for byte in bytes {
        let _ = write!(digest, "{byte:02x}");
    }
    digest
}

async fn read_profile(rx: &mut Serial<'_>) -> Option<Profile> {
    let rx = rx.as_mut()?;
    // Fixed-width NUL-padded UTF-8 fields. The host waits for READY before sending the payload.
    let mut fields = [0; 96];
    if let Err(error) = rx.read_buffered(&mut fields) {
        esp_println::println!("TAILTEC WIFI UART {:?}", error);
        return None;
    }
    esp_println::println!("TAILTEC READY");
    if !matches!(
        with_timeout(Duration::from_secs(5), rx.read_exact_async(&mut fields)).await,
        Ok(Ok(()))
    ) {
        return None;
    }

    let (ssid, password) = fields.split_at(32);
    let profile = core::str::from_utf8(ssid)
        .ok()
        .zip(core::str::from_utf8(password).ok())
        .and_then(|(ssid, password)| {
            Profile::new(ssid.trim_end_matches('\0'), password.trim_end_matches('\0'))
        });
    if profile.is_none() {
        esp_println::println!("TAILTEC ERROR profile");
    }
    profile
}

async fn disconnect(radio: &mut WifiController<'_>) -> Result<(), &'static str> {
    #[cfg(feature = "headless-xiao")]
    let disconnect = radio.cancel_station_association();
    #[cfg(not(feature = "headless-xiao"))]
    let disconnect = async { radio.disconnect_async().await.map(|_| ()) };
    match with_timeout(DISCONNECT_TIMEOUT, disconnect).await {
        Ok(Ok(()) | Err(WifiError::NotConnected)) => Ok(()),
        Ok(Err(error)) => {
            esp_println::println!("TAILTEC WIFI disconnect {:?}", error);
            Err("disconnect")
        }
        Err(_) => {
            esp_println::println!("TAILTEC WIFI disconnect timeout");
            Err("disconnect")
        }
    }
}

fn reset_dhcp(stack: Stack<'_>) {
    // Clear the old address and routes and reset DHCP before the link-up event wakes the runner.
    stack.set_config_v4(ConfigV4::Dhcp(DhcpConfig::default()));
}

async fn configure_and_probe(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    profile: StationCredentials<'_>,
) -> Result<(), &'static str> {
    configure_station(radio, stack, profile)
        .await
        .map_err(StationAttemptError::label)?;
    probe_station(stack).await
}

fn station_config(
    (ssid, password): StationCredentials<'_>,
) -> Result<StationConfig, StationAttemptError> {
    Ok(StationConfig::default()
        .with_ssid(ssid.try_into().map_err(|_| StationAttemptError::Profile)?)
        .with_authentication(AuthenticationMethodConfig::Wpa2Personal(
            password
                .try_into()
                .map_err(|_| StationAttemptError::Profile)?,
        )))
}

#[cfg(feature = "headless-xiao")]
fn restart_station(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    index: usize,
) -> RestartResult {
    reset_dhcp(stack);
    esp_println::println!(
        "TAILTEC WIFI {} RESTART profile={}",
        Instant::now().as_millis(),
        index
    );
    match radio.restart_station() {
        Ok(()) => {
            esp_println::println!("TAILTEC WIFI {} RESTART OK", Instant::now().as_millis());
            RestartResult::Started
        }
        Err(error) => {
            use esp_radio::wifi::StationRestartError::{Configure, Start, Stop};
            let (phase, cause) = match error {
                Stop(cause) => ("stop", cause),
                Configure(cause) => ("configure", cause),
                Start(cause) => ("start", cause),
            };
            esp_println::println!(
                "TAILTEC WIFI {} RESTART FAIL phase={} {:?}",
                Instant::now().as_millis(),
                phase,
                cause
            );
            RestartResult::Uncertain
        }
    }
}

async fn configure_station(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    profile: StationCredentials<'_>,
) -> Result<(), StationAttemptError> {
    let config = station_config(profile)?;
    disconnect(radio)
        .await
        .map_err(|_| StationAttemptError::Disconnect)?;
    reset_dhcp(stack);
    #[cfg(not(feature = "headless-xiao"))]
    radio
        .set_config(&wifi::Config::Station(config))
        .map_err(|error| {
            esp_println::println!("TAILTEC WIFI set_config {:?}", error);
            StationAttemptError::Association
        })?;
    let association = async {
        #[cfg(feature = "headless-xiao")]
        let result = radio.associate_station(&config).await;
        #[cfg(not(feature = "headless-xiao"))]
        let result = radio
            .connect_async()
            .await
            .map(|_| ())
            .map_err(StationAssociationError::Attempt);
        if matches!(
            &result,
            Err(StationAssociationError::Attempt(ConnectionError::Failed(info)))
                if info.reason == DisconnectReason::AuthenticationExpired
        ) {
            esp_println::println!("TAILTEC WIFI retry after AuthenticationExpired");
            Timer::after_millis(500).await;
            #[cfg(feature = "headless-xiao")]
            {
                radio.associate_station(&config).await
            }
            #[cfg(not(feature = "headless-xiao"))]
            {
                radio
                    .connect_async()
                    .await
                    .map(|_| ())
                    .map_err(StationAssociationError::Attempt)
            }
        } else {
            result
        }
    };
    match with_timeout(Duration::from_secs(20), association).await {
        Ok(Ok(())) => (),
        Ok(Err(StationAssociationError::Profile(error))) => {
            esp_println::println!("TAILTEC WIFI profile rejected {:?}", error);
            return Err(StationAttemptError::Profile);
        }
        Ok(Err(StationAssociationError::Prepare(error))) => {
            esp_println::println!("TAILTEC WIFI prepare {:?}", error);
            return Err(StationAttemptError::Prepare);
        }
        Ok(Err(StationAssociationError::Attempt(ConnectionError::Failed(info)))) => {
            esp_println::println!("TAILTEC WIFI connect rejected {:?}", info.reason);
            return Err(StationAttemptError::Association);
        }
        Ok(Err(StationAssociationError::Attempt(ConnectionError::WifiError(error)))) => {
            esp_println::println!("TAILTEC WIFI connect {:?}", error);
            return Err(StationAttemptError::Association);
        }
        Ok(Err(_)) => {
            esp_println::println!("TAILTEC WIFI connect failed");
            return Err(StationAttemptError::Association);
        }
        Err(_) => {
            esp_println::println!("TAILTEC WIFI connect timeout");
            return Err(StationAttemptError::Association);
        }
    }
    with_timeout(Duration::from_secs(25), stack.wait_config_up())
        .await
        .map_err(|_| StationAttemptError::Dhcp)?;
    let ip = stack.config_v4().ok_or(StationAttemptError::Dhcp)?;
    esp_println::println!("TAILTEC DHCP {}", ip.address);
    #[cfg(feature = "xiao-wifi-rx-stats")]
    report_radio_rx();
    Ok(())
}

#[cfg(feature = "xiao-wifi-rx-stats")]
fn report_radio_rx() {
    let stats = esp_radio::wifi::take_station_rx_stats();
    esp_println::println!(
        "TAILTEC WIFI RX callback_cores=0x{:x} irq_cores=0x{:x} peak={} capacity={} drops={}",
        stats.callback_cores,
        stats.irq_cores,
        stats.peak,
        stats.capacity,
        stats.drops
    );
}

async fn probe_station(stack: Stack<'_>) -> Result<(), &'static str> {
    let ip = stack.config_v4().ok_or("DHCP")?;
    // The stack can retain its former DNS servers if a new lease supplies none.
    if ip.dns_servers.is_empty() {
        return Err("DNS");
    }
    let address = with_timeout(
        Duration::from_secs(10),
        stack.dns_query(http::HOST, DnsQueryType::A),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .and_then(|addresses| addresses.first().copied())
    .ok_or("DNS")?;
    http::check(stack, address)
        .await
        .map_err(|error| match error {
            http::Error::Tcp => "TCP",
            http::Error::Http => "HTTP",
        })
}
