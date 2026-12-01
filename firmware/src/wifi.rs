use core::{
    cell::Cell,
    convert::Infallible,
    fmt::Write as _,
    future::{Future, pending, poll_fn},
    net::Ipv4Addr,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use embassy_futures::join::join3;
use embassy_futures::select::{Either, Either3, Either4, select, select3, select4};
use embassy_net::{
    Config, ConfigV4, DhcpConfig, Ipv4Cidr, Stack, StackResources, StaticConfigV4,
    dns::DnsQueryType,
    driver::{Capabilities, Driver, HardwareAddress, LinkState},
};
use embassy_time::{Duration, Instant, Timer, with_deadline, with_timeout};
use esp_hal::{
    Async,
    peripherals::WIFI,
    rng::{Rng, Trng},
    rtc_cntl::Rwdt,
    uart::UartRx,
};
use esp_radio::wifi::{
    self, AuthenticationMethodConfig, ConnectionError, ControllerConfig, DisconnectReason,
    Interface, WifiController, WifiError, ap::AccessPointConfig, sta::StationConfig,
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

mod retry;

use crate::control::{
    map::LiveMap,
    noise::{MapMode, MapRun, Registration},
};
use crate::storage::{Profile, Profiles, Storage};
use crate::{
    Status, Ui, clock_sync, control, dhcp, http, identity,
    net_runner::RunnerPoll,
    network_status, portal,
    tunnel_bench::{SOCKS_PORT, SocksMode},
};

const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(5);
const SETUP_TIMEOUT: Duration = Duration::from_secs(300);
const MAP_WATCH_DURATION: Duration = Duration::from_secs(300);
const CLOCK_REFRESH_AGE: Duration = Duration::from_secs(12 * 60 * 60);
const CLOCK_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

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

#[derive(Clone, Copy)]
enum Reconnect {
    Boot,
    Recovery,
    Diagnostic,
    Control,
}

#[derive(Clone, Copy)]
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

enum Command {
    Setup,
    Profile,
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
}

struct Autonomous {
    at: Instant,
    backoff: retry::ControlBackoff,
    clock: Option<(u64, Instant)>,
    discovery: Option<Discovery>,
    prefer_tls: bool,
    failures: retry::Failures,
}

impl Autonomous {
    fn now() -> Self {
        Self {
            at: Instant::now(),
            backoff: retry::ControlBackoff::default(),
            clock: None,
            discovery: None,
            prefer_tls: false,
            failures: retry::Failures::default(),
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
        let count = profiles.map_or(0, |profiles| profiles.iter().count());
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
        if let Some(anchor) = self.clock
            && anchor.1.elapsed() < CLOCK_REFRESH_AGE
        {
            return Ok(anchor);
        }
        match clock_sync::fetch(stack).await {
            Ok(anchor) => {
                self.clock = Some(anchor);
                esp_println::println!("TAILTEC AUTO TIME OK");
                Ok(anchor)
            }
            Err(error) => self
                .clock
                .filter(|(_, received)| received.elapsed() < CLOCK_MAX_AGE)
                .ok_or(error),
        }
    }
}

struct WatchRequest {
    clock: (u64, Instant),
    peer: Option<Ipv4Addr>,
    tcp_port: u16,
    udp_rx: Option<(u16, [u8; 16])>,
}

enum ControlProbe {
    Key,
    Noise,
    Register,
    Map,
}

impl ControlProbe {
    const fn label(&self) -> &'static str {
        match self {
            Self::Key => "CONTROL",
            Self::Noise => "NOISE",
            Self::Register => "REGISTER",
            Self::Map => "MAP",
        }
    }
}

type Serial<'a> = Option<UartRx<'a, Async>>;

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "Bounded control and UDP packet storage lives in one statically allocated Embassy task."
)]
pub async fn check(
    device: WIFI<'_>,
    flash: FlashStorage<'_>,
    mut rx: Serial<'_>,
    ui: &Ui,
    watchdog: Rwdt,
) {
    let Ok(mut radio) = WifiController::new(
        device,
        ControllerConfig::default()
            // Cap vendor-owned frames at one full tunnel TCP receive burst.
            .with_dynamic_rx_buf_num(20)
            .with_rx_queue_size(crate::control::direct::WIFI_RX_QUEUE)
            .with_tx_queue_size(16),
    ) else {
        esp_println::println!("TAILTEC ERROR BOOT radio");
        ui.status(Status::Idle);
        ui.error("Radio setup failed");
        return;
    };
    let Some(interface) = Interface::try_station() else {
        esp_println::println!("TAILTEC ERROR BOOT station");
        ui.status(Status::Idle);
        ui.error("Station unavailable");
        return;
    };
    let mac = interface.mac_address();
    // DHCP, DNS, the live map, both transports, and the SOCKS egress sockets.
    let mut resources =
        StackResources::<{ 5 + crate::network_status::SOCKS_CAPACITY as usize }>::new();
    let (stack, mut runner) = embassy_net::new(
        BudgetedStation {
            interface,
            rx_left: control::direct::STATION_RX_PER_POLL,
        },
        Config::dhcpv4(DhcpConfig::default()),
        &mut resources,
        random_seed(),
    );
    let mut runner = pin!(runner.run());
    let mut station = pin!(serve(&mut radio, stack, &mut rx, flash, mac, ui));
    let runner_poll = RunnerPoll::new();
    join3(
        poll_fn(|cx| {
            runner_poll.defer();
            poll_watch(station.as_mut(), cx)
        }),
        watch_station(stack, watchdog),
        poll_fn(|cx| runner_poll.poll(runner.as_mut(), cx.waker())),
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

#[inline(never)]
fn load_station_storage(
    mut flash: FlashStorage<'_>,
) -> (
    Option<identity::DeviceIdentity>,
    Option<Storage<'_>>,
    Option<Profiles>,
) {
    let identity = identity::load_or_create(&mut flash).ok();
    let mut storage = Storage::new(flash).ok();
    let profiles = storage.as_mut().and_then(|store| store.load().ok());
    (identity, storage, profiles)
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
    mac: [u8; 6],
    ui: &Ui,
) {
    let (identity, mut storage, mut profiles) = load_station_storage(flash);
    let mut state = boot_state(profiles.as_ref(), ui);
    let mut watch_mode = WatchMode::Autonomous;
    let mut autonomous = Autonomous::now();
    loop {
        let command = match state {
            State::Idle => {
                ui.status(Status::Idle);
                read_input(rx, state, ui).await
            }
            State::Provisioning => {
                let result = {
                    let mut setup = pin!(provision(
                        radio,
                        stack,
                        storage.as_mut(),
                        rx,
                        mac,
                        ui,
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
                            ui.error(error);
                            esp_println::println!("TAILTEC ERROR PROVISIONING {}", error);
                        }
                        state = resume(profiles.as_ref());
                    }
                }
                continue;
            }
            State::Connected(index) => {
                ui.status(Status::Connected);
                let mode = core::mem::replace(&mut watch_mode, WatchMode::Autonomous);
                let end = {
                    let mut watch = pin!(watch_map(
                        stack,
                        rx,
                        mode,
                        ui,
                        identity.as_ref(),
                        &mut autonomous,
                        state,
                    ));
                    match select(
                        poll_fn(|cx| poll_watch(watch.as_mut(), cx)),
                        sample_rssi(radio, stack, ui),
                    )
                    .await
                    {
                        Either::First(end) => end,
                        Either::Second(never) => match never {},
                    }
                };
                match end {
                    WatchEnd::StationDown => {
                        esp_println::println!("TAILTEC RECOVERY DOWN");
                        state = State::Reconnecting(Retry {
                            profile_index: index,
                            ..Retry::now(Reconnect::Recovery)
                        });
                        autonomous.restart();
                        continue;
                    }
                    WatchEnd::Input(command) => command,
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
                        continue;
                    }
                    WatchEnd::Finished { .. } | WatchEnd::RefreshTime => {
                        autonomous.restart();
                        continue;
                    }
                }
            }
            State::Reconnecting(retry) => {
                ui.status(match retry.reason {
                    Reconnect::Boot => Status::Connecting,
                    Reconnect::Recovery | Reconnect::Diagnostic | Reconnect::Control => {
                        Status::Recovering
                    }
                });
                let mut attempt = pin!(reconnect(radio, stack, profiles.as_ref(), retry, ui));
                match select(
                    poll_fn(|cx| poll_watch(attempt.as_mut(), cx)),
                    read_input(rx, state, ui),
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
        let mut dispatch = pin!(dispatch_command(
            command,
            radio,
            stack,
            rx,
            storage.as_mut(),
            &mut profiles,
            state,
            ui,
            identity.as_ref(),
            &mut watch_mode,
        ));
        state = poll_fn(|cx| poll_watch(dispatch.as_mut(), cx)).await;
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
    ui: &Ui,
    identity: Option<&identity::DeviceIdentity>,
    watch_mode: &mut WatchMode,
) -> State {
    if let Command::Setup | Command::Profile | Command::Recover = command {
        ui.map.stop(false);
    }
    match command {
        Command::Setup => State::Provisioning,
        Command::Profile => {
            let Some(profile) = read_profile(rx).await else {
                return state;
            };
            ui.status(Status::Testing);
            let result = check_and_save(radio, stack, storage, profile).await;
            let next = save_profile_result(result, profiles, state, ui);
            if matches!(next, State::Idle) {
                let _ = disconnect(radio).await;
            }
            next
        }
        Command::SelectSaved => {
            select_saved_network(radio, stack, rx, profiles.as_ref(), state, ui).await
        }
        Command::Recover => request_recovery(radio, state).await,
        Command::Control(probe) => {
            check_control(stack, rx, probe, identity, &ui.map).await;
            state
        }
        Command::WatchMap(mode) => {
            *watch_mode = mode;
            state
        }
        Command::StopMap => state,
    }
}

fn save_profile_result(
    result: Result<(Profiles, usize), &'static str>,
    profiles: &mut Option<Profiles>,
    state: State,
    ui: &Ui,
) -> State {
    match result {
        Ok((saved, index)) => {
            *profiles = Some(saved);
            esp_println::println!("TAILTEC OK DHCP DNS TCP HTTP");
            State::Connected(index)
        }
        Err(error) => {
            ui.error(error);
            esp_println::println!("TAILTEC ERROR {}", error);
            if matches!(state, State::Reconnecting(_)) {
                state
            } else {
                resume(profiles.as_ref())
            }
        }
    }
}

fn boot_state(profiles: Option<&Profiles>, ui: &Ui) -> State {
    match profiles {
        Some(saved) if !saved.is_empty() => State::Reconnecting(Retry::now(Reconnect::Boot)),
        Some(_) => {
            esp_println::println!("TAILTEC BOOT NO PROFILES");
            State::Provisioning
        }
        None => {
            esp_println::println!("TAILTEC ERROR BOOT storage");
            ui.error("Wi-Fi storage error");
            State::Idle
        }
    }
}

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

fn resume(profiles: Option<&Profiles>) -> State {
    if profiles.is_some_and(|saved| !saved.is_empty()) {
        State::Reconnecting(Retry::now(Reconnect::Recovery))
    } else {
        State::Idle
    }
}

async fn read_input(rx: &mut Serial<'_>, state: State, ui: &Ui) -> Command {
    match select(ui.setup.wait(), read_command(rx, state)).await {
        Either::First(()) => Command::Setup,
        Either::Second(command) => command,
    }
}

async fn provision(
    radio: &mut WifiController<'_>,
    station: Stack<'_>,
    mut storage: Option<&mut Storage<'_>>,
    rx: &mut Serial<'_>,
    mac: [u8; 6],
    ui: &Ui,
    profiles: &mut Option<Profiles>,
) -> Result<Option<(Profiles, usize)>, &'static str> {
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
        ui.status(Status::Setup(credentials.clone(), previous_failed));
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
        ui.status(Status::Testing);
        match check_and_save(radio, station, storage.as_deref_mut(), profile).await {
            Ok(saved) => {
                esp_println::println!("TAILTEC OK DHCP DNS TCP HTTP");
                esp_println::println!("TAILTEC OK PROVISIONING");
                return Ok(Some(saved));
            }
            Err(error) => {
                ui.error(error);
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
    ui: &Ui,
) -> State {
    let result = read_saved_ssid(rx).await.and_then(|ssid| {
        let profiles = profiles.ok_or("storage")?;
        profiles
            .iter()
            .enumerate()
            .find(|(_, saved)| saved.ssid() == ssid.as_str())
            .ok_or("profile not saved")
    });
    let (index, profile) = match result {
        Ok(profile) => profile,
        Err(error) => {
            esp_println::println!("TAILTEC ERROR WIFI PROFILE {}", error);
            return state;
        }
    };
    ui.map.stop(false);
    ui.status(Status::Testing);
    let result = configure_and_probe(radio, stack, profile)
        .await
        .and_then(|()| stack.config_v4().ok_or("DHCP"));
    match result {
        Ok(config) => {
            esp_println::println!("TAILTEC OK WIFI PROFILE {}", config.address.address());
            State::Connected(index)
        }
        Err(error) => {
            ui.error(error);
            esp_println::println!("TAILTEC ERROR WIFI PROFILE {}", error);
            resume(profiles)
        }
    }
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
    configure_and_probe(radio, station, &profile).await?;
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

async fn reconnect(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    profiles: Option<&Profiles>,
    retry: Retry,
    ui: &Ui,
) -> State {
    let Some(profiles) = profiles else {
        return State::Idle;
    };
    let mut candidates = profiles.iter().skip(retry.profile_index);
    let Some(profile) = candidates.next() else {
        return State::Idle;
    };
    Timer::at(retry.at).await;
    let result = if matches!(retry.reason, Reconnect::Diagnostic) {
        configure_and_probe(radio, stack, profile).await
    } else {
        configure_station(radio, stack, profile).await
    };
    match result {
        Ok(()) => {
            match retry.reason {
                Reconnect::Boot => esp_println::println!("TAILTEC OK BOOT DHCP"),
                Reconnect::Recovery => esp_println::println!("TAILTEC OK RECOVERY DHCP"),
                Reconnect::Diagnostic => esp_println::println!("TAILTEC OK RECOVERY"),
                Reconnect::Control => esp_println::println!("TAILTEC OK WIFI SWITCH DHCP"),
            }
            State::Connected(retry.profile_index)
        }
        Err(error) => {
            ui.error(error);
            match retry.reason {
                Reconnect::Boot => esp_println::println!("TAILTEC RETRY BOOT {}", error),
                Reconnect::Recovery | Reconnect::Diagnostic => {
                    esp_println::println!("TAILTEC RETRY RECOVERY {}", error);
                }
                Reconnect::Control => esp_println::println!("TAILTEC RETRY WIFI SWITCH {}", error),
            }
            let (profile_index, at) = if candidates.next().is_some() {
                (retry.profile_index.saturating_add(1), Instant::now())
            } else {
                (0, Instant::now().saturating_add(RETRY_DELAY))
            };
            State::Reconnecting(Retry {
                profile_index,
                at,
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
        let mut byte = [0];
        // A disconnection or retry timer can win the select without consuming UART data.
        match rx.read_async(&mut byte).await {
            Ok(1) if byte == *b"?" => return Command::Profile,
            Ok(1) if byte == *b"S" => return Command::SelectSaved,
            Ok(1) if !matches!(state, State::Reconnecting(_)) && byte == *b"R" => {
                return Command::Recover;
            }
            Ok(1) if byte == *b"X" => return Command::StopMap,
            Ok(1)
                if matches!(
                    byte,
                    [b'W'
                        | b'D'
                        | b'P'
                        | b'F'
                        | b'U'
                        | b'E'
                        | b'H'
                        | b'I'
                        | b'J'
                        | b'Y'
                        | b'Z'
                        | b'Q'
                        | b'V'
                        | b'A'
                        | b'B']
                ) =>
            {
                let mode = match byte {
                    [b'W'] => WatchMode::Map,
                    [b'D'] => WatchMode::Direct,
                    [b'P'] => WatchMode::Derp,
                    [b'F'] => WatchMode::Paths,
                    [b'U'] => WatchMode::UdpRx,
                    [b'E'] => WatchMode::TcpDirect(false),
                    [b'H'] => WatchMode::TcpDerp(false),
                    [b'I'] => WatchMode::TcpDirect(true),
                    [b'J'] => WatchMode::TcpDerp(true),
                    [b'Y'] => WatchMode::Socks(control::tunnel::Mode::Direct, SocksMode::Standard),
                    [b'Q'] => WatchMode::Socks(control::tunnel::Mode::Direct, SocksMode::Negative),
                    [b'V'] => WatchMode::Socks(control::tunnel::Mode::Derp, SocksMode::Negative),
                    [b'A'] => {
                        WatchMode::Socks(control::tunnel::Mode::Direct, SocksMode::Concurrent)
                    }
                    [b'B'] => WatchMode::Socks(control::tunnel::Mode::Derp, SocksMode::Concurrent),
                    _ => WatchMode::Socks(control::tunnel::Mode::Derp, SocksMode::Standard),
                };
                if matches!(state, State::Connected(_)) {
                    return Command::WatchMap(mode);
                }
                esp_println::println!("TAILTEC ERROR {} Wi-Fi", mode.label());
            }
            Ok(1) if matches!(byte, [b'K' | b'N' | b'G' | b'M']) => {
                let probe = match byte {
                    [b'K'] => ControlProbe::Key,
                    [b'N'] => ControlProbe::Noise,
                    [b'G'] => ControlProbe::Register,
                    _ => ControlProbe::Map,
                };
                if matches!(state, State::Connected(_)) {
                    return Command::Control(probe);
                }
                // Do not cancel the in-progress connection attempt.
                esp_println::println!("TAILTEC ERROR {} Wi-Fi", probe.label());
            }
            Ok(_) => (),
            Err(_) => Timer::after_millis(20).await,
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

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "Bounded control and UDP packet storage lives in one statically allocated Embassy task."
)]
async fn watch_map(
    stack: Stack<'_>,
    rx: &mut Serial<'_>,
    mode: WatchMode,
    ui: &Ui,
    identity: Option<&identity::DeviceIdentity>,
    autonomous: &mut Autonomous,
    state: State,
) -> WatchEnd {
    let automatic = matches!(mode, WatchMode::Autonomous);
    let request = if automatic {
        match select3(wait_station_down(stack), read_input(rx, state, ui), async {
            Timer::at(autonomous.at).await;
            let identity = identity.ok_or("identity")?;
            let clock = autonomous.prepare_clock(stack).await?;
            if autonomous.discovery.is_none() {
                autonomous.discovery = Some(control::direct::new_discovery()?);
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
        })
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
        Err(error) => return watch_error(ui, mode, error, None, retry::RetryStart::Backoff),
    };
    let map_mode = if automatic {
        MapMode::Autonomous {
            prefer_tls: autonomous.prefer_tls,
        }
    } else {
        MapMode::Diagnostic
    };
    let deadline = if automatic {
        request.clock.1.saturating_add(CLOCK_MAX_AGE)
    } else {
        Instant::now().saturating_add(MAP_WATCH_DURATION)
    };
    let mut map = pin!(poll_map(stack, request.clock, identity, &ui.map, map_mode));
    let discovery = autonomous.discovery.as_ref().filter(|_| automatic);
    let mut peer = pin!(probe_peer(stack, identity, ui, mode, request, discovery));
    let result = select4(
        wait_station_down(stack),
        read_input(rx, state, ui),
        with_deadline(deadline, poll_fn(|cx| poll_watch(map.as_mut(), cx))),
        poll_fn(|cx| poll_watch(peer.as_mut(), cx)),
    )
    .await;
    let (received_map, retry_start) = finish_map(
        &ui.map,
        match &result {
            Either4::Third(Ok(Err(error))) => Some(retry::WatchFailure::Map(error)),
            Either4::Fourth(Err(error)) => Some(retry::WatchFailure::Tunnel(error)),
            _ => None,
        },
    );
    let finished = WatchEnd::Finished {
        received_map,
        retry_start: retry::RetryStart::Backoff,
        network_failure: false,
    };
    match result {
        Either4::First(()) => {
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
        Either4::Third(Ok(Err(error))) | Either4::Fourth(Err(error)) => {
            watch_error(ui, mode, error, received_map, retry_start)
        }
        Either4::Third(Err(_)) if automatic => WatchEnd::RefreshTime,
        Either4::Third(_) => {
            if !automatic {
                esp_println::println!("TAILTEC MAP STOPPED");
            }
            finished
        }
        Either4::Fourth(Ok(())) => finished,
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
    ui: &Ui,
    mode: WatchMode,
    error: &'static str,
    received_map: Option<Instant>,
    retry_start: retry::RetryStart,
) -> WatchEnd {
    if matches!(mode, WatchMode::Autonomous) {
        ui.error(match error {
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

#[allow(
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "One path runs at a time, with its bounded network buffers in the static main task."
)]
async fn probe_peer(
    stack: Stack<'_>,
    identity: &identity::DeviceIdentity,
    ui: &Ui,
    mode: WatchMode,
    request: WatchRequest,
    discovery: Option<&Discovery>,
) -> Result<(), &'static str> {
    let live = &ui.map;
    let WatchRequest {
        clock,
        peer,
        tcp_port,
        udp_rx,
    } = request;
    while live.with_snapshot(|_| ()).is_none() {
        Timer::after_millis(100).await;
    }
    let mut previous = None;
    let mut fallback = None;
    loop {
        let (peer, path, service) = match mode {
            WatchMode::Autonomous => {
                let (peer, path) = next_socks_peer(live, clock, previous, fallback).await;
                (
                    peer,
                    path,
                    crate::tunnel_bench::Service::Socks(SocksMode::Autonomous),
                )
            }
            WatchMode::Map => return pending().await,
            WatchMode::Direct => {
                let peer = peer.ok_or("peer address")?;
                return control::direct::probe(stack, clock.0, clock.1, identity, live, peer).await;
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
                return control::direct::probe_udp_rx(
                    stack, identity, live, clock, peer, port, token,
                )
                .await;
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
            splice: ui.splice,
        };
        let result = crate::tunnel_bench::probe(stack, identity, live, clock, peer, bench).await;
        if !matches!(mode, WatchMode::Autonomous) {
            return result;
        }
        if let Err(error) = result {
            esp_println::println!("TAILTEC AUTO SOCKS RETRY {}", error);
        }
        if result == Err(control::derp::STANDBY_RECONNECT) {
            // A completed direct transfer released the relay's TLS storage.
            fallback = Some(peer);
            Timer::after(RETRY_DELAY).await;
        } else if matches!(path, control::tunnel::Mode::Direct) {
            fallback = Some(peer);
        } else {
            previous = Some(peer);
            fallback = None;
            Timer::after(RETRY_DELAY).await;
        }
    }
}

async fn next_socks_peer(
    live: &LiveMap,
    clock: (u64, Instant),
    previous: Option<Ipv4Addr>,
    fallback: Option<Ipv4Addr>,
) -> (Ipv4Addr, control::tunnel::Mode) {
    use control::tunnel::Mode;
    loop {
        let now = control::direct::clock(clock.0, clock.1).unix_secs;
        let selected = live.with_snapshot(|map| {
            let peers = || map.owner_tcp_peers(SOCKS_PORT, now);
            if let Some(peer) = fallback.filter(|peer| peers().any(|other| other == *peer)) {
                return Some((peer, Mode::Derp));
            }
            let next = peers()
                .filter(|peer| previous.is_none_or(|previous| *peer > previous))
                .min()
                .or_else(|| peers().min());
            next.map(|peer| (peer, Mode::Direct))
        });
        if let Some(Some(route)) = selected {
            return route;
        }
        Timer::after_millis(250).await;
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
    match with_timeout(DISCONNECT_TIMEOUT, radio.disconnect_async()).await {
        Ok(Ok(_) | Err(WifiError::NotConnected)) => Ok(()),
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
    profile: &Profile,
) -> Result<(), &'static str> {
    configure_station(radio, stack, profile).await?;
    probe_station(stack).await
}

async fn configure_station(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
    profile: &Profile,
) -> Result<(), &'static str> {
    disconnect(radio).await?;
    reset_dhcp(stack);
    let config = StationConfig::default()
        .with_ssid(profile.ssid().try_into().map_err(|_| "profile")?)
        .with_authentication(AuthenticationMethodConfig::Wpa2Personal(
            profile.password().try_into().map_err(|_| "profile")?,
        ));
    if let Err(error) = radio.set_config(&wifi::Config::Station(config)) {
        esp_println::println!("TAILTEC WIFI set_config {:?}", error);
        return Err("association");
    }
    connect_station(radio, stack).await
}

async fn connect_station(
    radio: &mut WifiController<'_>,
    stack: Stack<'_>,
) -> Result<(), &'static str> {
    let association = async {
        let result = radio.connect_async().await;
        if matches!(
            &result,
            Err(ConnectionError::Failed(info))
                if info.reason == DisconnectReason::AuthenticationExpired
        ) {
            esp_println::println!("TAILTEC WIFI retry after AuthenticationExpired");
            Timer::after_millis(500).await;
            radio.connect_async().await
        } else {
            result
        }
    };
    match with_timeout(Duration::from_secs(20), association).await {
        Ok(Ok(_)) => (),
        Ok(Err(ConnectionError::Failed(info))) => {
            esp_println::println!("TAILTEC WIFI connect rejected {:?}", info.reason);
            return Err("association");
        }
        Ok(Err(ConnectionError::WifiError(error))) => {
            esp_println::println!("TAILTEC WIFI connect {:?}", error);
            return Err("association");
        }
        Ok(Err(_)) => {
            esp_println::println!("TAILTEC WIFI connect failed");
            return Err("association");
        }
        Err(_) => {
            esp_println::println!("TAILTEC WIFI connect timeout");
            return Err("association");
        }
    }
    with_timeout(Duration::from_secs(25), stack.wait_config_up())
        .await
        .map_err(|_| "DHCP")?;
    let ip = stack.config_v4().ok_or("DHCP")?;
    esp_println::println!("TAILTEC DHCP {}", ip.address);
    Ok(())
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
