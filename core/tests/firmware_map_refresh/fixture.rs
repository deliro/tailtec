use core::cell::RefCell;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use core::{future::ready, net::Ipv4Addr};
use embassy_net::{Config, Ipv4Cidr, Stack, StackResources, StaticConfigV4};
use embassy_time::{Duration, Instant, MockDriver, Timer, with_deadline};
use embedded_io_async::{ErrorKind, ErrorType, Read, Write};
use std::collections::VecDeque;
use tailtec_core::{
    http2,
    map_poll::{LocalNetworkInfo, MapRequest},
    registration::node_key_text,
    virtual_ip::VirtualIp,
};

pub const NODE_KEY: [u8; 32] = [1; 32];
const CONTROL_KEY: [u8; 32] = [4; 32];
pub const CLOCK: u64 = 1_459_032_676;
pub const LOCAL: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
pub const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

pub mod identity {
    pub struct DeviceIdentity([u8; 32]);

    impl DeviceIdentity {
        pub const fn node_public_key(&self) -> [u8; 32] {
            self.0
        }
        pub const fn machine_private_key(&self) -> &[u8; 32] {
            &self.0
        }
    }
}

pub mod memory {
    pub const fn report(_: &str) {}
}

pub mod control {
    pub const fn backend_log_id(_: &crate::identity::DeviceIdentity) -> [u8; 32] {
        [3; 32]
    }

    pub mod map {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../firmware/src/control/map.rs"
        ));
    }

    pub fn replace_at_cutoff(
        live: &map::LiveMap,
        update: tailtec_core::netmap::MapUpdate,
    ) -> Result<Option<super::Instant>, &'static str> {
        live.replace(
            update,
            &super::NODE_KEY,
            (super::CLOCK, super::Instant::MIN),
        )
    }

    pub mod noise {
        use super::super::{
            CONTROL_KEY, Duration, ErrorKind, FIXTURE, Instant, LocalNetworkInfo, MapRequest,
            Stack, Wire, http2, wait_until, with_deadline,
        };
        pub mod map {
            include!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../firmware/src/control/noise/map.rs"
            ));
        }

        pub const HOST: &str = "fixture";
        pub const PROTOCOL_VERSION: u16 = 152;

        pub enum Operation<'a> {
            Map(&'a map::MapRun<'a>, &'a mut bool),
            Publish(&'a MapRequest<'a>, LocalNetworkInfo, &'a mut bool),
        }

        pub enum Outcome {
            Handshake,
            Register,
            Map,
        }

        pub struct Keys {
            pub public: [u8; 32],
        }

        pub async fn check(_: Stack<'_>, _: u64, _: Instant) -> Result<Keys, &'static str> {
            FIXTURE.with_borrow_mut(|fixture| {
                fixture.key_fetches = fixture.key_fetches.saturating_add(1);
            });
            Ok(Keys {
                public: CONTROL_KEY,
            })
        }

        pub async fn connect_and_upgrade(
            _: Stack<'_>,
            tls: Option<(u64, Instant)>,
            _: &[u8; 32],
            key: [u8; 32],
            operation: Operation<'_>,
        ) -> Result<Outcome, &'static str> {
            assert_eq!(key, CONTROL_KEY);
            let plan = FIXTURE.with_borrow_mut(|fixture| {
                fixture
                    .attempts
                    .push((Instant::now().as_secs(), tls.is_some()));
                if let Some(anchor) = tls {
                    fixture.tls_clocks.push(anchor);
                }
                fixture
                    .connections
                    .pop_front()
                    .ok_or("unexpected session attempt")
            })?;
            let mut io = Wire { steps: plan.steps };
            match operation {
                Operation::Map(run, started) => {
                    let deadline = run
                        .upgrade_deadline(Instant::now().saturating_add(Duration::from_secs(25)));
                    with_deadline(deadline, wait_until(plan.at))
                        .await
                        .map_err(|_| "timeout")?;
                    plan.setup?;
                    FIXTURE.with_borrow_mut(|fixture| {
                        fixture.submissions = fixture.submissions.saturating_add(1);
                    });
                    map::submit(&mut io, run, started).await?;
                }
                Operation::Publish(request, local, started) => {
                    map::publish(&mut io, request, local, started).await?;
                }
            }
            Ok(Outcome::Map)
        }

        pub const fn http2_error(error: http2::Error<ErrorKind>) -> &'static str {
            match error {
                http2::Error::Io(ErrorKind::InvalidData) => "Noise record",
                http2::Error::Io(_) | http2::Error::WriteZero | http2::Error::UnexpectedEof => {
                    "HTTP/2 I/O"
                }
                http2::Error::Protocol | http2::Error::Compression => "HTTP/2 protocol",
                http2::Error::Limit => "HTTP/2 limit",
                http2::Error::Status(_) => "HTTP/2 status",
                http2::Error::Reset(_) | http2::Error::GoAway(_) => "HTTP/2 closed",
            }
        }
    }
}

use control::map::LiveMap;
pub use control::noise::map::MapMode;
use control::noise::map::{MapRun, poll_map};

async fn wait_until(at: u64) {
    let deadline = Instant::from_secs(at);
    if deadline > Instant::now() {
        Timer::at(deadline).await;
    }
}

struct Wire {
    steps: VecDeque<Step>,
}
pub struct Step {
    at: u64,
    payload: Result<Vec<u8>, ErrorKind>,
}

impl ErrorType for Wire {
    type Error = ErrorKind;
}
impl Read for Wire {
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, ErrorKind> {
        let Some(step) = self.steps.front_mut() else {
            return core::future::pending().await;
        };
        wait_until(step.at).await;
        let payload = step.payload.as_mut().map_err(|error| *error)?;
        let count = payload.len().min(output.len());
        let output = output.get_mut(..count).ok_or(ErrorKind::InvalidData)?;
        output.copy_from_slice(payload.get(..count).ok_or(ErrorKind::InvalidData)?);
        payload.drain(..count);
        if payload.is_empty() {
            self.steps.pop_front();
        }
        Ok(count)
    }
}
impl Write for Wire {
    fn write(&mut self, bytes: &[u8]) -> impl Future<Output = Result<usize, ErrorKind>> {
        ready(Ok(bytes.len()))
    }
    fn flush(&mut self) -> impl Future<Output = Result<(), ErrorKind>> {
        ready(Ok(()))
    }
}

type Transcript = (u64, bool);
pub struct Connection {
    at: u64,
    setup: Result<(), &'static str>,
    steps: VecDeque<Step>,
}
#[derive(Default)]
pub struct Fixture {
    connections: VecDeque<Connection>,
    attempts: Vec<Transcript>,
    pub tls_clocks: Vec<(u64, Instant)>,
    pub key_fetches: usize,
    pub submissions: usize,
}
thread_local! { pub static FIXTURE: RefCell<Fixture> = RefCell::new(Fixture::default()); }

pub const KEEPALIVE: &str = r#"{"KeepAlive":true}"#;

pub fn full() -> String {
    full_with_self("")
}

pub fn full_with_self(extra: &str) -> String {
    full_with_dates(extra, "")
}

pub fn full_with_dates(own: &str, peer: &str) -> String {
    let own_key = node_key_text(&NODE_KEY).unwrap();
    let peer_key = node_key_text(&[2; 32]).unwrap();
    format!(
        r#"{{"Node":{{"ID":1,"Key":"{own_key}","Addresses":["100.64.0.1/32"]{own}}},"Peers":[{{"ID":2,"Key":"{peer_key}","Addresses":["100.64.0.2/32"]{peer}}}],"PacketFilter":[{{"SrcIPs":["100.64.0.2"],"DstPorts":[{{"IP":"100.64.0.1","Ports":{{"First":1080,"Last":1080}}}}]}}]}}"#
    )
}

pub fn own_only(extra: &str) -> String {
    let own_key = node_key_text(&NODE_KEY).unwrap();
    format!(
        r#"{{"Node":{{"ID":1,"Key":"{own_key}","Addresses":["100.64.0.1/32"]{extra}}},"Peers":[],"PacketFilter":[]}}"#
    )
}

fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let [_, a, b, c] = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut bytes = vec![a, b, c, kind, flags, 0, 0, 0, stream];
    bytes.extend_from_slice(payload);
    bytes
}

pub fn receive(at: u64, json: &str) -> Step {
    let mut msg = u32::try_from(json.len()).unwrap().to_le_bytes().to_vec();
    msg.extend_from_slice(json.as_bytes());
    Step {
        at,
        payload: Ok(frame(0, 0, 1, &msg)),
    }
}

pub fn connect(at: u64, status: &[u8], steps: impl IntoIterator<Item = Step>) -> Connection {
    let setup = [
        frame(4, 0, 0, &[]),
        frame(4, 1, 0, &[]),
        frame(1, 4, 1, status),
    ]
    .concat();
    let steps = core::iter::once(Step {
        at,
        payload: Ok(setup),
    })
    .chain(steps)
    .collect();
    Connection {
        at,
        setup: Ok(()),
        steps,
    }
}

pub const fn setup_failure(at: u64, reason: &'static str) -> Connection {
    Connection {
        at,
        setup: Err(reason),
        steps: VecDeque::new(),
    }
}

pub const fn closed(at: u64, error: ErrorKind) -> Step {
    Step {
        at,
        payload: Err(error),
    }
}

pub fn ping(at: u64) -> Step {
    Step {
        at,
        payload: Ok(frame(6, 0, 0, &[0; 8])),
    }
}

type MapPoll<'a> = Pin<&'a mut dyn Future<Output = Result<(), &'static str>>>;

pub fn run(plans: impl IntoIterator<Item = Connection>, check: impl FnOnce(MapPoll<'_>, &LiveMap)) {
    run_with_mode(MapMode::Autonomous { prefer_tls: false }, plans, check);
}

pub fn run_with_mode(
    mode: MapMode,
    plans: impl IntoIterator<Item = Connection>,
    check: impl FnOnce(MapPoll<'_>, &LiveMap),
) {
    static CLOCK_PERMIT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _permit = CLOCK_PERMIT.lock().unwrap();
    MockDriver::get().reset();
    FIXTURE.with_borrow_mut(|state| {
        *state = Fixture {
            connections: plans.into_iter().collect(),
            ..Fixture::default()
        }
    });
    let live = LiveMap::new();
    let request = MapRun {
        request: MapRequest {
            version: 152,
            node_key: &NODE_KEY,
            backend_log_id: &[3; 32],
            hostname: "fixture",
        },
        live: &live,
        clock: (CLOCK, Instant::now()),
        mode,
    };
    let mut link = VirtualIp::new();
    let (device, _port) = link.split(|_, _| true);
    let mut resources = StackResources::<2>::new();
    let config = Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(LOCAL, 32),
        gateway: None,
        dns_servers: heapless::Vec::new(),
    });
    let (stack, _runner) = embassy_net::new(device, config, &mut resources, 1);
    let watch = async {
        let result = poll_map(stack, &NODE_KEY, &request).await;
        live.stop(false);
        result
    };
    check(pin!(watch), &live);
}

pub fn advance(future: MapPoll<'_>, at: u64) -> Poll<Result<(), &'static str>> {
    let current = Instant::now().as_secs();
    MockDriver::get().advance(Duration::from_secs(at.checked_sub(current).unwrap()));
    future.poll(&mut Context::from_waker(Waker::noop()))
}

pub fn route(live: &LiveMap) -> bool {
    live.with_snapshot(|map| {
        map.permits_tcp_from(
            PEER,
            LOCAL,
            1080,
            CLOCK.saturating_add(Instant::now().as_secs()),
        )
    }) == Some(true)
}

pub fn attempts() -> Vec<Transcript> {
    FIXTURE.with_borrow(|fixture| fixture.attempts.clone())
}
