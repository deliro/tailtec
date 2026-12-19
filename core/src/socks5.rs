//! Incremental SOCKS5 CONNECT negotiation for a tailnet-authorized TCP stream.

use core::net::{Ipv4Addr, SocketAddrV4};

use heapless::Vec;

pub const PORT: u16 = 1080;

const VERSION: u8 = 5;
const REQUEST_HEADER_BYTES: usize = 4;
const IPV4_REQUEST_BYTES: usize = 10;
const DOMAIN_REQUEST_OVERHEAD: usize = 7;
const MAX_DNS_NAME_BYTES: usize = 253;
pub const MAX_REQUEST_BYTES: usize = DOMAIN_REQUEST_OVERHEAD + MAX_DNS_NAME_BYTES + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    NoAuth,
    Unsupported,
}

impl Method {
    #[must_use]
    pub const fn encode(self) -> [u8; 2] {
        [
            VERSION,
            match self {
                Self::NoAuth => 0,
                Self::Unsupported => 0xff,
            },
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Reply {
    Success = 0,
    GeneralFailure = 1,
    ConnectionNotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    TtlExpired = 6,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

impl Reply {
    /// `bound` is the local endpoint of the connected outgoing IPv4 socket.
    #[must_use]
    pub const fn encode(self, bound: Option<SocketAddrV4>) -> [u8; 10] {
        let Some(endpoint) = bound else {
            return [VERSION, self as u8, 0, 1, 0, 0, 0, 0, 0, 0];
        };
        let [a, b, c, d] = endpoint.ip().octets();
        let [high, low] = endpoint.port().to_be_bytes();
        [VERSION, self as u8, 0, 1, a, b, c, d, high, low]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination<'a> {
    Ipv4(Ipv4Addr),
    Domain(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    pub destination: Destination<'a>,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    NeedMore,
    Method(Method),
    Connect(Request<'a>),
    Reject(Reply),
    Close,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress<'a> {
    pub consumed: usize,
    pub event: Event<'a>,
}

#[derive(Clone, Copy)]
enum GreetingPhase {
    Version,
    Count,
    Methods {
        remaining: u8,
        accepts_no_auth: bool,
    },
    Closed,
}

/// The SOCKS5 method negotiation, without storage for a CONNECT request.
pub struct Greeting(GreetingPhase);

impl Default for Greeting {
    fn default() -> Self {
        Self::new()
    }
}

impl Greeting {
    #[must_use]
    pub const fn new() -> Self {
        Self(GreetingPhase::Version)
    }

    /// Consume greeting bytes up to the method selection or an invalid version.
    pub fn feed(&mut self, input: &[u8]) -> Progress<'static> {
        for (index, &byte) in input.iter().enumerate() {
            let consumed = index.saturating_add(1);
            let event = match self.0 {
                GreetingPhase::Version if byte == VERSION => {
                    self.0 = GreetingPhase::Count;
                    continue;
                }
                GreetingPhase::Count if byte != 0 => {
                    self.0 = GreetingPhase::Methods {
                        remaining: byte,
                        accepts_no_auth: false,
                    };
                    continue;
                }
                GreetingPhase::Methods {
                    remaining: 1,
                    accepts_no_auth,
                } if accepts_no_auth || byte == 0 => {
                    self.0 = GreetingPhase::Closed;
                    return Progress {
                        consumed,
                        event: Event::Method(Method::NoAuth),
                    };
                }
                GreetingPhase::Count | GreetingPhase::Methods { remaining: 1, .. } => {
                    Event::Method(Method::Unsupported)
                }
                GreetingPhase::Methods {
                    remaining,
                    accepts_no_auth,
                } => {
                    self.0 = GreetingPhase::Methods {
                        remaining: remaining.saturating_sub(1),
                        accepts_no_auth: accepts_no_auth || byte == 0,
                    };
                    continue;
                }
                _ => Event::Close,
            };
            self.0 = GreetingPhase::Closed;
            return Progress { consumed, event };
        }
        Progress {
            consumed: input.len(),
            event: Event::NeedMore,
        }
    }
}

enum Phase {
    Greeting(Greeting),
    Request,
    Connected,
    Closed,
}

/// One TCP connection's bounded SOCKS5 handshake. The transport authenticates
/// the tailnet peer and authorizes access to the listener before negotiation.
pub struct Parser {
    phase: Phase,
    request: Vec<u8, MAX_REQUEST_BYTES>,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Greeting(Greeting::new()),
            request: Vec::new(),
        }
    }

    /// Start parsing a CONNECT after separately negotiating a supported method.
    #[must_use]
    pub const fn after_greeting() -> Self {
        Self {
            phase: Phase::Request,
            request: Vec::new(),
        }
    }

    /// Consume at most one event. After writing the method selection, feed the
    /// same read's unconsumed bytes back in. After CONNECT, forward that suffix
    /// as application payload once the outgoing socket connects successfully.
    pub fn feed(&mut self, input: &[u8]) -> Progress<'_> {
        match &mut self.phase {
            Phase::Greeting(greeting) => {
                let progress = greeting.feed(input);
                match progress.event {
                    Event::Method(Method::NoAuth) => self.phase = Phase::Request,
                    Event::NeedMore => {}
                    _ => self.phase = Phase::Closed,
                }
                progress
            }
            Phase::Request => self.feed_request(input),
            Phase::Connected | Phase::Closed => Progress {
                consumed: 0,
                event: Event::Close,
            },
        }
    }

    /// Borrow the validated CONNECT after the handshake completes.
    #[must_use]
    pub fn request(&self) -> Option<Request<'_>> {
        if matches!(self.phase, Phase::Connected) {
            parse(self.request.as_slice()).ok()
        } else {
            None
        }
    }

    /// Report a truncated stream. A partial request after successful method
    /// negotiation can receive a failure reply before the socket closes.
    pub fn end_of_input(&mut self) -> Event<'static> {
        let previous = core::mem::replace(&mut self.phase, Phase::Closed);
        if matches!(previous, Phase::Request) && !self.request.is_empty() {
            Event::Reject(Reply::GeneralFailure)
        } else {
            Event::Close
        }
    }

    fn feed_request(&mut self, mut input: &[u8]) -> Progress<'_> {
        let available = input.len();
        let event = loop {
            let additional = match inspect(self.request.as_slice()) {
                RequestProgress::Need(total) => total.saturating_sub(self.request.len()),
                RequestProgress::Reject(reply) => {
                    self.phase = Phase::Closed;
                    break Event::Reject(reply);
                }
                RequestProgress::Complete => {
                    break match parse(self.request.as_slice()) {
                        Ok(request) => {
                            self.phase = Phase::Connected;
                            Event::Connect(request)
                        }
                        Err(reply) => {
                            self.phase = Phase::Closed;
                            Event::Reject(reply)
                        }
                    };
                }
            };
            let count = additional.min(input.len());
            if count == 0 {
                break Event::NeedMore;
            }
            let Some((prefix, remaining)) = input.split_at_checked(count) else {
                self.phase = Phase::Closed;
                break Event::Reject(Reply::GeneralFailure);
            };
            if self.request.extend_from_slice(prefix).is_err() {
                self.phase = Phase::Closed;
                break Event::Reject(Reply::GeneralFailure);
            }
            input = remaining;
        };
        Progress {
            consumed: available.saturating_sub(input.len()),
            event,
        }
    }
}

enum RequestProgress {
    Need(usize),
    Complete,
    Reject(Reply),
}

fn inspect(request: &[u8]) -> RequestProgress {
    let [version, command, reserved, kind, payload @ ..] = request else {
        return RequestProgress::Need(REQUEST_HEADER_BYTES);
    };
    if *version != VERSION || *reserved != 0 {
        return RequestProgress::Reject(Reply::GeneralFailure);
    }
    if *command != 1 {
        return RequestProgress::Reject(Reply::CommandNotSupported);
    }
    let total = match (*kind, payload.first()) {
        (1, _) => IPV4_REQUEST_BYTES,
        (3, None) => REQUEST_HEADER_BYTES.saturating_add(1),
        (3, Some(length))
            if *length != 0 && usize::from(*length) <= MAX_DNS_NAME_BYTES.saturating_add(1) =>
        {
            DOMAIN_REQUEST_OVERHEAD.saturating_add(usize::from(*length))
        }
        (3, _) => return RequestProgress::Reject(Reply::GeneralFailure),
        _ => return RequestProgress::Reject(Reply::AddressTypeNotSupported),
    };
    if request.len() == total {
        RequestProgress::Complete
    } else {
        RequestProgress::Need(total)
    }
}

fn parse(request: &[u8]) -> Result<Request<'_>, Reply> {
    match request {
        [VERSION, 1, 0, 1, a, b, c, d, high, low] => Ok(Request {
            destination: Destination::Ipv4(Ipv4Addr::new(*a, *b, *c, *d)),
            port: u16::from_be_bytes([*high, *low]),
        }),
        [VERSION, 1, 0, 3, _, name @ .., high, low] => {
            let name = core::str::from_utf8(name).map_err(|_| Reply::GeneralFailure)?;
            if !valid_dns_name(name) {
                return Err(Reply::GeneralFailure);
            }
            Ok(Request {
                destination: Destination::Domain(name),
                port: u16::from_be_bytes([*high, *low]),
            })
        }
        _ => Err(Reply::GeneralFailure),
    }
}

fn valid_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= MAX_DNS_NAME_BYTES
        && name.as_bytes().split(|byte| *byte == b'.').all(|label| {
            label.len() <= 63
                && label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}
