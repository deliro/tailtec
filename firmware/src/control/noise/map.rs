use embassy_net::Stack;
use embassy_time::{Duration, Instant, Timer, with_deadline, with_timeout};
use embedded_io_async::{ErrorKind, Read, Write};
use tailtec_core::{
    http2,
    map_poll::{LocalNetworkInfo, MAX_REQUEST_BYTES, MapRequest, Message},
    netmap::{MapParser, MapUpdate, Node},
    registration::node_key_text,
};

use super::{HOST, Operation, Outcome, check, connect_and_upgrade, http2_error};
use crate::{
    control::{
        backend_log_id,
        map::{LiveMap, map_error, report_map},
    },
    identity::DeviceIdentity,
};

const CHUNK_BYTES: usize = 512;
const INITIAL_TIMEOUT: Duration = Duration::from_secs(60);
// Normal keepalives arrive every 50–60 seconds. Leave 45 seconds to replace
// a silent stream before the existing 120-second watchdog expires.
const REFRESH_AFTER: Duration = Duration::from_secs(75);
const RETRY_DELAY: Duration = Duration::from_secs(5);

pub struct MapRun<'a> {
    pub request: MapRequest<'a>,
    pub live: &'a LiveMap,
    pub clock: (u64, Instant),
    pub mode: MapMode,
}

impl MapRun<'_> {
    pub(super) fn upgrade_deadline(&self, deadline: Instant) -> Instant {
        self.live
            .deadline()
            .map_or(deadline, |valid_until| deadline.min(valid_until))
    }
}

#[derive(Clone, Copy)]
pub enum MapMode {
    Snapshot,
    Diagnostic,
    Autonomous { prefer_tls: bool },
}

impl MapMode {
    pub const fn streams(self) -> bool {
        !matches!(self, Self::Snapshot)
    }
}

pub async fn poll_map(
    stack: Stack<'_>,
    machine_key: &[u8; 32],
    run: &MapRun<'_>,
) -> Result<(), &'static str> {
    let mut prefer_tls = matches!(run.mode, MapMode::Autonomous { prefer_tls: true });
    let mut retry_at = Instant::MIN;
    run.live.start()?;
    loop {
        let result = poll_session(stack, machine_key, run, &mut prefer_tls).await;
        let Err(reason) = result else {
            return result;
        };
        if matches!(run.mode, MapMode::Autonomous { .. })
            && refreshable(reason, prefer_tls)
            && let Some(deadline) = run.live.deadline()
        {
            let wait_until = retry_at.min(deadline);
            if Instant::now() < wait_until {
                Timer::at(wait_until).await;
            }
            if !run.live.is_available() {
                return Err("map stale");
            }
            retry_at = Instant::now().saturating_add(RETRY_DELAY);
            if reason == "TLS RSA memory" {
                esp_println::println!("TAILTEC MAP REFRESH TLS RSA RETRY");
            } else {
                esp_println::println!("TAILTEC MAP REFRESH START {}", reason);
            }
            continue;
        }
        if !matches!(run.mode, MapMode::Diagnostic) {
            return Err(reason);
        }
        run.live.stop(false);
        if !retryable(reason) {
            return Err(reason);
        }
        esp_println::println!("TAILTEC MAP RETRY {}", reason);
        // Retry a dropped upgraded connection through HTTPS, whose path can
        // have different intermediary timeout behavior.
        prefer_tls = true;
        Timer::after(RETRY_DELAY).await;
        run.live.start()?;
    }
}

async fn poll_session(
    stack: Stack<'_>,
    machine_key: &[u8; 32],
    run: &MapRun<'_>,
    prefer_tls: &mut bool,
) -> Result<(), &'static str> {
    let recovering = run.live.deadline().is_some();
    let control_key = if recovering {
        // Re-authenticate to the same verified key while the previous map serves.
        run.live.control_key().ok_or("map stale")?
    } else {
        let (time, received) = run.live.clock_anchor(run.clock);
        let key = check(stack, time, received)
            .await
            .map_err(|_| "key")?
            .public;
        run.live.set_control_key(key);
        key
    };
    let mut started = false;
    let outcome = match connect_and_upgrade(
        stack,
        prefer_tls.then(|| run.live.clock_anchor(run.clock)),
        machine_key,
        control_key,
        Operation::Map(run, &mut started),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) if started || recovering => return Err(error),
        Err(_) => {
            *prefer_tls = !*prefer_tls;
            connect_and_upgrade(
                stack,
                prefer_tls.then(|| run.live.clock_anchor(run.clock)),
                machine_key,
                control_key,
                Operation::Map(run, &mut started),
            )
            .await?
        }
    };
    match outcome {
        Outcome::Map => Ok(()),
        _ => Err("map result"),
    }
}

fn refreshable(reason: &str, tls: bool) -> bool {
    // Generic I/O can also include TLS record integrity failures.
    matches!(
        reason,
        "map refresh"
            | "map ended"
            | "Noise EOF"
            | "Noise reset"
            | "Noise timeout"
            | "HTTP/2 EOF"
            | "DNS"
            | "TCP"
            | "timeout"
            | "map timeout"
    ) || (reason == "HTTP/2 I/O" && !tls)
        || (reason == "TLS RSA memory" && tls)
}

fn retryable(reason: &str) -> bool {
    matches!(
        reason,
        "key"
            | "DNS"
            | "TCP"
            | "timeout"
            | "TLS"
            | "HTTP read"
            | "HTTP write"
            | "HTTP flush"
            | "HTTP truncated"
            | "HTTP/2 I/O"
            | "HTTP/2 EOF"
            | "HTTP/2 reset"
            | "HTTP/2 GOAWAY"
            | "Noise EOF"
            | "Noise reset"
            | "Noise timeout"
            | "map ended"
            | "map timeout"
            | "map stale"
    )
}

pub async fn publish_local_network(
    stack: Stack<'_>,
    identity: &DeviceIdentity,
    live: &LiveMap,
    clock: (u64, Instant),
    local: LocalNetworkInfo,
) -> Result<(), &'static str> {
    let control_key = live.control_key().ok_or("map stale")?;
    let node_key = identity.node_public_key();
    let log_id = backend_log_id(identity);
    let request = MapRequest {
        version: super::PROTOCOL_VERSION,
        node_key: &node_key,
        backend_log_id: &log_id,
        hostname: "tailtec",
    };
    let machine_key = identity.machine_private_key();
    let began = Instant::now();
    for tls in [false, true] {
        let tls = tls.then(|| live.clock_anchor(clock));
        let mut started = false;
        let result = connect_and_upgrade(
            stack,
            tls,
            machine_key,
            control_key,
            Operation::Publish(&request, local, &mut started),
        )
        .await;
        match result {
            Ok(Outcome::Map) => break,
            Ok(_) => return Err("map result"),
            Err("map timeout") if started && published_since(live, local, began) => {
                esp_println::println!("TAILTEC MAP PUBLISH CONFIRMED BY LIVE MAP");
                break;
            }
            Err(error) if tls.is_some() || (started && error != "map timeout") => {
                return Err(error);
            }
            Err(_) => {
                // The lite update replaces the same advertised state. A timeout
                // may mean it was applied but the acknowledgement was lost.
                live.control_key().ok_or("map stale")?;
                esp_println::println!("TAILTEC MAP PUBLISH RETRY HTTPS");
            }
        }
    }
    esp_println::println!("TAILTEC MAP LOCAL NETWORK UPDATED");
    // The long poll may receive the updated self node before peers observe it.
    settle_local_network(live, local).await
}

fn published_since(live: &LiveMap, local: LocalNetworkInfo, began: Instant) -> bool {
    live.received_self_after(began)
        && local.disco_key.is_some()
        && live
            .with_snapshot(|map| map.node().is_some_and(|node| advertised(node, local)))
            .unwrap_or(false)
}

fn advertised(node: &Node, local: LocalNetworkInfo) -> bool {
    let stun = local
        .stun_endpoint
        .filter(|stun| Some(*stun) != local.endpoint);
    let endpoints = [local.endpoint, stun];
    node.disco_key == local.disco_key
        && local
            .preferred_derp
            .is_none_or(|region| node.home_derp == Some(region))
        && node.endpoints.len() == endpoints.iter().flatten().count()
        && endpoints
            .into_iter()
            .flatten()
            .all(|endpoint| node.endpoints.as_slice().contains(&endpoint.into()))
}

async fn settle_local_network(live: &LiveMap, local: LocalNetworkInfo) -> Result<(), &'static str> {
    if local.disco_key.is_some() {
        with_timeout(Duration::from_secs(3), async {
            loop {
                let confirmed = live
                    .with_snapshot(|map| map.node().is_some_and(|node| advertised(node, local)))
                    .ok_or("map stale")?;
                if confirmed {
                    break Ok(());
                }
                Timer::after_millis(100).await;
            }
        })
        .await
        .unwrap_or(Ok(()))?;
        Timer::after_millis(500).await;
        live.control_key().ok_or("map stale")?;
    }
    Ok(())
}

pub(super) async fn publish(
    session: &mut (impl Read<Error = ErrorKind> + Write),
    request: &MapRequest<'_>,
    local: LocalNetworkInfo,
    started: &mut bool,
) -> Result<(), &'static str> {
    let mut request_bytes = [0; MAX_REQUEST_BYTES];
    let body = request
        .encode_update(&mut request_bytes, local)
        .map_err(|_| "map request")?;
    let lb = node_key_text(request.node_key).map_err(|_| "map request")?;
    http2::update_map(session, HOST, lb.as_str(), body, started)
        .await
        .map_err(http2_error)
}

pub(super) async fn submit(
    session: &mut (impl Read<Error = ErrorKind> + Write),
    run: &MapRun<'_>,
    started: &mut bool,
) -> Result<(), &'static str> {
    let mut request_bytes = [0; MAX_REQUEST_BYTES];
    let body = run
        .request
        .encode(&mut request_bytes)
        .map_err(|_| "map request")?;
    let lb = node_key_text(run.request.node_key).map_err(|_| "map request")?;
    let previous_deadline = run.live.deadline();
    let now = Instant::now();
    if previous_deadline.is_some_and(|deadline| now >= deadline) {
        return Err("map stale");
    }
    let initial_timeout = now.checked_add(INITIAL_TIMEOUT).ok_or("time")?;
    let initial_deadline =
        previous_deadline.map_or(initial_timeout, |old| old.min(initial_timeout));
    let mut cutoff = previous_deadline;
    let mut read_until = initial_deadline;
    let mut stream = with_deadline(
        initial_deadline,
        http2::post_map(session, HOST, lb.as_str(), body, started),
    )
    .await
    .map_err(|_| "map timeout")?
    .map_err(map_http2_error)?;
    let mut initial = true;
    loop {
        let result = with_deadline(read_until, read_update(&mut stream)).await;
        let now = Instant::now();
        if cutoff.is_some_and(|deadline| now >= deadline) {
            return Err("map stale");
        }
        if initial && now >= initial_deadline {
            return Err("map timeout");
        }
        let (update, bytes) = result.map_err(|_| "map refresh")??;
        let keepalive = update.keep_alive;
        let has_control_time = update.control_time.is_some();
        let replacing = initial && previous_deadline.is_some();
        let published = if replacing {
            run.live.replace(update, run.request.node_key, run.clock)
        } else {
            run.live.publish(update, run.request.node_key, run.clock)
        };
        if let Some(valid_until) = published? {
            cutoff = Some(valid_until);
            read_until = if matches!(run.mode, MapMode::Autonomous { .. }) {
                now.saturating_add(REFRESH_AFTER).min(valid_until)
            } else {
                valid_until
            };
            if replacing {
                esp_println::println!("TAILTEC MAP REFRESH COMPLETE");
            }
            let watch_initial = initial && !replacing;
            if keepalive {
                esp_println::println!("TAILTEC MAP KEEPALIVE");
            } else {
                run.live
                    .with_snapshot(|map| {
                        if watch_initial {
                            let status = if has_control_time {
                                "PRESENT"
                            } else {
                                "ABSENT"
                            };
                            esp_println::println!("TAILTEC MAP CONTROL TIME {}", status);
                        }
                        report_map(map, bytes, watch_initial);
                        crate::memory::report(if watch_initial {
                            "map-initial"
                        } else {
                            "map-update"
                        });
                    })
                    .ok_or("map stale")?;
            }
            initial = false;
            if !run.mode.streams() {
                return Ok(());
            }
        }
    }
}

async fn read_update(
    stream: &mut http2::MapStream<'_, impl Read<Error = ErrorKind> + Write>,
) -> Result<(MapUpdate, usize), &'static str> {
    let mut message = Message::next(stream)
        .await
        .map_err(map_http2_error)?
        .ok_or("map ended")?;
    let mut update = MapUpdate::default();
    let mut parser = MapParser::new();
    let mut chunk = [0; CHUNK_BYTES];
    loop {
        let count = message
            .read(stream, &mut chunk)
            .await
            .map_err(map_http2_error)?;
        if count == 0 {
            break;
        }
        parser
            .feed(&mut update, chunk.get(..count).ok_or("map length")?)
            .map_err(map_error)?;
    }
    parser.finish(&mut update).map_err(map_error)?;
    Ok((update, message.size()))
}

const fn map_http2_error(error: http2::Error<ErrorKind>) -> &'static str {
    match error {
        http2::Error::Io(ErrorKind::ConnectionAborted) => "Noise EOF",
        http2::Error::Io(ErrorKind::ConnectionReset) => "Noise reset",
        http2::Error::Io(ErrorKind::TimedOut) => "Noise timeout",
        http2::Error::UnexpectedEof => "HTTP/2 EOF",
        http2::Error::Reset(_) => "HTTP/2 reset",
        http2::Error::GoAway(_) => "HTTP/2 GOAWAY",
        http2::Error::Status(401 | 403 | 404) => "map authorization",
        _ => http2_error(error),
    }
}
