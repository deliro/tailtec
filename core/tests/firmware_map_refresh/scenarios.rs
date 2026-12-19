#[path = "../../../firmware/src/control/direct/time.rs"]
mod direct_time;

use core::task::Poll;

use embassy_time::{Duration, Instant, MockDriver};
use embedded_io_async::ErrorKind;
use tailtec_core::{
    netmap::{IpPrefix, MapSnapshot, MapUpdate, Node},
    registration::node_key_text,
};

use crate::fixture::{
    CLOCK, FIXTURE, KEEPALIVE, LOCAL, MapMode, NODE_KEY, advance, attempts, closed, connect,
    control, full, full_with_dates, full_with_self, own_only, ping, receive, route, run,
    run_with_mode, setup_failure,
};

#[test]
fn healthy_and_missing_authenticated_frames_are_distinct() {
    run(
        [
            connect(
                0,
                &[0x88],
                [
                    receive(1, &full()),
                    receive(55, KEEPALIVE),
                    receive(113, KEEPALIVE),
                    receive(169, KEEPALIVE),
                    ping(223),
                ],
            ),
            connect(
                255,
                &[0x88],
                [
                    receive(256, KEEPALIVE),
                    receive(258, &full()),
                    receive(315, KEEPALIVE),
                ],
            ),
        ],
        |mut future, live| {
            for time in [
                0, 1, 55, 75, 113, 130, 169, 188, 223, 243, 244, 255, 256, 258, 288, 289, 315,
            ] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                if time > 0 {
                    assert!(route(live), "route closed at {time}s");
                }
            }
            assert_eq!(attempts(), [(0, false), (244, false)]);
            assert_eq!(FIXTURE.with_borrow(|fixture| fixture.key_fetches), 1);
        },
    );
}

#[test]
fn authenticated_close_and_repeated_transport_failures_are_rate_limited() {
    run(
        [
            connect(
                0,
                &[0x88],
                [receive(1, &full()), closed(11, ErrorKind::ConnectionReset)],
            ),
            connect(11, &[0x88], [closed(11, ErrorKind::ConnectionAborted)]),
            connect(16, &[0x88], [closed(16, ErrorKind::Other)]),
            connect(21, &[0x88], [receive(22, &full()), receive(76, KEEPALIVE)]),
        ],
        |mut future, live| {
            for time in [0, 1, 11, 12, 15, 16, 20, 21, 22, 76, 121] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                if time > 0 {
                    assert!(route(live), "route closed at {time}s");
                }
            }
            assert_eq!(
                attempts(),
                [(0, false), (11, false), (16, false), (21, false)]
            );
        },
    );
}

#[test]
fn early_replacement_timeout_leaves_remaining_lease_for_retry() {
    run(
        [
            connect(
                0,
                &[0x88],
                [receive(1, &full()), closed(11, ErrorKind::ConnectionReset)],
            ),
            connect(11, &[0x88], [ping(22)]),
            connect(71, &[0x88], [receive(80, &full())]),
        ],
        |mut future, live| {
            for time in [0, 1, 11, 22, 70, 71, 79, 80, 121] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                if time > 0 {
                    assert!(route(live), "route closed at {time}s");
                }
            }
            assert_eq!(attempts(), [(0, false), (11, false), (71, false)]);
        },
    );
}

#[test]
fn incomplete_replacement_and_keepalives_cannot_keep_old_policy_past_cutoff() {
    run(
        [
            connect(0, &[0x88], [receive(1, &full())]),
            connect(
                76,
                &[0x88],
                [
                    receive(90, KEEPALIVE),
                    receive(110, KEEPALIVE),
                    receive(121, &full()),
                ],
            ),
        ],
        |mut future, live| {
            for time in [0, 1, 75, 76, 90, 110, 120] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                if time > 0 {
                    assert!(route(live), "route closed at {time}s");
                }
            }
            assert_eq!(advance(future.as_mut(), 121), Poll::Ready(Err("map stale")));
            assert!(!route(live));
            assert_eq!(attempts(), [(0, false), (76, false)]);
        },
    );
}

#[test]
fn replacement_removes_absent_peers_and_acl_and_keeps_authenticated_time() {
    let initial = full().replacen('{', r#"{"ControlTime":"2016-03-05T00:00:00Z","#, 1);
    let replacement = own_only("").replace(r#","Peers":[],"PacketFilter":[]"#, "");
    run(
        [
            connect(0, &[0x88], [receive(1, &initial)]),
            connect(76, &[0x88], [receive(77, &replacement)]),
        ],
        |mut future, live| {
            for time in [0, 1, 76] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
            }
            assert!(route(live));
            let time = live.with_snapshot(MapSnapshot::control_time).flatten();
            assert!(time.is_some());
            assert_eq!(advance(future.as_mut(), 77), Poll::Pending);
            assert!(!route(live));
            assert_eq!(
                live.with_snapshot(|map| (
                    map.peers().len(),
                    map.summary().unwrap().rules,
                    map.control_time(),
                )),
                Some((0, 0, time))
            );
        },
    );
}

#[test]
fn on_time_acl_update_is_applied_without_reopening_stream() {
    run(
        [connect(
            0,
            &[0x88],
            [
                receive(1, &full()),
                receive(70, r#"{"PacketFilter":[]}"#),
                receive(125, KEEPALIVE),
            ],
        )],
        |mut future, live| {
            for time in [0, 1, 69] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
            }
            assert!(route(live));
            for time in [70, 76, 125, 130] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                assert!(!route(live));
                assert!(live.is_available());
            }
            assert_eq!(attempts(), [(0, false)]);
        },
    );
}

#[test]
fn replacement_rejects_revoked_expired_and_invalid_responses() {
    let wrong_key = node_key_text(&[7; 32]).unwrap();
    let own_key = node_key_text(&NODE_KEY).unwrap();
    for (replacement, reason) in [
        (
            connect(79, &[0x08, 3, b'4', b'0', b'3'], []),
            "map authorization",
        ),
        (
            connect(79, &[0x88], [receive(79, &own_only(r#","Expired":true"#))]),
            "map expired",
        ),
        (
            connect(79, &[0x88], [receive(79, r#"{"PacketFilter":[]}"#)]),
            "map missing initial",
        ),
        (
            connect(
                79,
                &[0x88],
                [receive(
                    79,
                    &own_only("").replace(own_key.as_str(), wrong_key.as_str()),
                )],
            ),
            "map identity",
        ),
        (connect(79, &[0x88], [receive(79, "{")]), "map invalid"),
        (
            connect(79, &[0x88], [closed(79, ErrorKind::InvalidData)]),
            "Noise record",
        ),
    ] {
        run(
            [connect(0, &[0x88], [receive(1, &full())]), replacement],
            |mut future, live| {
                for time in [0, 1, 76, 78] {
                    assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                }
                assert!(route(live));
                assert_eq!(advance(future.as_mut(), 79), Poll::Ready(Err(reason)));
                assert!(!route(live));
                assert_eq!(attempts(), [(0, false), (76, false)]);
            },
        );
    }
}

#[test]
fn self_key_expiry_keeps_its_earlier_deadline() {
    run(
        [connect(
            0,
            &[0x88],
            [receive(
                1,
                &full_with_self(r#","KeyExpiry":"2016-03-26T22:51:56Z""#),
            )],
        )],
        |mut future, live| {
            for time in [0, 1, 39] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
            }
            assert!(route(live));
            assert_eq!(advance(future.as_mut(), 40), Poll::Ready(Err("map stale")));
            assert!(!live.is_available());
            assert_eq!(attempts(), [(0, false)]);
        },
    );
}

#[test]
fn new_clock_preserves_the_live_map_and_is_used_for_the_next_tls_session() {
    run_with_mode(
        MapMode::Autonomous { prefer_tls: true },
        [
            connect(0, &[0x88], [receive(1, &full()), receive(55, KEEPALIVE)]),
            connect(130, &[0x88], [receive(131, &full())]),
        ],
        |mut future, live| {
            let start = Instant::now();
            live.refresh_clock(
                (CLOCK, start),
                start.saturating_add(Duration::from_secs(30)),
            );
            for time in [0, 1, 20] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending);
            }
            let refreshed = (CLOCK.saturating_add(21), Instant::now());
            live.refresh_clock(refreshed, start.saturating_add(Duration::from_secs(200)));
            for time in [30, 55, 129, 130, 131] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending);
                assert!(route(live));
            }
            assert_eq!(attempts(), [(0, true), (130, true)]);
            assert_eq!(
                FIXTURE.with_borrow(|fixture| fixture.tls_clocks.clone()),
                [(CLOCK, start), refreshed]
            );
        },
    );
}

#[test]
fn new_clock_tightens_key_expiry_without_waiting_for_a_map_update() {
    run(
        [connect(
            0,
            &[0x88],
            [receive(
                1,
                &full_with_self(r#","KeyExpiry":"2016-03-26T22:51:56Z""#),
            )],
        )],
        |mut future, live| {
            assert_eq!(advance(future.as_mut(), 0), Poll::Pending);
            assert_eq!(advance(future.as_mut(), 1), Poll::Pending);
            let now = Instant::now();
            live.refresh_clock(
                (CLOCK.saturating_add(35), now),
                now.saturating_add(Duration::from_secs(120)),
            );
            assert_eq!(advance(future.as_mut(), 5), Poll::Pending);
            assert!(route(live));
            assert_eq!(advance(future.as_mut(), 6), Poll::Pending);
            assert!(!route(live));
        },
    );
}

#[test]
fn direct_peer_policy_follows_forward_and_backward_authenticated_time_corrections() {
    let expires = r#","User":7,"Online":true,"KeyExpiry":"2016-03-26T22:51:56Z""#;
    run(
        [connect(
            0,
            &[0x88],
            [receive(1, &full_with_dates(r#","User":7"#, expires))],
        )],
        |mut future, live| {
            let start = Instant::now();
            for time in [0, 1, 25] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending);
            }
            let initial = (CLOCK, start);
            let cap = start.saturating_add(Duration::from_secs(120));
            let peer = core::net::Ipv4Addr::new(100, 64, 0, 2);
            let permitted = || {
                let now = live.clock(initial, direct_time::clock).unix_secs;
                live.with_snapshot(|map| map.permits_tcp_from(peer, LOCAL, 1080, now)) == Some(true)
            };
            assert!(permitted());
            let eligible = live.service_generation().unwrap();
            live.refresh_clock((CLOCK.saturating_add(45), Instant::now()), cap);
            assert!(!permitted());
            let without_peer = live.service_generation().unwrap();
            assert_ne!(without_peer, eligible);
            assert_eq!(advance(future.as_mut(), 45), Poll::Pending);
            live.refresh_clock((CLOCK.saturating_add(35), Instant::now()), cap);
            assert!(permitted());
            assert_ne!(live.service_generation(), Some(without_peer));
            assert_eq!(advance(future.as_mut(), 50), Poll::Pending);
            assert!(!permitted());
        },
    );
}

#[test]
fn pending_replacement_setup_is_capped_by_old_hard_deadline() {
    run(
        [
            connect(0, &[0x88], [receive(1, &full())]),
            connect(200, &[0x88], []),
            connect(200, &[0x88], []),
        ],
        |mut future, live| {
            for time in [0, 1, 76, 100, 101, 120] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending, "{time}s");
                if time > 0 {
                    assert!(route(live), "route closed at {time}s");
                }
            }
            assert_eq!(advance(future.as_mut(), 121), Poll::Ready(Err("map stale")));
            assert!(!route(live));
            assert_eq!(attempts(), [(0, false), (76, false), (101, false)]);
            assert_eq!(FIXTURE.with_borrow(|fixture| fixture.submissions), 1);
        },
    );
}

#[test]
fn validated_replacement_cannot_commit_at_the_old_cutoff() {
    run(
        [connect(0, &[0x88], [receive(1, &full())])],
        |mut future, live| {
            assert_eq!(advance(future.as_mut(), 0), Poll::Pending);
            assert_eq!(advance(future.as_mut(), 1), Poll::Pending);
            assert!(route(live));

            let mut own = Node {
                id: 1,
                key: NODE_KEY,
                ..Node::default()
            };
            own.addresses
                .try_push(IpPrefix::new(LOCAL.into(), 32).unwrap())
                .unwrap();
            let update = MapUpdate {
                node: Some(own),
                ..MapUpdate::default()
            };
            // Enter the publication path directly with a validated frame after the
            // clock reaches the cutoff, bypassing the preceding network read check.
            MockDriver::get().advance(Duration::from_secs(120));
            assert_eq!(control::replace_at_cutoff(live, update), Err("map stale"));
            assert!(!live.is_available());
        },
    );
}

#[test]
fn https_rsa_preflight_retries_without_replacing_the_live_map() {
    run_with_mode(
        MapMode::Autonomous { prefer_tls: true },
        [
            connect(0, &[0x88], [receive(1, &full())]),
            setup_failure(77, "TLS RSA memory"),
            connect(81, &[0x88], [receive(82, &full())]),
        ],
        |mut future, live| {
            for time in [0, 1, 76, 77, 80, 81] {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending);
                if time > 0 {
                    assert!(route(live));
                }
            }
            assert_eq!(advance(future.as_mut(), 82), Poll::Pending);
            assert_eq!(advance(future.as_mut(), 121), Poll::Pending);
            assert!(route(live));
            assert_eq!(attempts(), [(0, true), (76, true), (81, true)]);
        },
    );
}

#[test]
fn repeated_https_rsa_preflight_rejection_keeps_the_original_hard_cutoff() {
    let rejected = (76_u64..121)
        .step_by(5)
        .map(|time| setup_failure(time.saturating_add(1), "TLS RSA memory"));
    run_with_mode(
        MapMode::Autonomous { prefer_tls: true },
        core::iter::once(connect(0, &[0x88], [receive(1, &full())])).chain(rejected),
        |mut future, live| {
            for time in [0, 1].into_iter().chain(76..121) {
                assert_eq!(advance(future.as_mut(), time), Poll::Pending);
                if time > 0 {
                    assert!(route(live));
                }
            }
            assert_eq!(advance(future.as_mut(), 121), Poll::Ready(Err("map stale")));
            assert!(!route(live));
            let expected: Vec<_> = core::iter::once((0, true))
                .chain((76..121).step_by(5).map(|time| (time, true)))
                .collect();
            assert_eq!(attempts(), expected);
        },
    );
}

#[test]
fn https_authentication_and_generic_handshake_errors_fail_closed() {
    for reason in ["TLS", "TLS authentication", "Noise record"] {
        run_with_mode(
            MapMode::Autonomous { prefer_tls: true },
            [
                connect(0, &[0x88], [receive(1, &full())]),
                setup_failure(77, reason),
            ],
            |mut future, live| {
                for time in [0, 1, 76] {
                    assert_eq!(advance(future.as_mut(), time), Poll::Pending);
                }
                assert!(route(live));
                assert_eq!(advance(future.as_mut(), 77), Poll::Ready(Err(reason)));
                assert!(!route(live));
                assert_eq!(attempts(), [(0, true), (76, true)]);
            },
        );
    }
}

#[test]
fn standby_generation_tracks_eligibility_and_the_current_key_at_each_address() {
    let initial = full_with_self(r#","User":7"#)
        .replace(r#""ID":2,"Key""#, r#""ID":2,"User":7,"Online":false,"Key""#);
    let new_key = node_key_text(&[6; 32]).unwrap();
    let new_identity = format!(r#"{{"PeersChangedPatch":[{{"NodeID":2,"Key":"{new_key}"}}]}}"#);
    run(
        [connect(
            0,
            &[0x88],
            [
                receive(1, &initial),
                receive(2, r#"{"OnlineChange":{"2":true}}"#),
                receive(3, KEEPALIVE),
                receive(
                    4,
                    r#"{"PeersChangedPatch":[{"NodeID":2,"Endpoints":["192.0.2.1:1234"]}]}"#,
                ),
                receive(5, &new_identity),
                receive(6, r#"{"OnlineChange":{"2":false}}"#),
                receive(7, r#"{"OnlineChange":{"2":true}}"#),
            ],
        )],
        |mut future, live| {
            assert_eq!(advance(future.as_mut(), 1), Poll::Pending);
            let offline = live.service_generation().unwrap();
            assert_eq!(advance(future.as_mut(), 2), Poll::Pending);
            let online = live.service_generation().unwrap();
            assert_ne!(online, offline);
            for at in [3, 4] {
                assert_eq!(advance(future.as_mut(), at), Poll::Pending);
                assert_eq!(live.service_generation(), Some(online));
            }
            assert_eq!(advance(future.as_mut(), 5), Poll::Pending);
            let replaced = live.service_generation().unwrap();
            assert_ne!(replaced, online);
            assert_eq!(advance(future.as_mut(), 7), Poll::Pending);
            assert_ne!(live.service_generation(), Some(replaced));
        },
    );
}
