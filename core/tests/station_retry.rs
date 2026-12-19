#![allow(clippy::disallowed_macros)]

#[path = "../../firmware/src/wifi/profile_order.rs"]
mod profile_order;
#[allow(
    unexpected_cfgs,
    reason = "The shared module also selects firmware board features."
)]
#[path = "../../firmware/src/wifi/retry.rs"]
mod retry;
#[allow(
    dead_code,
    reason = "The host test exercises the shared mapping for synchronous driver rejections."
)]
#[path = "../../vendor/esp-radio/src/wifi/station_association.rs"]
mod station_association;
#[path = "../../vendor/esp-radio/src/wifi/station_event.rs"]
mod station_event;

use core::time::Duration;

use retry::{
    ControlBackoff, Failures, RetryStart, StationAttemptError, WatchFailure, network_failure,
    next_station_attempt,
    station::{Action, Recovery, RestartResult, STABLE_PERIOD},
};

#[test]
fn saved_password_takes_precedence_and_unique_embedded_profiles_follow() {
    let saved = [("updated", "new"), ("saved-only", "saved")];
    let embedded = [
        ("embedded-first", "first"),
        ("updated", "old"),
        ("embedded-last", "last"),
    ];
    let merged = profile_order::with_fallbacks(saved.into_iter(), embedded.into_iter());
    assert!(merged.eq([
        ("updated", "new"),
        ("saved-only", "saved"),
        ("embedded-first", "first"),
        ("embedded-last", "last"),
    ]));
}

#[test]
fn station_uses_embedded_profiles_with_empty_storage() {
    let embedded = [("embedded", "configured")];
    let merged = profile_order::with_fallbacks(core::iter::empty(), embedded.into_iter());
    assert!(merged.eq(embedded));
}

#[test]
fn station_tries_other_saved_profiles_before_waiting() {
    assert_eq!(next_station_attempt(0, true), (1, 0));
    assert_eq!(next_station_attempt(1, false), (0, 5));
}

const fn seconds(value: u64) -> Duration {
    Duration::from_secs(value)
}

#[test]
fn station_completes_each_sweep_from_the_preferred_profile_before_restarting() {
    let mut recovery = Recovery::default().begin(2, 3, seconds(0));
    for (profile, at) in [(2, 0), (0, 1), (1, 2), (2, 7), (0, 8), (1, 9)] {
        assert_eq!(recovery.action(seconds(at)), Action::Associate(profile));
        recovery = recovery.attempt_failed(StationAttemptError::Association, seconds(at));
    }
    assert_eq!(recovery.action(seconds(18)), Action::WaitUntil(seconds(19)));
    assert_eq!(recovery.action(seconds(19)), Action::Restart(2));
    assert_eq!(recovery.sweep_failures(), 2);
}

#[test]
fn a_working_fallback_finishes_the_sweep_without_restarting() {
    let mut recovery = Recovery::default().begin(1, 3, seconds(0));
    for (profile, at, failure) in [
        (1, 0, StationAttemptError::Association),
        (2, 25, StationAttemptError::Dhcp),
        (0, 26, StationAttemptError::Association),
        (1, 31, StationAttemptError::Association),
        (2, 56, StationAttemptError::Dhcp),
    ] {
        assert_eq!(recovery.action(seconds(at)), Action::Associate(profile));
        recovery = recovery.attempt_failed(failure, seconds(at));
    }
    assert_eq!(recovery.action(seconds(56)), Action::Associate(0));
    recovery = recovery.dhcp_up();
    assert_eq!(recovery.action(seconds(81)), Action::NoProfiles);
    assert_eq!(recovery.sweep_failures(), 1);
}

#[test]
fn failed_preparation_normalizes_the_radio_without_completing_a_sweep() {
    let active = Recovery::default()
        .begin(1, 2, seconds(0))
        .attempt_failed(StationAttemptError::Association, seconds(20));
    assert_eq!(active.action(seconds(20)), Action::Associate(0));
    assert_eq!(StationAttemptError::Disconnect.label(), "disconnect");

    let disconnected = active.attempt_failed(StationAttemptError::Disconnect, seconds(25));
    assert_eq!(disconnected.sweep_failures(), 0);
    assert_eq!(disconnected.action(seconds(25)), Action::Restart(0));

    let started = disconnected.restarted(seconds(25), RestartResult::Started);
    assert_eq!(started.action(seconds(25)), Action::Associate(0));
    let uncertain = started.attempt_failed(StationAttemptError::Prepare, seconds(26));
    assert_eq!(uncertain.sweep_failures(), 0);
    assert_eq!(
        uncertain.action(seconds(84)),
        Action::WaitUntil(seconds(85))
    );
    assert_eq!(uncertain.action(seconds(85)), Action::Restart(0));
    let started = uncertain.restarted(seconds(85), RestartResult::Started);
    assert_eq!(started.action(seconds(85)), Action::Associate(0));
    assert_eq!(
        started
            .attempt_failed(StationAttemptError::Association, seconds(105))
            .action(seconds(105)),
        Action::Associate(1)
    );
}

#[test]
fn rejected_profiles_do_not_mask_failures_of_usable_profiles() {
    let mut recovery = Recovery::default().begin(1, 3, seconds(0));
    for (profile, at, failure, sweeps) in [
        (1, 0, StationAttemptError::Profile, 0),
        (2, 20, StationAttemptError::Association, 0),
        (0, 20, StationAttemptError::Profile, 1),
        (1, 25, StationAttemptError::Profile, 1),
        (2, 50, StationAttemptError::Dhcp, 1),
        (0, 50, StationAttemptError::Profile, 2),
    ] {
        assert_eq!(recovery.action(seconds(at)), Action::Associate(profile));
        recovery = recovery.attempt_failed(failure, seconds(at));
        assert_eq!(recovery.sweep_failures(), sweeps);
    }
    assert_eq!(recovery.action(seconds(59)), Action::WaitUntil(seconds(60)));
    assert_eq!(recovery.action(seconds(60)), Action::Restart(1));
}

#[test]
fn sweeps_with_only_rejected_profiles_do_not_restart_the_radio() {
    let mut recovery = Recovery::default().begin(1, 2, seconds(0));
    for at in [0, 5, 10, 15, 20] {
        for profile in [1, 0] {
            assert_eq!(recovery.action(seconds(at)), Action::Associate(profile));
            recovery = recovery.attempt_failed(StationAttemptError::Profile, seconds(at));
            assert_eq!(recovery.sweep_failures(), 0);
        }
        assert_eq!(
            recovery.action(seconds(at)),
            Action::WaitUntil(seconds(at.saturating_add(5)))
        );
    }
}

#[test]
fn an_all_rejected_sweep_clears_a_restart_pending_from_earlier_failures() {
    let recovery = Recovery::default()
        .begin(0, 1, seconds(0))
        .attempt_failed(StationAttemptError::Association, seconds(0))
        .attempt_failed(StationAttemptError::Association, seconds(5));
    assert_eq!(recovery.action(seconds(15)), Action::Restart(0));
    let recovery = recovery
        .restarted(seconds(15), RestartResult::Started)
        .attempt_failed(StationAttemptError::Association, seconds(15))
        .attempt_failed(StationAttemptError::Association, seconds(35));
    assert_eq!(recovery.sweep_failures(), 2);
    assert_eq!(recovery.action(seconds(55)), Action::Associate(0));
    let recovery = recovery.attempt_failed(StationAttemptError::Profile, seconds(55));
    assert_eq!(recovery.sweep_failures(), 0);
    assert_eq!(recovery.action(seconds(75)), Action::Associate(0));
}

#[derive(Debug)]
pub struct ConnectionError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiError {
    InvalidSsid,
    InvalidPassword,
    InvalidArguments,
    Other,
    OutOfMemory,
}

#[test]
fn rejected_connect_requests_never_count_as_association_attempts() {
    use station_association::StationAssociationError;

    for rejected in [WifiError::InvalidSsid, WifiError::InvalidPassword] {
        assert!(matches!(
            StationAssociationError::rejected_connect(rejected),
            StationAssociationError::Profile(error) if error == rejected
        ));
    }
    for rejected in [
        WifiError::Other,
        WifiError::OutOfMemory,
        WifiError::InvalidArguments,
    ] {
        assert!(matches!(
            StationAssociationError::rejected_connect(rejected),
            StationAssociationError::Prepare(error) if error == rejected
        ));
    }
}

#[test]
fn a_missing_profile_does_not_schedule_a_restart() {
    let recovery = Recovery::default().begin(0, 0, seconds(0));
    assert_eq!(recovery.action(seconds(3600)), Action::NoProfiles);
}

#[test]
fn short_dhcp_leases_keep_the_sweep_history_until_continuously_healthy() {
    let recovery = Recovery::default()
        .begin(0, 1, seconds(0))
        .attempt_failed(StationAttemptError::Dhcp, seconds(25));
    let healthy = recovery.dhcp_up();
    let short = healthy.observed_link(seconds(59));
    assert_eq!(short.sweep_failures(), 1);
    let next = short.begin(0, 1, seconds(100));
    assert_eq!(next.action(seconds(100)), Action::Associate(0));
    let next = next.attempt_failed(StationAttemptError::Association, seconds(101));
    assert_eq!(next.action(seconds(110)), Action::WaitUntil(seconds(111)));
    assert_eq!(next.action(seconds(111)), Action::Restart(0));

    let fresh = healthy.observed_link(STABLE_PERIOD);
    assert_eq!(fresh.sweep_failures(), 0);
    let fresh = fresh
        .begin(0, 1, seconds(100))
        .attempt_failed(StationAttemptError::Association, seconds(101));
    assert_eq!(fresh.action(seconds(104)), Action::WaitUntil(seconds(106)));
    assert_eq!(fresh.action(seconds(106)), Action::Associate(0));
}

#[test]
fn radio_errors_and_usb_profile_changes_keep_the_restart_cooldown() {
    let recovery = Recovery::default()
        .begin(0, 1, Duration::ZERO)
        .attempt_failed(StationAttemptError::Association, seconds(20))
        .attempt_failed(StationAttemptError::Dhcp, seconds(50));
    assert_eq!(recovery.action(seconds(60)), Action::Restart(0));

    // Both an unconfirmed stop and a partial start make association unavailable.
    let stop_failed = recovery.restarted(seconds(60), RestartResult::Uncertain);
    assert_eq!(
        stop_failed.action(seconds(119)),
        Action::WaitUntil(seconds(120))
    );
    assert_eq!(stop_failed.action(seconds(120)), Action::Restart(0));
    let start_failed = stop_failed.restarted(seconds(120), RestartResult::Uncertain);
    let changed = start_failed.begin(1, 2, seconds(121));
    assert_eq!(
        changed.action(seconds(179)),
        Action::WaitUntil(seconds(180))
    );
    assert_eq!(changed.action(seconds(180)), Action::Restart(1));

    let restarted = changed.restarted(seconds(180), RestartResult::Started);
    assert_eq!(restarted.action(seconds(180)), Action::Associate(1));
    assert_eq!(restarted.sweep_failures(), 0);
}

#[test]
fn failed_sweeps_continue_under_the_cooldown_with_a_bounded_delay() {
    let mut recovery = Recovery::default().begin(0, 1, Duration::ZERO);
    let mut now = Duration::ZERO;
    let mut previous_restart = None;
    let mut delays = Vec::new();
    for _ in 0..36 {
        match recovery.action(now) {
            Action::Associate(0) => {
                recovery = recovery.attempt_failed(StationAttemptError::Association, now);
            }
            Action::WaitUntil(at) => {
                delays.push(at.saturating_sub(now).as_secs());
                now = at;
            }
            Action::Restart(0) => {
                if let Some(previous) = previous_restart {
                    assert!(now.saturating_sub(previous) >= seconds(60));
                }
                previous_restart = Some(now);
                recovery = recovery.restarted(now, RestartResult::Started);
                assert_eq!(recovery.action(now), Action::Associate(0));
            }
            action => assert_eq!(action, Action::Associate(0)),
        }
    }
    assert!(previous_restart.is_some());
    assert!(delays.starts_with(&[5, 10, 20]));
    assert!(delays.iter().all(|delay| *delay <= 20));
}

#[test]
fn cancelling_an_attempt_leaves_the_same_profile_eligible() {
    let active = Recovery::default().begin(1, 3, seconds(0));
    assert_eq!(active.action(seconds(0)), Action::Associate(1));
    assert_eq!(active.action(seconds(4)), Action::Associate(1));
    assert_eq!(active.sweep_failures(), 0);

    let edited = active.begin(0, 2, seconds(5));
    assert_eq!(edited.action(seconds(5)), Action::Associate(0));
}

#[test]
fn recovering_within_the_modeled_budget_when_an_association_sticks_until_restart() {
    for profile_count in [1_usize, 3, 8] {
        let last = profile_count.saturating_sub(1);
        let mut recovery = Recovery::default().begin(0, profile_count, Duration::ZERO);
        let budget = seconds(
            u64::try_from(profile_count)
                .unwrap_or(u64::MAX)
                .saturating_mul(150)
                .saturating_add(120),
        );
        let mut restarted = None;
        let mut now = Duration::ZERO;
        let dhcp = loop {
            assert!(now <= budget, "profile count {profile_count}");
            match recovery.action(now) {
                Action::WaitUntil(at) => now = at,
                Action::Restart(_) => {
                    assert!(restarted.replace(now).is_none());
                    recovery = recovery.restarted(now, RestartResult::Started);
                }
                Action::Associate(profile) => {
                    now = now.saturating_add(seconds(50));
                    if restarted.is_some() && profile == last {
                        break now;
                    }
                    recovery = recovery.attempt_failed(StationAttemptError::Association, now);
                }
                Action::NoProfiles => break budget.saturating_add(seconds(1)),
            }
        };
        assert!(dhcp <= budget);
    }
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "The shared driver macro declares the same visibility in firmware and tests."
)]
mod driver_events {
    use super::station_event::declare_station_state;

    #[allow(
        clippy::enum_variant_names,
        reason = "Use the pinned driver's event names."
    )]
    enum WifiEvent {
        StationStart,
        StationStop,
        StationConnected,
        StationDisconnected,
    }

    declare_station_state!();

    #[test]
    fn late_station_events_cannot_raise_the_link_or_overwrite_stop() {
        use WifiEvent::*;
        use WifiStationState as S;

        assert_eq!(S::Stopping.after_event(StationStop), Some(S::Stopped));
        assert_eq!(S::Starting.after_event(StationStart), Some(S::Started));
        for state in [
            S::Stopping,
            S::Stopped,
            S::Uninitialized,
            S::ReadyToAssociate,
            S::RequiresRestart,
        ] {
            assert_eq!(state.after_event(StationConnected), None);
            assert_eq!(state.after_event(StationDisconnected), None);
        }
        assert_eq!(S::ReadyToAssociate.after_event(StationStop), None);
        assert_eq!(S::VerifyingAssociation.after_event(StationConnected), None);
        assert_eq!(
            S::VerifyingAssociation.after_event(StationDisconnected),
            Some(S::AssociationInterrupted)
        );
        assert_eq!(
            S::VerifiedAssociation.after_event(StationDisconnected),
            Some(S::CheckingLink)
        );
    }

    #[test]
    fn cancellation_survives_a_dropped_waiter_and_keeps_link_down() {
        use WifiEvent::*;
        use WifiStationState as S;

        assert_eq!(S::CancellingAssociation.after_event(StationConnected), None);
        assert_eq!(
            S::CancellingAssociation.after_event(StationDisconnected),
            Some(S::CancellationReported)
        );
        assert_eq!(S::CancellationReported.after_event(StationConnected), None);
    }

    #[test]
    fn another_disconnect_invalidates_a_driver_read_in_progress() {
        use WifiEvent::StationDisconnected;
        use WifiStationState as S;

        assert_eq!(
            S::VerifiedAssociation.after_event(StationDisconnected),
            Some(S::CheckingLink)
        );
        assert_eq!(
            S::ReconcilingLink.after_event(StationDisconnected),
            Some(S::CheckingLink)
        );
    }

    #[test]
    fn legacy_station_events_still_serve_the_provisioning_path() {
        use WifiEvent::*;
        use WifiStationState as S;

        assert_eq!(
            S::Connecting.after_event(StationConnected),
            Some(S::Connected)
        );
        assert_eq!(
            S::Disconnecting.after_event(StationDisconnected),
            Some(S::Disconnected)
        );
    }
}

#[test]
fn switches_on_three_consecutive_network_failures_and_wraps() {
    let mut failures = Failures::default();
    assert_eq!(failures.next_profile(true, 0, 2), None);
    assert_eq!(failures.next_profile(true, 0, 2), None);
    assert_eq!(failures.next_profile(true, 0, 2), Some(1));
    assert_eq!(failures.next_profile(true, 1, 2), None);
    assert_eq!(failures.next_profile(true, 1, 2), None);
    assert_eq!(failures.next_profile(true, 1, 2), Some(0));
}

#[test]
fn success_and_authorization_errors_interrupt_the_network_failure_series() {
    let mut failures = Failures::default();
    for other in [
        None,
        Some("map authorization"),
        Some("map expired"),
        Some("memory"),
    ] {
        assert_eq!(
            failures.next_profile(network_failure("map timeout"), 0, 2),
            None
        );
        assert_eq!(
            failures.next_profile(network_failure("Roughtime quorum unavailable"), 0, 2),
            None
        );
        assert_eq!(
            failures.next_profile(other.is_some_and(network_failure), 0, 2),
            None
        );
    }
}

#[test]
fn retries_without_switching_when_only_one_profile_exists() {
    let mut failures = Failures::default();
    for _ in 0..8 {
        assert_eq!(failures.next_profile(true, 0, 1), None);
    }
}

#[test]
fn healthy_live_transport_loss_retries_once_before_exponential_backoff() {
    let mut retry = ControlBackoff::default();
    let age = Duration::from_mins(1);
    let expires_in = Duration::from_secs(1);
    let first =
        RetryStart::after_failure(Some(age), Some(expires_in), WatchFailure::Map("Noise EOF"));
    let delays = [
        retry.next_delay(Some(age.as_secs()), first),
        retry.next_delay(None, RetryStart::Backoff),
        retry.next_delay(Some(1), RetryStart::Backoff),
        retry.next_delay(None, RetryStart::Backoff),
        retry.next_delay(None, RetryStart::Backoff),
        retry.next_delay(None, RetryStart::Backoff),
        retry.next_delay(None, RetryStart::Backoff),
    ];
    assert_eq!(delays, [0, 5, 10, 20, 40, 60, 60]);
}

#[test]
fn map_transport_errors_require_a_live_map_that_has_been_validated_for_a_minute() {
    let minimum = Duration::from_mins(1);
    let remaining = Duration::from_micros(1);
    for error in [
        "Noise EOF",
        "Noise reset",
        "Noise timeout",
        "HTTP/2 I/O",
        "HTTP/2 EOF",
        "map ended",
    ] {
        for (age, expires_in, expected) in [
            (Some(minimum), Some(remaining), 0),
            (Some(Duration::from_micros(59_999_999)), Some(remaining), 5),
            (Some(minimum), Some(Duration::ZERO), 5),
            (Some(minimum), None, 5),
            (None, Some(remaining), 5),
        ] {
            let start = RetryStart::after_failure(age, expires_in, WatchFailure::Map(error));
            assert_eq!(
                ControlBackoff::default().next_delay(age.map(|age| age.as_secs()), start),
                expected,
                "{error}: map age {age:?}, expires in {expires_in:?}",
            );
        }
    }
}

#[test]
fn tunnel_http2_io_error_retains_backoff_even_with_a_healthy_map() {
    let start = RetryStart::after_failure(
        Some(Duration::from_mins(10)),
        Some(Duration::from_secs(1)),
        WatchFailure::Tunnel("HTTP/2 I/O"),
    );
    assert_eq!(ControlBackoff::default().next_delay(Some(600), start), 5);
}

#[test]
fn map_authorization_errors_never_get_an_immediate_retry() {
    for error in [
        "map authorization",
        "map expired",
        "map identity",
        "map invalid",
        "map stale",
    ] {
        let start = RetryStart::after_failure(
            Some(Duration::from_secs(65)),
            Some(Duration::from_secs(1)),
            WatchFailure::Map(error),
        );
        assert_eq!(
            ControlBackoff::default().next_delay(Some(65), start),
            5,
            "{error}"
        );
    }
}
