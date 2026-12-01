#![allow(clippy::disallowed_macros)]

#[path = "../../firmware/src/wifi/retry.rs"]
mod retry;

use core::time::Duration;

use retry::{ControlBackoff, Failures, RetryStart, WatchFailure, network_failure};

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
