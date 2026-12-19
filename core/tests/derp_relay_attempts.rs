#![allow(clippy::disallowed_macros, clippy::unwrap_used)]

#[allow(
    clippy::redundant_pub_crate,
    reason = "Firmware restricts the attempt policy to its DERP parent module."
)]
#[path = "../../firmware/src/control/derp/relay_attempts.rs"]
mod relay_attempts;

use relay_attempts::Attempts;

#[test]
fn a_failed_first_relay_allows_the_next_eligible_relay_to_connect() {
    let candidates = || [None, Some("unreachable"), None, Some("working")].into_iter();
    let (first, attempts) = Attempts::default().next(candidates()).unwrap();
    assert_eq!((first, attempts.number()), ("unreachable", 2));
    let attempts = attempts.failed("DERP connect timeout");
    let (second, attempts) = attempts.next(candidates()).unwrap();
    assert_eq!((second, attempts.number()), ("working", 4));
    assert!(attempts.next(candidates()).is_none());
}

#[test]
fn relay_retries_are_bounded_by_the_maximum_number_of_nodes() {
    // Even a malformed caller-supplied list cannot extend a sweep.
    let candidates = || (0..100).map(Some);
    let mut attempts = Attempts::default();
    for node in 0..8 {
        let (candidate, next) = attempts.next(candidates()).unwrap();
        assert_eq!(candidate, node);
        attempts = next.failed("DERP TCP");
    }
    assert!(attempts.next(candidates()).is_none());
    assert_eq!(attempts.error(), "DERP TCP");
}

#[test]
fn a_relay_authentication_failure_prevents_classifying_the_sweep_as_unreachable() {
    let attempts = Attempts::default()
        .failed("DERP DNS")
        .failed("DERP TLS authentication")
        .failed("DERP connect timeout");
    assert_eq!(attempts.error(), "DERP TLS authentication");
}
