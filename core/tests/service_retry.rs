#![allow(clippy::disallowed_macros)]

#[path = "../../firmware/src/wifi/service_retry.rs"]
mod service_retry;

use core::{net::Ipv4Addr, time::Duration};

use service_retry::{Attempt, SelectedAttempt, Selection, Sweep, SweepOutcome, SwitchCooldown};

const FIRST: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

fn record(sweep: &mut Sweep, attempt: Attempt, result: Result<(), &str>) {
    sweep.record(
        SelectedAttempt {
            attempt,
            eligible_generation: Some(1),
        },
        Some(1),
        result,
    );
}

#[test]
fn no_authorized_peer_cannot_establish_an_infrastructure_failure() {
    let sweep = Sweep::default();
    let peers = core::iter::empty;
    assert_eq!(sweep.select(peers), Selection::NoPeer);
    assert_eq!(sweep.outcome(peers()), SweepOutcome::Inconclusive);
}

#[test]
fn waiting_for_clients_or_an_absent_peer_cannot_switch_wifi() {
    for (direct, relay) in [
        (Err("SOCKS peer idle"), Err("DERP connect timeout")),
        (Err("direct discovery timeout"), Err("DERP peer gone")),
        (Err("direct discovery timeout"), Ok(())),
        (Err("direct discovery timeout"), Err("TCP policy")),
        (
            Err("direct discovery timeout"),
            Err("TCP tunnel wire memory"),
        ),
    ] {
        let mut sweep = Sweep::default();
        record(&mut sweep, Attempt::Direct(FIRST), direct);
        record(&mut sweep, Attempt::Relay(FIRST), relay);
        let outcome = sweep.outcome(core::iter::once(FIRST));
        assert_eq!(outcome, SweepOutcome::Inconclusive);
        let cooldown = SwitchCooldown::default();
        assert_eq!(cooldown.next_profile(outcome, Duration::ZERO, 0, 2), None);
    }
}

#[test]
fn a_wifi_switch_requires_both_routes_to_fail_for_every_current_candidate() {
    let peers = || [SECOND, FIRST].into_iter();
    let mut sweep = Sweep::default();
    assert_eq!(sweep.select(peers), Selection::Try(Attempt::Direct(FIRST)));
    record(
        &mut sweep,
        Attempt::Direct(FIRST),
        Err("direct discovery timeout"),
    );
    assert_eq!(sweep.select(peers), Selection::Try(Attempt::Relay(FIRST)));
    record(
        &mut sweep,
        Attempt::Relay(FIRST),
        Err("DERP connect timeout"),
    );
    assert_eq!(sweep.outcome(peers()), SweepOutcome::Inconclusive);
    assert_eq!(sweep.select(peers), Selection::Try(Attempt::Direct(SECOND)));
    record(
        &mut sweep,
        Attempt::Direct(SECOND),
        Err("direct candidates"),
    );
    assert_eq!(sweep.select(peers), Selection::Try(Attempt::Relay(SECOND)));
    record(&mut sweep, Attempt::Relay(SECOND), Err("DERP TCP"));
    assert_eq!(sweep.select(peers), Selection::Complete);
    let outcome = sweep.outcome(peers());
    assert_eq!(outcome, SweepOutcome::InfrastructureUnavailable);
    let cooldown = SwitchCooldown::default();
    assert_eq!(cooldown.next_profile(outcome, Duration::ZERO, 0, 1), None);
    assert_eq!(
        cooldown.next_profile(outcome, Duration::ZERO, 0, 2),
        Some(1)
    );
    assert_eq!(
        sweep.outcome(core::iter::empty()),
        SweepOutcome::Inconclusive
    );
}

#[test]
fn a_new_peer_must_receive_both_attempts_before_the_next_wifi_switch() {
    let mut sweep = Sweep::default();
    record(
        &mut sweep,
        Attempt::Direct(SECOND),
        Err("direct discovery timeout"),
    );
    record(&mut sweep, Attempt::Relay(SECOND), Err("DERP DNS"));
    let peers = || [FIRST, SECOND].into_iter();
    assert_eq!(sweep.select(peers), Selection::Complete);
    assert_eq!(sweep.outcome(peers()), SweepOutcome::Inconclusive);
}

#[test]
fn relay_reconnect_discards_previous_route_failure_evidence() {
    let mut sweep = Sweep::default();
    let peers = || core::iter::once(FIRST);
    record(
        &mut sweep,
        Attempt::Direct(FIRST),
        Err("direct discovery timeout"),
    );
    record(
        &mut sweep,
        Attempt::Relay(FIRST),
        Err("DERP standby reconnect"),
    );
    assert_eq!(sweep.select(peers), Selection::Try(Attempt::Relay(FIRST)));
    record(
        &mut sweep,
        Attempt::Relay(FIRST),
        Err("DERP connect timeout"),
    );
    assert_eq!(sweep.outcome(peers()), SweepOutcome::Inconclusive);
}

#[test]
fn switching_wifi_is_rate_limited_and_a_recovered_service_does_not_switch_back() {
    let cooldown = SwitchCooldown::after_switch(Duration::from_secs(10));
    let mut sweep = Sweep::default();
    let peers = || core::iter::once(FIRST);
    record(
        &mut sweep,
        Attempt::Direct(FIRST),
        Err("direct discovery timeout"),
    );
    record(&mut sweep, Attempt::Relay(FIRST), Err("DERP TCP"));
    let outage = sweep.outcome(peers());
    assert_eq!(
        cooldown.next_profile(outage, Duration::from_secs(69), 1, 2),
        None
    );
    assert_eq!(
        cooldown.next_profile(outage, Duration::from_secs(70), 1, 2),
        Some(0)
    );

    let mut recovered = Sweep::default();
    record(
        &mut recovered,
        Attempt::Direct(FIRST),
        Err("direct discovery timeout"),
    );
    record(&mut recovered, Attempt::Relay(FIRST), Ok(()));
    assert_eq!(
        cooldown.next_profile(recovered.outcome(peers()), Duration::from_secs(120), 1, 2),
        None
    );
}

#[test]
fn a_previously_offline_peer_needs_fresh_route_attempts_after_waking() {
    let mut sweep = Sweep::default();
    let offline_direct = SelectedAttempt {
        attempt: Attempt::Direct(FIRST),
        eligible_generation: None,
    };
    let offline_relay = SelectedAttempt {
        attempt: Attempt::Relay(FIRST),
        eligible_generation: None,
    };
    sweep.record(offline_direct, Some(1), Err("direct discovery timeout"));
    sweep.record(offline_relay, Some(1), Err("DERP connect timeout"));
    sweep.observe_generation(Some(2));
    assert_eq!(
        sweep.outcome(core::iter::once(FIRST)),
        SweepOutcome::Inconclusive
    );

    let mut sweep = Sweep::default();
    sweep.record(offline_direct, Some(1), Err("direct discovery timeout"));
    sweep.record(
        SelectedAttempt {
            attempt: Attempt::Relay(FIRST),
            eligible_generation: Some(2),
        },
        Some(2),
        Err("DERP connect timeout"),
    );
    assert_eq!(
        sweep.outcome(core::iter::once(FIRST)),
        SweepOutcome::Inconclusive
    );
}

#[test]
fn a_changed_generation_invalidates_both_finished_and_in_flight_attempts() {
    let mut sweep = Sweep::default();
    record(
        &mut sweep,
        Attempt::Direct(FIRST),
        Err("direct discovery timeout"),
    );
    record(
        &mut sweep,
        Attempt::Relay(FIRST),
        Err("DERP connect timeout"),
    );
    let peers = || core::iter::once(FIRST);
    assert_eq!(
        sweep.outcome(peers()),
        SweepOutcome::InfrastructureUnavailable
    );
    sweep.observe_generation(Some(1));
    assert_eq!(
        sweep.outcome(peers()),
        SweepOutcome::InfrastructureUnavailable
    );
    sweep.observe_generation(Some(2));
    assert_eq!(sweep.outcome(peers()), SweepOutcome::Inconclusive);

    let mut sweep = Sweep::default();
    record(
        &mut sweep,
        Attempt::Direct(FIRST),
        Err("direct discovery timeout"),
    );
    sweep.record(
        SelectedAttempt {
            attempt: Attempt::Relay(FIRST),
            eligible_generation: Some(1),
        },
        Some(2),
        Err("DERP connect timeout"),
    );
    assert_eq!(sweep.outcome(peers()), SweepOutcome::Inconclusive);
}
