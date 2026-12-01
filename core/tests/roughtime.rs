#![allow(clippy::disallowed_macros, clippy::expect_used)]

use tailtec_core::roughtime::{
    NONCE_BYTES, PACKET_BYTES, Profile, Sample, TimeQuorum, request, verify,
};

#[path = "roughtime/fixture.rs"]
mod fixture;

use fixture::{Version, signed_reply};

#[test]
fn verifies_rfc_and_draft_replies_using_test_keys() {
    for version in [Version::Rfc10049, Version::Draft19, Version::Draft11] {
        let reply = signed_reply(&version).expect("synthetic reply");
        let profile = version.profile();
        let mut packet = [0; PACKET_BYTES];
        request(profile, &reply.key, &reply.nonce, &mut packet).expect("request");
        let sample = verify(profile, &reply.key, &reply.nonce, &packet, &reply.packet)
            .expect("authenticated sample");
        assert_eq!(sample.midpoint, reply.midpoint);
        assert_eq!(sample.radius, reply.radius);
    }
}

#[test]
fn rejects_replay_wrong_trust_root_and_truncated_packets() {
    for version in [Version::Draft19, Version::Draft11] {
        let reply = signed_reply(&version).expect("synthetic reply");
        let profile = version.profile();
        let mut packet = [0; PACKET_BYTES];
        request(profile, &reply.key, &reply.nonce, &mut packet).expect("request");
        assert!(verify(profile, &[0; 32], &reply.nonce, &packet, &reply.packet).is_none());
        for size in 0..reply.packet.len() {
            let prefix = reply.packet.get(..size).expect("shortened response");
            assert!(verify(profile, &reply.key, &reply.nonce, &packet, prefix).is_none());
        }
        let new_nonce = &[0; NONCE_BYTES];
        request(profile, &reply.key, new_nonce, &mut packet).expect("fresh request");
        assert!(verify(profile, &reply.key, new_nonce, &packet, &reply.packet).is_none());
    }
}

#[test]
fn modern_reply_authenticates_the_entire_request() {
    let reply = signed_reply(&Version::Rfc10049).expect("synthetic reply");
    let mut packet = [0; PACKET_BYTES];
    request(Profile::Modern, &reply.key, &reply.nonce, &mut packet).expect("request");
    *packet.last_mut().expect("request padding") ^= 1;
    assert!(
        verify(
            Profile::Modern,
            &reply.key,
            &reply.nonce,
            &packet,
            &reply.packet
        )
        .is_none()
    );
}

const fn time(midpoint: u64) -> Sample {
    Sample {
        midpoint,
        radius: 1,
    }
}

#[test]
fn quorum_requires_two_distinct_pins_and_prefers_three_observations() {
    let mut quorum = TimeQuorum::<3>::default();
    assert_eq!(quorum.estimate(0, 2), None);
    assert!(quorum.observe([1; 32], time(1000), 0, 0));
    assert!(!quorum.observe([1; 32], time(1000), 0, 0));
    assert_eq!(quorum.estimate(0, 1), None);
    assert!(quorum.observe([2; 32], time(1000), 0, 0));
    assert_eq!(quorum.estimate(0, 3), None);
    assert_eq!(quorum.estimate(0, 2), Some(1000));
    assert!(quorum.observe([3; 32], time(1000), 0, 0));
    assert_eq!(quorum.estimate(0, 3), Some(1000));
}

#[test]
fn quorum_requires_overlap_and_accepts_two_out_of_three() {
    let mut quorum = TimeQuorum::<3>::default();
    assert!(quorum.observe([1; 32], time(1900), 0, 0));
    assert!(quorum.observe([2; 32], time(1000), 0, 0));
    assert_eq!(quorum.estimate(0, 2), None);
    assert!(quorum.observe([3; 32], time(1000), 0, 0));
    assert_eq!(quorum.estimate(0, 3), Some(1000));
}

#[test]
fn quorum_rejects_delayed_replies_and_compares_times_at_one_instant() {
    let mut quorum = TimeQuorum::<3>::default();
    assert!(quorum.observe([1; 32], time(1000), 0, 0));
    assert!(!quorum.observe([2; 32], time(1003), 0, 3000));
    assert_eq!(quorum.estimate(3000, 2), None);
    assert!(quorum.observe([2; 32], time(1003), 3000, 3000));
    assert_eq!(quorum.estimate(3000, 2), Some(1003));
}
