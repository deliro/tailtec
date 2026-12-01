#![allow(clippy::disallowed_macros, clippy::unwrap_used)]

use core::net::{IpAddr, Ipv4Addr};
use tailtec_core::netmap::{
    Destination, FilterRule, IpPrefix, IpRange, MapError, MapSnapshot, MapString, MapUpdate,
    MapVec, NamedFilter, Node, PeerPatch, Rules,
};

fn node(id: u8) -> Node {
    let mut node = Node {
        id: u64::from(id),
        key: [id; 32],
        ..Node::default()
    };
    node.addresses
        .try_push(IpPrefix::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, id)), 32).unwrap())
        .unwrap();
    node
}

fn rules() -> Rules {
    let mut rules = Rules::new();
    rules.try_push(FilterRule::default()).unwrap();
    rules
}

fn named(name: &str, rules: Option<Rules>) -> NamedFilter {
    NamedFilter {
        name: MapString::try_from_str(name).unwrap(),
        rules,
    }
}

#[test]
fn keepalive_does_not_initialize_and_failed_stream_cannot_be_reused() {
    let mut snapshot = MapSnapshot::new();
    snapshot
        .apply(MapUpdate {
            keep_alive: true,
            node: Some(node(1)),
            ..MapUpdate::default()
        })
        .unwrap();
    assert!(snapshot.summary().is_none());
    assert_eq!(
        snapshot.apply(MapUpdate::default()),
        Err(MapError::MissingInitial)
    );
    assert_eq!(
        snapshot.apply(MapUpdate {
            node: Some(node(1)),
            ..MapUpdate::default()
        }),
        Err(MapError::Invalid)
    );
}

#[test]
fn peer_upsert_removal_patch_and_full_replacement() {
    let mut snapshot = MapSnapshot::new();
    let mut initial = MapUpdate {
        node: Some(node(1)),
        peers: Some(MapVec::new()),
        ..MapUpdate::default()
    };
    initial.peers.as_mut().unwrap().try_push(node(2)).unwrap();
    initial.peers.as_mut().unwrap().try_push(node(3)).unwrap();
    snapshot.apply(initial).unwrap();

    let mut delta = MapUpdate {
        peers: Some(MapVec::new()),
        ..MapUpdate::default()
    };
    delta.peers_removed.try_push(2).unwrap();
    delta.peers_changed.try_push(node(4)).unwrap();
    delta.online_change.try_push((4, true)).unwrap();
    delta
        .peers_changed_patch
        .try_push(PeerPatch {
            id: 3,
            key: Some([9; 32]),
            home_derp: Some(12),
            ..PeerPatch::default()
        })
        .unwrap();
    delta
        .peers_changed_patch
        .try_push(PeerPatch {
            id: 10,
            key: Some([10; 32]),
            ..PeerPatch::default()
        })
        .unwrap();
    snapshot.apply(delta).unwrap();
    assert!(snapshot.peer(&[2; 32]).is_none());
    assert!(snapshot.peer(&[3; 32]).is_none());
    assert!(snapshot.peer(&[10; 32]).is_none());
    assert_eq!(snapshot.peer(&[9; 32]).unwrap().home_derp, Some(12));
    assert_eq!(snapshot.peer(&[4; 32]).unwrap().online, Some(true));

    let mut full = MapUpdate {
        peers: Some(MapVec::new()),
        ..MapUpdate::default()
    };
    full.peers.as_mut().unwrap().try_push(node(5)).unwrap();
    full.peers_removed.try_push(5).unwrap();
    snapshot.apply(full).unwrap();
    assert_eq!(snapshot.peers().len(), 1);
    assert!(snapshot.peer(&[5; 32]).is_some());
}

#[test]
fn packet_filters_have_distinct_partial_replacement_and_clear_semantics() {
    let mut snapshot = MapSnapshot::new();
    let mut initial = MapUpdate {
        node: Some(node(1)),
        packet_filter: Some(rules()),
        ..MapUpdate::default()
    };
    initial
        .packet_filters
        .try_push(named("custom", Some(rules())))
        .unwrap();
    snapshot.apply(initial).unwrap();
    assert_eq!(snapshot.summary().unwrap().rules, 2);
    snapshot.apply(MapUpdate::default()).unwrap();
    assert_eq!(snapshot.summary().unwrap().rules, 2);
    snapshot
        .apply(MapUpdate {
            packet_filter: Some(Rules::new()),
            ..MapUpdate::default()
        })
        .unwrap();
    assert_eq!(snapshot.summary().unwrap().rules, 1);

    let mut named_reset = MapUpdate {
        packet_filter: Some(rules()),
        ..MapUpdate::default()
    };
    named_reset
        .packet_filters
        .try_push(named("*", None))
        .unwrap();
    named_reset
        .packet_filters
        .try_push(named("other", Some(rules())))
        .unwrap();
    snapshot.apply(named_reset).unwrap();
    assert_eq!(snapshot.summary().unwrap().rules, 1);

    let mut remove = MapUpdate::default();
    remove
        .packet_filters
        .try_push(named("other", None))
        .unwrap();
    snapshot.apply(remove).unwrap();
    assert_eq!(snapshot.summary().unwrap().rules, 0);
}

#[test]
fn invalid_policy_discards_the_entire_published_snapshot() {
    let mut snapshot = MapSnapshot::new();
    let mut initial = MapUpdate {
        node: Some(node(1)),
        packet_filter: Some(rules()),
        ..MapUpdate::default()
    };
    initial.peers_changed.try_push(node(2)).unwrap();
    snapshot.apply(initial).unwrap();
    assert!(snapshot.peer(&[2; 32]).is_some());

    let mut policy = Rules::new();
    let mut rule = FilterRule::default();
    rule.destinations
        .try_push(Destination {
            addresses: IpRange::Any,
            first_port: 500,
            last_port: 400,
        })
        .unwrap();
    policy.try_push(rule).unwrap();
    let mut invalid = MapUpdate {
        packet_filter: Some(policy),
        ..MapUpdate::default()
    };
    invalid.peers_changed.try_push(node(3)).unwrap();
    assert_eq!(snapshot.apply(invalid), Err(MapError::Invalid));
    assert!(snapshot.summary().is_none());
    assert_eq!(snapshot.peers(), []);
}

#[test]
fn aggregate_policy_budget_rejects_dense_rules_within_each_local_limit() {
    let mut snapshot = MapSnapshot::new();
    let mut policy = Rules::new();
    for _ in 0..32 {
        let mut rule = FilterRule::default();
        for _ in 0..32 {
            rule.sources.try_push(IpRange::Any).unwrap();
            rule.destinations
                .try_push(Destination {
                    addresses: IpRange::Any,
                    first_port: 1,
                    last_port: 443,
                })
                .unwrap();
        }
        policy.try_push(rule).unwrap();
    }
    let update = MapUpdate {
        node: Some(node(1)),
        packet_filter: Some(policy),
        ..MapUpdate::default()
    };
    assert_eq!(snapshot.apply(update), Err(MapError::Capacity));
    assert!(snapshot.summary().is_none());
}
