#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use core::net::{IpAddr, Ipv4Addr};
use tailtec_core::netmap::{
    Destination, FilterRule, IpPrefix, IpRange, MapSnapshot, MapUpdate, Node, PeerPatch, Protocols,
    Rules,
};

const PEER: [u8; 32] = [2; 32];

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

fn snapshot(protocols: Protocols) -> MapSnapshot {
    let mut rule = FilterRule {
        protocols,
        ..FilterRule::default()
    };
    rule.sources
        .try_push(IpRange::Inclusive {
            first: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            last: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
        })
        .unwrap();
    rule.destinations
        .try_push(Destination {
            addresses: IpRange::Prefix(
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 24).unwrap(),
            ),
            first_port: 440,
            last_port: 443,
        })
        .unwrap();
    let mut rules = Rules::new();
    rules.try_push(rule).unwrap();

    let mut update = MapUpdate {
        node: Some(node(1)),
        packet_filter: Some(rules),
        ..MapUpdate::default()
    };
    update.peers_changed.try_push(node(2)).unwrap();
    update.peers_changed.try_push(node(3)).unwrap();
    let mut snapshot = MapSnapshot::new();
    snapshot.apply(update).unwrap();
    snapshot
}

fn packet(protocol: u8, payload_len: u8) -> [u8; 48] {
    let mut packet = [0; 48];
    packet[0] = 0x45;
    packet[3] = 20_u8.saturating_add(payload_len);
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&[100, 64, 0, 2]);
    packet[16..20].copy_from_slice(&[100, 64, 0, 1]);
    packet
}

#[test]
fn owner_service_requires_both_current_ownership_and_acl() {
    let mut protocols = Protocols::empty();
    protocols.insert(6);
    let mut map = snapshot(protocols);
    let local = Ipv4Addr::new(100, 64, 0, 1);
    let source = Ipv4Addr::new(100, 64, 0, 2);
    assert!(map.permits_inbound_tcp(&PEER, source, local, 443, 1));
    assert!(!map.permits_owner_tcp(&PEER, source, local, 443, 1));
    let user = 9_007_199_254_740_993;
    let mut update = MapUpdate {
        node: Some(Node { user, ..node(1) }),
        ..MapUpdate::default()
    };
    update
        .peers_changed
        .try_push(Node {
            user,
            key_expiry: Some(10),
            ..node(2)
        })
        .unwrap();
    update
        .peers_changed
        .try_push(Node { user: 7, ..node(3) })
        .unwrap();
    map.apply(update).unwrap();
    assert!(map.permits_owner_tcp(&PEER, source, local, 443, 1));
    assert!(map.owner_tcp_peers(443, 1).eq([source]));
    assert!(map.owner_tcp_peers(444, 1).next().is_none());
    assert!(map.owner_tcp_peers(443, 10).next().is_none());
    let mut update = MapUpdate::default();
    update
        .peers_changed
        .try_push(Node { user: 7, ..node(2) })
        .unwrap();
    map.apply(update).unwrap();
    assert!(!map.permits_owner_tcp(&PEER, source, local, 443, 1));
}

#[test]
fn standby_peer_selection_excludes_only_peers_known_offline() {
    let mut map = snapshot(Protocols::default());
    let user = 7;
    let mut update = MapUpdate {
        node: Some(Node { user, ..node(1) }),
        ..MapUpdate::default()
    };
    for (id, online) in [(2, Some(true)), (3, Some(false)), (4, None)] {
        update
            .peers_changed
            .try_push(Node {
                user,
                online,
                ..node(id)
            })
            .unwrap();
    }
    update
        .peers_changed
        .try_push(Node {
            user: 8,
            online: Some(true),
            ..node(5)
        })
        .unwrap();
    map.apply(update).unwrap();

    let [current, offline, unknown] = [2, 3, 4].map(|id| Ipv4Addr::new(100, 64, 0, id));
    assert!(map.owner_tcp_standby_peers(443, 1).eq([current, unknown]));
    assert!(map.owner_tcp_peers(443, 1).eq([current, offline, unknown]));

    let mut update = MapUpdate::default();
    update.online_change.try_push((3, true)).unwrap();
    map.apply(update).unwrap();
    assert!(
        map.owner_tcp_standby_peers(443, 1)
            .eq([current, offline, unknown])
    );
}

#[test]
fn packet_key_source_destination_protocol_and_port_all_must_match() {
    let mut protocols = Protocols::empty();
    protocols.insert(6);
    let snapshot = snapshot(protocols);
    let mut tcp = packet(6, 20);
    tcp[22..24].copy_from_slice(&443_u16.to_be_bytes());
    tcp[32] = 0x50;
    assert_eq!(
        snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1),
        Some(&tcp[..40])
    );
    assert_eq!(snapshot.authorize_inbound_ipv4(&[3; 32], &tcp, 1), None);
    tcp[15] = 3;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1), None);
    tcp[15] = 2;
    tcp[19] = 4;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1), None);
    tcp[19] = 1;
    tcp[23] = 190;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1), None);

    let mut udp = packet(17, 8);
    udp[22..24].copy_from_slice(&443_u16.to_be_bytes());
    udp[25] = 8;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &udp, 1), None);
}

#[test]
fn ingress_rejects_fragments_and_malformed_transport_and_options() {
    let snapshot = snapshot(Protocols::default());
    let mut udp = packet(17, 8);
    udp[22..24].copy_from_slice(&440_u16.to_be_bytes());
    udp[25] = 8;
    assert_eq!(
        snapshot.authorize_inbound_ipv4(&PEER, &udp, 1),
        Some(&udp[..28])
    );
    udp[25] = 9;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &udp, 1), None);
    udp[25] = 8;
    udp[6] = 0x20;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &udp, 1), None);
    udp[6] = 0x40;
    udp[7] = 1;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &udp, 1), None);
    udp[7] = 0;
    udp[0] = 0x46;
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &udp, 1), None);
}

#[test]
fn udp_service_preflight_requires_the_exact_peer_address_protocol_and_port() {
    let source = Ipv4Addr::new(100, 64, 0, 2);
    let destination = Ipv4Addr::new(100, 64, 0, 1);
    let mut protocols = Protocols::empty();
    protocols.insert(17);
    let udp = snapshot(protocols);
    assert!(udp.permits_inbound_udp(&PEER, source, destination, 440, 1));
    assert!(!udp.permits_inbound_tcp(&PEER, source, destination, 440, 1));
    assert!(!udp.permits_inbound_udp(&PEER, source, destination, 439, 1));
    assert!(!udp.permits_inbound_udp(&[3; 32], source, destination, 440, 1));
    assert!(!udp.permits_inbound_udp(&PEER, destination, source, 440, 1));
}

#[test]
fn packet_policy_updates_revoke_existing_traffic_and_bad_maps_close_it() {
    let mut snapshot = snapshot(Protocols::default());
    let mut tcp = packet(6, 20);
    tcp[22..24].copy_from_slice(&441_u16.to_be_bytes());
    tcp[32] = 0x50;
    tcp[33] = 0x10;
    assert!(snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1).is_some());
    snapshot
        .apply(MapUpdate {
            packet_filter: Some(Rules::new()),
            ..MapUpdate::default()
        })
        .unwrap();
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1), None);

    let mut snapshot = self::snapshot(Protocols::default());
    snapshot.invalidate();
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &tcp, 1), None);
}

#[test]
fn echo_requires_policy_current_key_and_unexpired_peer() {
    let mut snapshot = snapshot(Protocols::default());
    let mut echo = packet(1, 8);
    echo[20] = 8;
    assert_eq!(
        snapshot.authorize_inbound_ipv4(&PEER, &echo, 1),
        Some(&echo[..28])
    );
    echo[20] = 0;
    assert_eq!(
        snapshot.authorize_inbound_ipv4(&PEER, &echo, 1),
        Some(&echo[..28])
    );

    let mut update = MapUpdate::default();
    update
        .peers_changed_patch
        .try_push(PeerPatch {
            id: 2,
            key: Some([9; 32]),
            key_expiry: Some(Some(20)),
            ..PeerPatch::default()
        })
        .unwrap();
    snapshot.apply(update).unwrap();
    assert_eq!(snapshot.authorize_inbound_ipv4(&PEER, &echo, 1), None);
    assert!(
        snapshot
            .authorize_inbound_ipv4(&[9; 32], &echo, 19)
            .is_some()
    );
    assert_eq!(snapshot.authorize_inbound_ipv4(&[9; 32], &echo, 20), None);

    snapshot
        .apply(MapUpdate {
            keep_alive: true,
            control_time: Some(20),
            ..MapUpdate::default()
        })
        .unwrap();
    assert_eq!(snapshot.authorize_inbound_ipv4(&[9; 32], &echo, 1), None);
}

#[test]
fn tcp_service_preflight_and_replies_use_the_current_ingress_grant() {
    let mut snapshot = snapshot(Protocols::default());
    let local = Ipv4Addr::new(100, 64, 0, 1);
    let remote = Ipv4Addr::new(100, 64, 0, 2);
    assert_eq!(snapshot.tcp_port_for_peer(remote, local, 1), Some(440));
    assert!(snapshot.permits_inbound_tcp(&PEER, remote, local, 443, 1));
    assert!(snapshot.permits_tcp_from(remote, local, 443, 1));
    assert!(!snapshot.permits_inbound_tcp(&[3; 32], remote, local, 443, 1));
    assert!(!snapshot.permits_tcp_from(remote, local, 444, 1));
    assert_eq!(snapshot.tcp_port_for_peer(local, remote, 1), None);

    let mut reply = packet(6, 20);
    reply[12..16].copy_from_slice(&local.octets());
    reply[16..20].copy_from_slice(&remote.octets());
    reply[20..22].copy_from_slice(&443_u16.to_be_bytes());
    reply[22..24].copy_from_slice(&50_000_u16.to_be_bytes());
    reply[32] = 0x50;
    assert!(snapshot.authorize_reply_ipv4(&PEER, &reply[..40], 443, 1));
    assert!(!snapshot.authorize_reply_ipv4(&PEER, &reply, 443, 1));
    assert!(!snapshot.authorize_reply_ipv4(&PEER, &reply[..40], 440, 1));
    assert!(!snapshot.authorize_reply_ipv4(&[3; 32], &reply[..40], 443, 1));

    snapshot
        .apply(MapUpdate {
            packet_filter: Some(Rules::new()),
            ..MapUpdate::default()
        })
        .unwrap();
    assert_eq!(snapshot.tcp_port_for_peer(remote, local, 1), None);
    assert!(!snapshot.authorize_reply_ipv4(&PEER, &reply[..40], 443, 1));
}
