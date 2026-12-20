#![allow(clippy::panic, clippy::disallowed_macros)]

use core::net::{Ipv4Addr, Ipv6Addr};

use tailtec_core::netmap::{
    DerpIpv4, DerpIpv6, MapError, MapParser, MapSnapshot, MapUpdate, StunPort,
};

const INITIAL: &[u8] = br#"{
    "Node":{"ID":5,"User":9007199254740993,"Key":"nodekey:1111111111111111111111111111111111111111111111111111111111111111",
        "Addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"],
        "HomeDERP":14,"Cap":152,"KeyExpiry":"0001-01-01T00:00:00Z","Machine":"ignored"},
    "Peers":[{"ID":6,"User":9007199254740993,"Key":"nodekey:2222222222222222222222222222222222222222222222222222222222222222",
        "DiscoKey":"discokey:3333333333333333333333333333333333333333333333333333333333333333",
        "Addresses":["100.64.0.6/32"],"AllowedIPs":["100.64.0.6/32","192.168.0.0/24"],
        "Cap":151,"Endpoints":["203.0.113.4:41641","[2001:db8::4]:41641"],"DERP":"127.3.3.40:14",
        "LastSeen":"2000-01-01T00:00:00Z","Hostinfo":{"Nested":[true,null,-1.25e+6,"\uD83D\uDE00"]}}],
    "DERPMap":{"Regions":{"14":{"RegionID":14,"Nodes":[{"Name":"14a","RegionID":14,
        "HostName":"derp14a.example.invalid","IPv4":"203.0.113.10","IPv6":"none",
        "DERPPort":444,"STUNPort":-1},{"Name":"14b","HostName":"derp14b.example.invalid",
        "IPv6":"2001:db8::10","CertName":"derp.example.invalid","STUNOnly":true}]}}},
    "Packet\u0046ilter":[{"SrcIPs":["100.64.0.6","2001:db8::1-2001:db8::ff","cap:ignored"],
        "DstPorts":[{"IP":"100.64.0.5/32","Ports":{"First":80,"Last":80}}],"IPProto":[6]},
        {"SrcIPs":["*"],"CapGrant":[{"Dsts":["100.64.0.5/32"]}]}],
    "ControlTime":"1970-01-01T02:00:03.200+02:00","TKAInfo":{"Disabled":true}
}"#;

fn parse(bytes: &[u8], stride: usize) -> Result<MapUpdate, MapError> {
    let mut parser = MapParser::new();
    let mut update = MapUpdate::default();
    for bytes in bytes.chunks(stride) {
        parser.feed(&mut update, bytes)?;
    }
    parser.finish(&mut update)?;
    Ok(update)
}

#[test]
#[allow(clippy::unwrap_used)]
fn retains_initial_map_across_arbitrary_boundaries() {
    for stride in [1, 2, 7, 31, 512, INITIAL.len()] {
        let update = parse(INITIAL, stride).unwrap();
        let node = update.node.unwrap();
        assert_eq!(node.id, 5);
        assert_eq!(node.capability_version, 152);
        assert_eq!(node.user, 9_007_199_254_740_993);
        assert_eq!(node.key, [0x11; 32]);
        assert_eq!(node.addresses.len(), 2);
        assert_eq!(node.home_derp, Some(14));
        assert_eq!(node.key_expiry, None);
        assert_eq!(update.control_time, Some(3));

        let peers = update.peers.unwrap();
        let [peer] = peers.as_slice() else {
            panic!("expected one peer");
        };
        assert_eq!(peer.id, 6);
        assert_eq!(peer.capability_version, 151);
        assert_eq!(peer.user, node.user);
        assert_eq!(peer.disco_key, Some([0x33; 32]));
        assert_eq!(peer.home_derp, Some(14));
        assert_eq!(peer.allowed_ips().len(), 2);
        assert_eq!(peer.endpoints.len(), 2);

        let regions = update.derp_regions.unwrap();
        let [region] = regions.as_slice() else {
            panic!("expected one region");
        };
        let [relay, stun] = region.nodes.as_slice() else {
            panic!("expected two DERP nodes");
        };
        assert_eq!(region.id, 14);
        assert_eq!(
            relay.ipv4,
            DerpIpv4::Address(Ipv4Addr::new(203, 0, 113, 10))
        );
        assert_eq!(relay.ipv6, DerpIpv6::Disabled);
        assert_eq!(relay.derp_port, 444);
        assert_eq!(relay.stun_port, StunPort::Disabled);
        assert!(stun.stun_only);
        assert_eq!(stun.cert_name.as_str(), "derp.example.invalid");
        let address: Ipv6Addr = "2001:db8::10".parse().unwrap();
        assert_eq!(stun.ipv6, DerpIpv6::Address(address));

        let rules = update.packet_filter.unwrap();
        let [rule] = rules.as_slice() else {
            panic!("expected one data-plane rule");
        };
        assert_eq!(rule.sources.len(), 2);
        assert_eq!(rule.destinations.len(), 1);
        assert!(rule.protocols.contains(6));
        assert!(!rule.protocols.contains(17));
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn applies_peer_capability_changes_without_replacing_the_key() {
    let mut snapshot = MapSnapshot::new();
    snapshot.apply(parse(INITIAL, 7).unwrap()).unwrap();
    let key = [0x22; 32];
    assert_eq!(snapshot.peer(&key).unwrap().capability_version, 151);

    for (delta, expected) in [
        (
            br#"{"PeersChangedPatch":[{"NodeID":6,"Cap":152}]}"#.as_slice(),
            152,
        ),
        (
            br#"{"PeersChangedPatch":[{"NodeID":6,"Cap":0}]}"#.as_slice(),
            152,
        ),
        (
            br#"{"PeersChangedPatch":[{"NodeID":6,"Online":true}]}"#.as_slice(),
            152,
        ),
        (
            br#"{"PeersChangedPatch":[{"NodeID":6,"Cap":151}]}"#.as_slice(),
            151,
        ),
    ] {
        snapshot.apply(parse(delta, 7).unwrap()).unwrap();
        assert_eq!(snapshot.peer(&key).unwrap().capability_version, expected);
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn distinguishes_omitted_empty_and_removed_state() {
    let update = parse(
        br#"{"PeersChanged":[{"ID":2,"AllowedIPs":null}],
        "PeersRemoved":[3],"PeersChangedPatch":[{"NodeID":2,"Endpoints":[],
        "DiscoKey":"discokey:0000000000000000000000000000000000000000000000000000000000000000",
        "KeyExpiry":"1968-12-01T00:00:03Z","DERPRegion":9,"Online":true,"LastSeen":1234}],
        "OnlineChange":{"2":false},"PacketFilter":null,
        "PacketFilters":{"*":null,"old":null,"new":[]}}"#,
        1,
    )
    .unwrap();
    assert!(update.peers.is_none());
    assert!(update.packet_filter.is_none());
    assert!(update.derp_regions.is_none());
    assert_eq!(update.peers_removed.as_slice(), [3]);
    assert_eq!(update.online_change.as_slice(), [(2, false)]);
    let [patch] = update.peers_changed_patch.as_slice() else {
        panic!("expected one peer patch");
    };
    assert_eq!(patch.disco_key, Some(None));
    assert_eq!(patch.home_derp, Some(9));
    assert_eq!(patch.key_expiry, Some(Some(0)));
    assert_eq!(patch.endpoints.as_ref().unwrap().as_slice(), []);
    let [all, old, new] = update.packet_filters.as_slice() else {
        panic!("expected three named filters");
    };
    assert_eq!(all.name.as_str(), "*");
    assert!(all.rules.is_none());
    assert_eq!(old.name.as_str(), "old");
    assert!(old.rules.is_none());
    assert_eq!(new.name.as_str(), "new");
    assert_eq!(new.rules.as_ref().unwrap().as_slice(), []);
    let update = parse(br#"{"PacketFilter":[],"KeepAlive":false}"#, 1).unwrap();
    assert_eq!(update.packet_filter.unwrap().as_slice(), []);
}

#[test]
fn validates_skipped_json_through_chunk_boundaries() {
    for json in [
        br#"{"unused":[1,]}"#.as_slice(),
        br#"{"unused":{"valid":1.}}"#,
        br#"{"unused":["\u01","\uD800","\n"]}"#,
        br#"{"unused":012}"#,
        br#"{"unused":"bad\escape"}"#,
        b"{\"unused\":\"\xc0\xaf\"}",
        br#"{"unused":{"nested":true"#,
        b"{}{}",
        br#"{"KeepAlive":false,"KEEPALIVE":true}"#,
        br#"{"TKAInfo":{}}"#,
        br#"{"PacketFilter":[{"SrcIPs":["*"],"SrcBits":[0]}]}"#,
    ] {
        assert_eq!(parse(json, 1).err(), Some(MapError::Invalid));
    }
}

#[test]
fn bounds_values_without_buffering_unknown_metadata() {
    let foreign = "é".repeat(16384);
    let json = format!(r#"{{"ignored":"{foreign}","KeepAlive":true}}"#);
    assert_eq!(
        parse(json.as_bytes(), 9).map(|map| map.keep_alive),
        Ok(true)
    );

    let deep = format!(r#"{{"ignored":{}0{}}}"#, "[".repeat(40), "]".repeat(40));
    assert_eq!(parse(deep.as_bytes(), 3).err(), Some(MapError::Capacity));

    let mut parser = MapParser::new();
    let mut update = MapUpdate::default();
    assert_eq!(
        parser.feed(&mut update, br#"{"node":{"Addresses":["192.0.2.1/32","192.0.2.2/32","192.0.2.3/32","192.0.2.4/32","192.0.2.5/32"]}}"#),
        Err(MapError::Capacity),
    );
    assert_eq!(parser.finish(&mut update), Err(MapError::Invalid));
}
