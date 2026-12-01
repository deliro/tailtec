#![allow(clippy::disallowed_macros)]

use core::net::{IpAddr, Ipv4Addr};
use tailtec_core::netmap::{IpPrefix, MapError, MapString, MapVec, Node, Protocols};

#[test]
fn bounded_collections_reject_overflow_without_losing_contents() {
    let mut list = MapVec::<u32, 3>::new();
    for item in 1..=3 {
        list.try_push(item).unwrap();
    }
    assert_eq!(list.try_push(4), Err(MapError::Capacity));
    assert_eq!(list.as_slice(), &[1, 2, 3]);
    assert_eq!(MapString::<4>::try_from_str("éé").unwrap().as_str(), "éé");
    assert_eq!(MapString::<3>::try_from_str("éé"), Err(MapError::Capacity));
}

#[test]
fn short_map_text_does_not_allocate_and_long_text_keeps_its_bytes() {
    let short = MapString::<253>::try_from_str("éderp").unwrap();
    assert_eq!(short.as_str(), "éderp");
    assert_eq!(short.allocated_bytes(), 0);

    let edge = MapString::<253>::try_from_str("éééx").unwrap();
    assert_eq!(edge.as_str(), "éééx");
    assert_eq!(edge.allocated_bytes(), 0);

    let long = MapString::<253>::try_from_str("éééé").unwrap();
    assert_eq!(long.as_str(), "éééé");
    assert_eq!(long.allocated_bytes(), 8);

    let host = "x".repeat(253);
    let max = MapString::<253>::try_from_str(&host).unwrap();
    assert_eq!(max.as_str(), host);
    assert_eq!(max.allocated_bytes(), host.len());
}

#[test]
fn addresses_only_supply_routes_when_no_routes_are_sent() {
    let address = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    assert_eq!(IpPrefix::new(address, 24), None);
    let address = IpPrefix::new(address, 32).unwrap();
    let mut node = Node::default();
    node.addresses.try_push(address).unwrap();
    assert_eq!(node.allowed_ips(), &[address]);
    node.allowed_ips = Some(MapVec::new());
    assert_eq!(node.allowed_ips(), []);
}

#[test]
fn explicit_unhandled_protocol_does_not_imply_defaults() {
    let mut explicit = Protocols::empty();
    explicit.insert(255);
    assert_eq!(explicit, Protocols::empty());
    assert!(Protocols::default().contains(6));
    assert!(Protocols::default().contains(17));
    assert!(Protocols::default().contains(1));
    assert!(Protocols::default().contains(58));
}
