#![allow(clippy::disallowed_macros, clippy::unwrap_used, clippy::panic)]

use core::{
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
};

#[cfg(feature = "wireguard-traffic")]
use tailtec_core::wireguard::Traffic;
use tailtec_core::{
    netmap::{
        Destination, FilterRule, IpPrefix, IpRange, MapSnapshot, MapUpdate, Node, PeerPatch, Rules,
    },
    wireguard::{
        EchoProbe, Encapsulated, Error, Ingress, MAX_DATAGRAM_BYTES, Now, Peer, PollOutput, Source,
        echo_reply,
    },
};
use wireguard_sans_io::{
    StaticSecret,
    consts::{HANDSHAKE_INITIATION_LEN, HYBRID_HANDSHAKE_INITIATION_LEN},
    testing::DeterministicRng,
};

const NOW: Now = Now::new(400_000_000, 1_700_000_000, 0);

const fn address(id: u8) -> Ipv4Addr {
    Ipv4Addr::new(100, 64, 0, id)
}

fn node(id: u8) -> Node {
    let key = *StaticSecret::from_bytes([id; 32]).public_key().as_bytes();
    let mut node = Node {
        id: u64::from(id),
        key,
        ..Node::default()
    };
    node.addresses
        .try_push(IpPrefix::new(IpAddr::V4(address(id)), 32).unwrap())
        .unwrap();
    node
}

fn map(own: u8, peer: u8) -> MapSnapshot {
    let mut rule = FilterRule::default();
    rule.sources.try_push(IpRange::Any).unwrap();
    rule.destinations
        .try_push(Destination {
            addresses: IpRange::Any,
            first_port: 0,
            last_port: u16::MAX,
        })
        .unwrap();
    let mut rules = Rules::new();
    rules.try_push(rule).unwrap();
    let mut initial = MapUpdate {
        node: Some(node(own)),
        packet_filter: Some(rules),
        ..MapUpdate::default()
    };
    initial.peers_changed.try_push(node(peer)).unwrap();
    let mut map = MapSnapshot::new();
    map.apply(initial).unwrap();
    map
}

struct Endpoint<'a> {
    map: &'a MapSnapshot,
    peer: &'a mut Peer,
    rng: &'a mut DeterministicRng,
}

impl Endpoint<'_> {
    fn seal<'wire>(&mut self, packet: &[u8], out: &'wire mut [u8]) -> &'wire [u8] {
        let Encapsulated::Transport(encrypted) = self
            .peer
            .encapsulate(self.map, NOW, packet, out, self.rng)
            .unwrap()
        else {
            panic!("expected the existing transport session")
        };
        encrypted
    }

    fn open<'packet>(
        &mut self,
        source: Source<'_>,
        datagram: &[u8],
        out: &'packet mut [u8],
    ) -> Result<Ingress<'packet>, Error> {
        self.peer
            .decapsulate(self.map, NOW, source, datagram, out, self.rng)
    }
}

fn connect(
    initiator: &mut Endpoint<'_>,
    responder: &mut Endpoint<'_>,
    request: &[u8],
    direct: Source<'_>,
) {
    let mut left_buffer = [0; MAX_DATAGRAM_BYTES];
    let mut right_buffer = [0; MAX_DATAGRAM_BYTES];
    let Encapsulated::HandshakeInitiation(wire) = initiator
        .peer
        .encapsulate(initiator.map, NOW, request, &mut left_buffer, initiator.rng)
        .unwrap()
    else {
        panic!("expected initiation")
    };

    let wrong = Source::Derp { sender: &[0; 32] };
    assert!(matches!(
        responder.peer.decapsulate(
            responder.map,
            NOW,
            wrong,
            wire,
            &mut right_buffer,
            responder.rng
        ),
        Err(Error::PeerUnavailable)
    ));

    let under_load = Source::Direct {
        cookie_address: b"test cookie challenge",
        under_load: true,
    };
    let Ingress::Reply(challenge) = responder.open(under_load, wire, &mut right_buffer).unwrap()
    else {
        panic!("expected cookie challenge")
    };
    assert!(challenge.starts_with(&[3, 0, 0, 0]));
    assert!(matches!(
        initiator.open(direct, challenge, &mut []),
        Ok(Ingress::Idle)
    ));

    let Ingress::Reply(ack) = responder
        .peer
        .decapsulate(
            responder.map,
            NOW,
            direct,
            wire,
            &mut right_buffer,
            responder.rng,
        )
        .unwrap()
    else {
        panic!("expected response")
    };
    assert!(matches!(
        initiator.peer.decapsulate(
            initiator.map,
            NOW,
            direct,
            ack,
            &mut left_buffer,
            initiator.rng
        ),
        Ok(Ingress::HandshakeComplete)
    ));
}

#[test]
fn peer_initialization_preserves_existing_storage_on_invalid_map_binding() {
    let snapshot = map(1, 2);
    let mut slot = None;
    assert_eq!(
        Peer::init_in(&mut slot, &snapshot, [3; 32], address(2), NOW),
        Err(Error::PeerUnavailable)
    );
    assert!(slot.is_none());
    Peer::init_in(&mut slot, &snapshot, [1; 32], address(2), NOW).unwrap();
    assert_eq!(
        Peer::init_in(&mut slot, &snapshot, [1; 32], address(3), NOW),
        Err(Error::PeerUnavailable)
    );
    let peer = slot.as_ref().unwrap();
    assert_eq!(peer.peer_ip(), address(2));
    assert!(peer.is_current(&snapshot, NOW));
}

#[test]
fn capability_change_with_same_key_requires_a_new_hybrid_session() {
    let mut snapshot = map(1, 2);
    let mut peer = Peer::new(&snapshot, [1; 32], address(2), NOW).unwrap();
    let remote_map = map(2, 1);
    let mut remote = Peer::new(&remote_map, [2; 32], address(1), NOW).unwrap();
    let mut entropy = DeterministicRng::new(1);
    let mut remote_entropy = DeterministicRng::new(2);
    let mut wire = [0; MAX_DATAGRAM_BYTES];
    let mut reply = [0; MAX_DATAGRAM_BYTES];
    let classic = remote
        .start_handshake(&remote_map, NOW, &mut wire, &mut remote_entropy)
        .unwrap()
        .unwrap();
    assert_eq!(classic.len(), HANDSHAKE_INITIATION_LEN);

    let mut update = MapUpdate::default();
    update
        .peers_changed_patch
        .try_push(PeerPatch {
            id: 2,
            capability_version: NonZeroU32::new(152),
            ..PeerPatch::default()
        })
        .unwrap();
    snapshot.apply(update).unwrap();
    let remote_key = node(2).key;
    assert_eq!(peer.key(), &remote_key);
    assert!(!peer.is_current(&snapshot, NOW));
    assert!(matches!(
        peer.start_handshake(&snapshot, NOW, &mut reply, &mut entropy),
        Err(Error::PeerUnavailable)
    ));

    peer.rebind(&snapshot, [1; 32], address(2), NOW).unwrap();
    let from_remote = Source::Derp {
        sender: &remote_key,
    };
    assert!(
        peer.decapsulate(
            &snapshot,
            NOW,
            from_remote,
            classic,
            &mut reply,
            &mut entropy
        )
        .is_err()
    );
    let hybrid = peer
        .start_handshake(&snapshot, NOW, &mut reply, &mut entropy)
        .unwrap()
        .unwrap();
    assert_eq!(hybrid.len(), HYBRID_HANDSHAKE_INITIATION_LEN);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One flow checks replay and revocation against an established tunnel."
)]
fn echo_round_trip_authenticates_sender_rejects_replay_and_obeys_live_revocation() {
    #[cfg(feature = "wireguard-traffic")]
    static INITIATOR_TRAFFIC: Traffic = Traffic::new();
    #[cfg(feature = "wireguard-traffic")]
    static RESPONDER_TRAFFIC: Traffic = Traffic::new();
    let mut left = map(1, 2);
    let right = map(2, 1);
    let mut initiator = Peer::new(&left, [1; 32], address(2), NOW).unwrap();
    let mut responder = Peer::new(&right, [2; 32], address(1), NOW).unwrap();
    #[cfg(feature = "wireguard-traffic")]
    initiator.track_traffic(&INITIATOR_TRAFFIC);
    #[cfg(feature = "wireguard-traffic")]
    responder.track_traffic(&RESPONDER_TRAFFIC);
    let mut initiator_rng = DeterministicRng::new(1);
    let mut responder_rng = DeterministicRng::new(2);
    let echo = EchoProbe::new(&initiator, [9; 16]);
    let mut left_buffer = [0; MAX_DATAGRAM_BYTES];
    let mut right_buffer = [0; MAX_DATAGRAM_BYTES];
    let mut echo_buffer = [0; MAX_DATAGRAM_BYTES];
    assert!(echo.permitted(&left, &initiator, NOW));

    let direct = Source::Direct {
        cookie_address: b"test socket endpoint",
        under_load: false,
    };
    connect(
        &mut Endpoint {
            map: &left,
            peer: &mut initiator,
            rng: &mut initiator_rng,
        },
        &mut Endpoint {
            map: &right,
            peer: &mut responder,
            rng: &mut responder_rng,
        },
        echo.request(),
        direct,
    );

    let PollOutput::Send(keepalive, _) = initiator
        .poll(&left, NOW, &mut left_buffer, &mut initiator_rng)
        .unwrap()
    else {
        panic!("expected confirmation keepalive")
    };
    assert!(matches!(
        responder.decapsulate(
            &right,
            NOW,
            direct,
            keepalive,
            &mut right_buffer,
            &mut responder_rng
        ),
        Ok(Ingress::Keepalive)
    ));
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(INITIATOR_TRAFFIC.totals(), (0, 0));
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(RESPONDER_TRAFFIC.totals(), (0, 0));

    let Encapsulated::Transport(wire) = initiator
        .encapsulate(
            &left,
            NOW,
            echo.request(),
            &mut left_buffer,
            &mut initiator_rng,
        )
        .unwrap()
    else {
        panic!("expected request datagram")
    };
    let sender = *responder.key();
    let relayed = Source::Derp { sender: &sender };
    let mut corrupted = wire.to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(matches!(
        responder.decapsulate(
            &right,
            NOW,
            relayed,
            &corrupted,
            &mut right_buffer,
            &mut responder_rng
        ),
        Err(Error::Protocol(_))
    ));
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(RESPONDER_TRAFFIC.totals(), (0, 0));
    let Ingress::Data(request) = responder
        .decapsulate(
            &right,
            NOW,
            relayed,
            wire,
            &mut right_buffer,
            &mut responder_rng,
        )
        .unwrap()
    else {
        panic!("expected decrypted request")
    };
    let reply = echo_reply(request, &mut echo_buffer).unwrap();
    let Encapsulated::Transport(wire) = responder
        .encapsulate(&right, NOW, reply, &mut right_buffer, &mut responder_rng)
        .unwrap()
    else {
        panic!("expected response datagram")
    };
    let Ingress::Data(reply) = initiator
        .decapsulate(
            &left,
            NOW,
            direct,
            wire,
            &mut left_buffer,
            &mut initiator_rng,
        )
        .unwrap()
    else {
        panic!("expected decrypted response")
    };
    assert!(echo.matches_reply(reply));
    #[cfg(feature = "wireguard-traffic")]
    let ip_bytes = u32::try_from(echo.request().len()).unwrap();
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(INITIATOR_TRAFFIC.totals(), (ip_bytes, 0));
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(RESPONDER_TRAFFIC.totals(), (ip_bytes, 0));
    assert!(matches!(
        initiator.decapsulate(
            &left,
            NOW,
            direct,
            wire,
            &mut left_buffer,
            &mut initiator_rng
        ),
        Err(Error::Protocol(wireguard_sans_io::Error::Replay))
    ));
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(INITIATOR_TRAFFIC.totals(), (ip_bytes, 0));

    let Encapsulated::Transport(wire) = responder
        .encapsulate(
            &right,
            NOW,
            echo_reply(echo.request(), &mut echo_buffer).unwrap(),
            &mut right_buffer,
            &mut responder_rng,
        )
        .unwrap()
    else {
        panic!("expected second response datagram")
    };
    left.apply(MapUpdate {
        packet_filter: Some(Rules::new()),
        ..MapUpdate::default()
    })
    .unwrap();
    assert!(!echo.permitted(&left, &initiator, NOW));
    assert!(matches!(
        initiator.decapsulate(
            &left,
            NOW,
            direct,
            wire,
            &mut left_buffer,
            &mut initiator_rng
        ),
        Err(Error::Policy)
    ));
    #[cfg(feature = "wireguard-traffic")]
    assert_eq!(INITIATOR_TRAFFIC.totals(), (ip_bytes.saturating_mul(2), 0));
}

#[test]
fn changes_udp_to_derp_and_back_without_handshaking_again() {
    let left = map(1, 2);
    let right = map(2, 1);
    let mut initiator = Peer::new(&left, [1; 32], address(2), NOW).unwrap();
    let mut responder = Peer::new(&right, [2; 32], address(1), NOW).unwrap();
    let peer_key = *initiator.key();
    let local_key = *responder.key();
    let mut left = Endpoint {
        map: &left,
        peer: &mut initiator,
        rng: &mut DeterministicRng::new(7),
    };
    let mut right = Endpoint {
        map: &right,
        peer: &mut responder,
        rng: &mut DeterministicRng::new(8),
    };
    let udp = Source::Direct {
        cookie_address: b"test UDP endpoint",
        under_load: false,
    };
    let first = EchoProbe::new(left.peer, [3; 16]);
    connect(&mut left, &mut right, first.request(), udp);
    let routes = [
        (udp, udp),
        (
            Source::Derp { sender: &local_key },
            Source::Derp { sender: &peer_key },
        ),
        (udp, udp),
    ];
    for (token, (to_right, to_left)) in (3..).zip(routes) {
        let echo = EchoProbe::new(left.peer, [token; 16]);
        let mut wire = [0; MAX_DATAGRAM_BYTES];
        let mut input = [0; MAX_DATAGRAM_BYTES];
        let mut reply = [0; MAX_DATAGRAM_BYTES];
        let request = left.seal(echo.request(), &mut wire);
        let Ingress::Data(packet) = right.open(to_right, request, &mut input).unwrap() else {
            panic!("expected authenticated echo request")
        };
        let response = right.seal(echo_reply(packet, &mut reply).unwrap(), &mut wire);
        let Ingress::Data(packet) = left.open(to_left, response, &mut input).unwrap() else {
            panic!("expected authenticated echo reply")
        };
        assert!(echo.matches_reply(packet));
        assert!(matches!(
            left.open(udp, response, &mut input),
            Err(Error::Protocol(wireguard_sans_io::Error::Replay))
        ));
    }
}

#[test]
fn relay_can_repair_a_returning_peers_cached_session_after_rebind() {
    let left_map = map(1, 2);
    let mut right_map = map(2, 1);
    let mut added = MapUpdate::default();
    added.peers_changed.try_push(node(3)).unwrap();
    right_map.apply(added).unwrap();
    let mut client = Peer::new(&left_map, [1; 32], address(2), NOW).unwrap();
    let mut server = Peer::new(&right_map, [2; 32], address(1), NOW).unwrap();
    let client_key = *server.key();
    let server_key = *client.key();
    let from_client = Source::Derp {
        sender: &client_key,
    };
    let from_server = Source::Derp {
        sender: &server_key,
    };
    let echo = EchoProbe::new(&client, [3; 16]);
    let mut left = Endpoint {
        map: &left_map,
        peer: &mut client,
        rng: &mut DeterministicRng::new(7),
    };
    let mut right = Endpoint {
        map: &right_map,
        peer: &mut server,
        rng: &mut DeterministicRng::new(8),
    };
    let udp = Source::Direct {
        cookie_address: b"test UDP endpoint",
        under_load: false,
    };
    connect(&mut left, &mut right, echo.request(), udp);
    for remote in [address(3), address(1)] {
        right.peer.rebind(&right_map, [2; 32], remote, NOW).unwrap();
    }

    let mut wire = [0; MAX_DATAGRAM_BYTES];
    let mut input = [0; MAX_DATAGRAM_BYTES];
    let stale = left.seal(echo.request(), &mut wire);
    assert!(matches!(
        right.open(from_client, stale, &mut input),
        Err(error) if error.unknown_receiver_index()
    ));
    let initiated = right
        .peer
        .start_handshake(right.map, NOW, &mut wire, right.rng)
        .unwrap()
        .unwrap();
    let Ingress::Reply(reply) = left.open(from_server, initiated, &mut input).unwrap() else {
        panic!("expected a replacement session");
    };
    assert!(matches!(
        right.open(from_client, reply, &mut wire),
        Ok(Ingress::HandshakeComplete)
    ));
    assert!(
        right
            .peer
            .start_handshake(right.map, NOW, &mut wire, right.rng)
            .unwrap()
            .is_none()
    );
    let PollOutput::Send(confirm, _) = right
        .peer
        .poll(right.map, NOW, &mut wire, right.rng)
        .unwrap()
    else {
        panic!("expected the handshake confirmation");
    };
    assert!(matches!(
        left.open(from_server, confirm, &mut input),
        Ok(Ingress::Keepalive)
    ));
    let retried = left.seal(echo.request(), &mut wire);
    assert!(matches!(
        right.open(from_client, retried, &mut input),
        Ok(Ingress::Data(packet)) if packet == echo.request()
    ));
}

#[cfg(feature = "wireguard-traffic")]
#[test]
fn counts_standalone_tcp_acks_on_both_paths() {
    const ACK: [u8; 40] = [
        0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0xc0, 0, 0x1f, 0x90,
        0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0, 1, 0, 0, 0, 0,
    ];
    static COUNTERS: Traffic = Traffic::new();
    let left_map = map(1, 2);
    let right_map = map(2, 1);
    let mut initiator = Peer::new(&left_map, [1; 32], address(2), NOW).unwrap();
    let mut responder = Peer::new(&right_map, [2; 32], address(1), NOW).unwrap();
    let sender = *responder.key();
    responder.track_traffic(&COUNTERS);
    let mut left = Endpoint {
        map: &left_map,
        peer: &mut initiator,
        rng: &mut DeterministicRng::new(3),
    };
    let mut right = Endpoint {
        map: &right_map,
        peer: &mut responder,
        rng: &mut DeterministicRng::new(4),
    };
    let udp = Source::Direct {
        cookie_address: b"test UDP endpoint",
        under_load: false,
    };
    connect(&mut left, &mut right, &ACK, udp);
    assert_eq!(COUNTERS.totals(), (0, 0));

    let mut wire = [0; MAX_DATAGRAM_BYTES];
    let mut input = [0; MAX_DATAGRAM_BYTES];
    for (source, total) in [(udp, 40), (Source::Derp { sender: &sender }, 80)] {
        let datagram = left.seal(&ACK, &mut wire);
        assert!(
            matches!(right.open(source, datagram, &mut input), Ok(Ingress::Data(packet)) if packet == ACK)
        );
        assert_eq!(COUNTERS.totals(), (total, 0));
    }
}
