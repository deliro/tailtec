use core::net::SocketAddrV4;

use embassy_net::{IpAddress, IpEndpoint, udp::UdpSocket};
use embassy_time::{Duration, Instant, with_timeout};
use heapless::Vec;
use tailtec_core::{
    netmap::{DerpIpv4, MapSnapshot, StunPort},
    stun::{BindingRequest, TRANSACTION_BYTES},
    wireguard::EntropySource,
};

use super::{HardwareEntropy, LiveMap, Peer, clock, valid_endpoint};

const MAX_SERVERS: usize = 3;
const WAIT: Duration = Duration::from_millis(700);

pub(super) async fn discover(
    socket: &UdpSocket<'_>,
    live: &LiveMap,
    peer: &Peer,
    (time, received): (u64, Instant),
) -> Option<SocketAddrV4> {
    let mut buffer = [0; 160];
    let now = live.clock((time, received), clock);
    let candidates = live.with_snapshot(|map| servers(map, peer, now))?;
    for server in candidates {
        let now = live.clock((time, received), clock);
        if !live.with_snapshot(|map| servers(map, peer, now).contains(&server))? {
            continue;
        }
        let mut transaction = [0; TRANSACTION_BYTES];
        HardwareEntropy.fill(&mut transaction).ok()?;
        let request = BindingRequest::new(server, transaction);
        let result = with_timeout(WAIT, binding(socket, server, request, &mut buffer)).await;
        if let Ok(Some(endpoint)) = result {
            let now = live.clock((time, received), clock);
            return live
                .with_snapshot(|map| servers(map, peer, now).contains(&server))
                .filter(|current| *current)
                .map(|_| endpoint);
        }
    }
    None
}

async fn binding(
    socket: &UdpSocket<'_>,
    server: SocketAddrV4,
    request: BindingRequest,
    buffer: &mut [u8],
) -> Option<SocketAddrV4> {
    let endpoint = IpEndpoint::new(IpAddress::Ipv4(*server.ip()), server.port());
    socket.send_to(&request.encode(), endpoint).await.ok()?;
    loop {
        let Ok((bytes, meta)) = socket.recv_from(buffer).await else {
            continue;
        };
        let IpAddress::Ipv4(ip) = meta.endpoint.addr;
        let source = SocketAddrV4::new(ip, meta.endpoint.port);
        if let Some(external) = request.read_response(source, buffer.get(..bytes)?) {
            return Some(external);
        }
    }
}

fn servers(
    map: &MapSnapshot,
    peer: &Peer,
    now: tailtec_core::wireguard::Now,
) -> Vec<SocketAddrV4, MAX_SERVERS> {
    let mut candidates = Vec::new();
    if !peer.is_current(map, now) {
        return candidates;
    }
    let home = map
        .peer_for_ipv4(peer.peer_ip(), now.unix_secs)
        .and_then(|node| node.home_derp);
    let regions = map.derp_regions();
    let preferred = regions.iter().filter(|region| Some(region.id) == home);
    let fallback = regions.iter().filter(|region| Some(region.id) != home);
    for node in preferred
        .chain(fallback)
        .flat_map(|region| region.nodes.as_slice())
    {
        let DerpIpv4::Address(ip) = node.ipv4 else {
            continue;
        };
        let port = match node.stun_port {
            StunPort::Default => 3478,
            StunPort::Custom(port) => port,
            StunPort::Disabled => continue,
        };
        let server = SocketAddrV4::new(ip, port);
        if valid_endpoint(&server)
            && !candidates.contains(&server)
            && candidates.push(server).is_err()
        {
            break;
        }
    }
    candidates
}
