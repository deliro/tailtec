use super::*;

use crate::socket::tcp::Socket;

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        #[cfg(feature = "proto-ipv4")]
        if self
            .tcp_splice
            .is_some_and(|port| port.receive(self.now, &ip_repr, &tcp_repr))
        {
            return None;
        }

        let mut tcp_sockets = sockets
            .items_mut()
            .filter_map(|item| Socket::downcast_mut(&mut item.socket));
        let accepts = |socket: &&mut Socket<'_>| socket.accepts(self, &ip_repr, &tcp_repr);
        let selected = if tcp_repr.control == TcpControl::Syn && tcp_repr.ack_number.is_none() {
            // A listener can match a retransmitted SYN addressed to an existing
            // socket. Keep the first listener as a fallback while looking for
            // the exact tuple, including one still in TIME-WAIT.
            let mut listener = None;
            tcp_sockets
                .filter(accepts)
                .find_map(|socket| {
                    if socket.is_listening() {
                        listener.get_or_insert(socket);
                        None
                    } else {
                        Some(socket)
                    }
                })
                .or(listener)
        } else {
            tcp_sockets.find(accepts)
        };
        if let Some(socket) = selected {
            return socket
                .process(self, &ip_repr, &tcp_repr)
                .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }
}
