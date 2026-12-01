mod packet;

use embassy_net::{
    Stack,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::Instant;
pub use packet::SERVER_ADDRESS;
use packet::{BUFFER_SIZE, Responder};

pub const PREFIX_LEN: u8 = 24;
const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;

pub async fn serve(stack: Stack<'_>) -> Result<(), &'static str> {
    let mut rx_meta = [PacketMetadata::EMPTY; 1];
    let mut tx_meta = [PacketMetadata::EMPTY; 1];
    let mut rx = [0; BUFFER_SIZE];
    let mut tx = [0; BUFFER_SIZE];
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(SERVER_PORT).map_err(|_| "DHCP bind")?;
    let mut responder = Responder::default();
    let mut response = [0; BUFFER_SIZE];
    loop {
        let result = socket
            .recv_from_with(|data, from| {
                if from.endpoint.port != CLIENT_PORT {
                    return None;
                }
                responder.respond(data, Instant::now().as_millis(), &mut response)
            })
            .await;
        if let Some((size, destination)) = result {
            let packet = response.get(..size).ok_or("DHCP packet")?;
            socket
                .send_to(packet, (destination, CLIENT_PORT))
                .await
                .map_err(|_| "DHCP send")?;
        }
    }
}
