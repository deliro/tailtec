// Exercise the real scoped PSRAM layout using a host arena.
#![allow(
    dead_code,
    unexpected_cfgs,
    clippy::disallowed_macros,
    clippy::panic,
    clippy::unwrap_used,
    reason = "Host substitutes have no firmware features or reset hardware."
)]

extern crate self as esp_hal;
extern crate self as esp_println;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { let _ = core::format_args!($($arg)*); };
}

mod network_status {
    pub const SOCKS_CAPACITY: u8 = 24;
}

mod tunnel_bench {
    pub const ADMIN_SOCKETS: usize = 1;
}

pub mod system {
    /// # Panics
    /// A reset means the host arena was unavailable.
    pub fn software_reset() -> ! {
        panic!("a verified host arena must remain available");
    }
}

#[path = "../../firmware/src/psram_capacity.rs"]
mod psram_capacity;

use core::{
    future::{Future as _, pending},
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Waker},
};

use embassy_net::{
    Config, Ipv4Cidr, StaticConfigV4,
    udp::{PacketMetadata, UdpSocket},
};
use tailtec_core::virtual_ip::VirtualIp;

#[test]
fn a_canceled_station_releases_the_expanded_socket_table_for_reuse() {
    use psram_capacity::{
        BYTES, CAPACITY, LANES, OVERLAY, OverlayResources, STATION, StationResources,
    };

    let memory = Box::leak(vec![0; BYTES].into_boxed_slice());
    psram_capacity::initialize(memory).unwrap();
    for _ in 0..2 {
        let station = async {
            let mut slot = STATION.lease().unwrap();
            let mut resources =
                psram_capacity::place(slot.storage(), StationResources::new()).unwrap();
            let mut link = VirtualIp::new();
            let (device, _port) = link.split(|_, _| true);
            let config = Config::ipv4_static(StaticConfigV4 {
                address: Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 1), 32),
                gateway: None,
                dns_servers: heapless::Vec::new(),
            });
            let (stack, _runner) = embassy_net::new(device, config, resources.get_mut(), 1);
            // The stack already owns DNS. Fill the remaining slots, including
            // the one reserved for a live Roughtime probe.
            let mut storage = vec![
                (
                    [PacketMetadata::EMPTY; 1],
                    [0; 32],
                    [PacketMetadata::EMPTY; 1],
                    [0; 32]
                );
                CAPACITY + 5
            ];
            let sockets: Vec<_> = storage
                .iter_mut()
                .map(|(rx_meta, rx, tx_meta, tx)| UdpSocket::new(stack, rx_meta, rx, tx_meta, tx))
                .collect();
            assert_eq!(sockets.len(), CAPACITY + 5);
            pending::<()>().await;
            drop(sockets);
        };
        let mut station = pin!(station);
        assert!(
            station
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        let mut overlay = OVERLAY.lease().unwrap();
        let mut lanes = LANES.lease().unwrap();
        let lane = lanes.storage().first_mut().unwrap();
        lane.write(23);
        let _overlay = psram_capacity::place(overlay.storage(), OverlayResources::new()).unwrap();
        // Both socket tables remain live while the test writes into the lane arena.
        lane.write(42);
    }
}
