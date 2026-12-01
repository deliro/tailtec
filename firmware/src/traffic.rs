use tailtec_core::wireguard::{Encapsulated, Traffic};

pub static COUNTERS: Traffic = Traffic::new();

pub fn totals() -> (u32, u32) {
    COUNTERS.totals()
}

pub const fn datagram<'wire>(packet: &Encapsulated<'wire>, ip_len: usize) -> (&'wire [u8], usize) {
    match packet {
        Encapsulated::Transport(bytes) => (bytes, ip_len),
        Encapsulated::HandshakeInitiation(bytes) => (bytes, 0),
    }
}
