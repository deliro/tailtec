use tailtec_core::wireguard::Encapsulated;

#[cfg(not(feature = "headless-xiao"))]
use tailtec_core::wireguard::Traffic;

#[cfg(not(feature = "headless-xiao"))]
pub static COUNTERS: Traffic = Traffic::new();

#[cfg(not(feature = "headless-xiao"))]
pub fn totals() -> (u32, u32) {
    COUNTERS.totals()
}

#[derive(Clone, Copy)]
pub struct Datagram<T> {
    pub data: T,
    #[cfg(not(feature = "headless-xiao"))]
    pub ip_len: usize,
}

impl<T> Datagram<T> {
    pub const fn new(data: T, ip_len: usize) -> Self {
        #[cfg(feature = "headless-xiao")]
        let _ = ip_len;
        Self {
            data,
            #[cfg(not(feature = "headless-xiao"))]
            ip_len,
        }
    }

    pub fn map<U>(self, map: impl FnOnce(T) -> U) -> Datagram<U> {
        Datagram {
            data: map(self.data),
            #[cfg(not(feature = "headless-xiao"))]
            ip_len: self.ip_len,
        }
    }

    #[cfg(not(feature = "headless-xiao"))]
    pub fn sent(&self) {
        COUNTERS.sent(self.ip_len);
    }
}

pub const fn datagram<'wire>(packet: &Encapsulated<'wire>, ip_len: usize) -> Datagram<&'wire [u8]> {
    match packet {
        Encapsulated::Transport(bytes) => Datagram::new(bytes, ip_len),
        Encapsulated::HandshakeInitiation(bytes) => Datagram::new(bytes, 0),
    }
}
