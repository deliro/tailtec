use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

pub const SOCKS_CAPACITY: u8 = 24;
#[cfg(not(feature = "xiao-psram-cap32"))]
pub const MAX_SOCKS_CAPACITY: usize = SOCKS_CAPACITY as usize;
#[cfg(feature = "xiao-psram-cap32")]
pub const MAX_SOCKS_CAPACITY: usize = crate::psram_capacity::CAPACITY;

static WIFI_READY: AtomicBool = AtomicBool::new(false);
#[cfg(not(feature = "headless-xiao"))]
static ACTIVE_PATH: AtomicU8 = AtomicU8::new(0);
static ACTIVE_SOCKS: AtomicU8 = AtomicU8::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Path {
    Direct = 1,
    Derp = 2,
}

#[cfg(not(feature = "headless-xiao"))]
pub struct Snapshot {
    pub wifi_ready: bool,
    pub path: Option<Path>,
    pub socks_active: u8,
    pub socks_capacity: u8,
}

#[cfg(not(feature = "headless-xiao"))]
pub fn snapshot() -> Snapshot {
    let wifi_ready = wifi_ready();
    let path = match ACTIVE_PATH.load(Relaxed) {
        1 => Some(Path::Direct),
        2 => Some(Path::Derp),
        _ => None,
    };
    Snapshot {
        wifi_ready,
        path,
        socks_active: socks_active(),
        socks_capacity: SOCKS_CAPACITY,
    }
}

#[cfg(all(feature = "headless-xiao", feature = "xiao-psram-cap32"))]
pub fn socks_limit() -> usize {
    if !crate::psram_capacity::available() {
        return usize::from(SOCKS_CAPACITY);
    }
    MAX_SOCKS_CAPACITY
}

#[cfg(all(feature = "headless-xiao", not(feature = "xiao-psram-cap32")))]
pub const fn socks_limit() -> usize {
    MAX_SOCKS_CAPACITY
}

pub fn socks_active() -> u8 {
    ACTIVE_SOCKS.load(Relaxed)
}

pub fn wifi_ready() -> bool {
    WIFI_READY.load(Relaxed)
}

pub fn set_wifi_ready(ready: bool) {
    WIFI_READY.store(ready, Relaxed);
}

// The service owns its displayed route, even when two transports are available.
pub struct Route {
    path: Path,
    #[cfg(not(feature = "headless-xiao"))]
    confirmed: bool,
}

impl Route {
    pub const fn new(path: Path) -> Self {
        Self {
            path,
            #[cfg(not(feature = "headless-xiao"))]
            confirmed: false,
        }
    }

    #[must_use]
    pub fn switch(&mut self, path: Path) -> bool {
        let changed = self.path != path;
        if changed {
            self.path = path;
            #[cfg(not(feature = "headless-xiao"))]
            {
                self.confirmed = false;
            }
        }
        #[cfg(not(feature = "headless-xiao"))]
        self.confirm();
        changed
    }

    #[cfg(not(feature = "headless-xiao"))]
    pub fn confirm(&mut self) {
        if !self.confirmed {
            self.confirmed = true;
            ACTIVE_PATH.store(self.path as u8, Relaxed);
        }
    }
}

#[cfg(not(feature = "headless-xiao"))]
impl Drop for Route {
    fn drop(&mut self) {
        if self.confirmed {
            ACTIVE_PATH.store(0, Relaxed);
        }
    }
}

pub struct SocksSession(());

impl SocksSession {
    pub fn established() -> Self {
        ACTIVE_SOCKS.fetch_add(1, Relaxed);
        Self(())
    }
}

impl Drop for SocksSession {
    fn drop(&mut self) {
        ACTIVE_SOCKS.fetch_sub(1, Relaxed);
    }
}
