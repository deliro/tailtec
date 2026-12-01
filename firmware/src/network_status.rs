use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

pub const SOCKS_CAPACITY: u8 = 24;

static WIFI_READY: AtomicBool = AtomicBool::new(false);
static ACTIVE_PATH: AtomicU8 = AtomicU8::new(0);
static ACTIVE_SOCKS: AtomicU8 = AtomicU8::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Path {
    Direct = 1,
    Derp = 2,
}

pub struct Snapshot {
    pub wifi_ready: bool,
    pub path: Option<Path>,
    pub socks_active: u8,
    pub socks_capacity: u8,
}

pub fn snapshot() -> Snapshot {
    let wifi_ready = WIFI_READY.load(Relaxed);
    let path = match ACTIVE_PATH.load(Relaxed) {
        1 => Some(Path::Direct),
        2 => Some(Path::Derp),
        _ => None,
    };
    Snapshot {
        wifi_ready,
        path,
        socks_active: ACTIVE_SOCKS.load(Relaxed),
        socks_capacity: SOCKS_CAPACITY,
    }
}

pub fn set_wifi_ready(ready: bool) {
    WIFI_READY.store(ready, Relaxed);
}

// The service owns its displayed route, even when two transports are available.
pub struct Route {
    path: Path,
    confirmed: bool,
}

impl Route {
    pub const fn new(path: Path) -> Self {
        Self {
            path,
            confirmed: false,
        }
    }

    #[must_use]
    pub fn switch(&mut self, path: Path) -> bool {
        let changed = self.path != path;
        if changed {
            self.path = path;
            self.confirmed = false;
        }
        self.confirm();
        changed
    }

    pub fn confirm(&mut self) {
        if !self.confirmed {
            self.confirmed = true;
            ACTIVE_PATH.store(self.path as u8, Relaxed);
        }
    }
}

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
