use core::{cell::RefCell, mem};

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};

pub struct Window<'bytes>(Mutex<CriticalSectionRawMutex, RefCell<State<'bytes>>>);

enum State<'bytes> {
    Empty,
    Ready(&'bytes mut [u8]),
    Leased,
}

impl<'bytes> Window<'bytes> {
    pub const fn new() -> Self {
        Self(Mutex::new(RefCell::new(State::Empty)))
    }

    pub fn install(&self, bytes: &'bytes mut [u8]) -> Option<()> {
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            if !matches!(*state, State::Empty) {
                return None;
            }
            *state = State::Ready(bytes);
            Some(())
        })
    }

    pub fn take(&self) -> Option<Lease<'_, 'bytes>> {
        self.0.lock(|state| {
            let mut state = state.borrow_mut();
            if !matches!(*state, State::Ready(_)) {
                return None;
            }
            let State::Ready(bytes) = mem::replace(&mut *state, State::Leased) else {
                return None;
            };
            Some(Lease {
                window: self,
                bytes,
            })
        })
    }
}

pub struct Lease<'window, 'bytes> {
    window: &'window Window<'bytes>,
    bytes: &'bytes mut [u8],
}

impl Lease<'_, '_> {
    pub const fn bytes(&mut self) -> &mut [u8] {
        self.bytes
    }
}

impl Drop for Lease<'_, '_> {
    fn drop(&mut self) {
        let bytes = mem::take(&mut self.bytes);
        self.window
            .0
            .lock(|state| *state.borrow_mut() = State::Ready(bytes));
    }
}
