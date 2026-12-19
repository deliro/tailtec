use core::cell::RefCell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::Instant;

#[derive(Clone, Copy, Debug)]
pub enum Stage {
    DerpHandshake,
    DerpTransport,
    DerpOtherPeer,
    PeerChanged,
    DerpReply,
    DerpSession,
    DerpPolicy,
    DerpUnknownSession,
    DerpRejected,
    SocksSynQueued,
    AdminSynQueued,
    SocksSynAck,
    AdminSynAck,
    SocksAccepted,
    AdminAccepted,
}

const STAGES: usize = Stage::AdminAccepted as usize + 1;
const INTERVAL_MS: u64 = 5_000;
static NEXT: Mutex<CriticalSectionRawMutex, RefCell<[u64; STAGES]>> =
    Mutex::new(RefCell::new([0; STAGES]));

// Only fixed stage names go to UART. Keep the limit across route restarts
// and release the critical section before printing.
#[inline(never)]
pub fn record(stage: Stage) {
    let now = Instant::now().as_millis();
    let allowed = NEXT.lock(|next| {
        let mut next = next.borrow_mut();
        let Some(deadline) = next.get_mut(stage as usize) else {
            return false;
        };
        if now < *deadline {
            return false;
        }
        *deadline = now.saturating_add(INTERVAL_MS);
        true
    });
    if allowed {
        esp_println::println!("TAILTEC TCP DIAGNOSTICS {:?} ms={}", stage, now);
    }
}
