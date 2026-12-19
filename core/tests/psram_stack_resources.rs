#![allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "Host assertions check exact storage and wake ownership."
)]

extern crate self as esp_hal;
extern crate self as esp_println;

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => { let _ = core::format_args!($($arg)*); };
}

mod system {
    #[allow(clippy::panic, reason = "Any attempted firmware reset fails the test.")]
    pub fn software_reset() -> ! {
        panic!("unexpected PSRAM fallback");
    }
}

mod network_status {
    pub const SOCKS_CAPACITY: u8 = 24;
}

#[allow(
    dead_code,
    reason = "The firmware admin slot count is zero in this fixture."
)]
mod tunnel_bench {
    pub const ADMIN_SOCKETS: usize = 0;
}

#[allow(
    dead_code,
    unexpected_cfgs,
    reason = "The firmware module also contains the station and extra-lane APIs."
)]
#[path = "../../firmware/src/psram_capacity.rs"]
mod psram_capacity;

use core::{
    future::Future,
    mem::{MaybeUninit, align_of, size_of},
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Waker},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::Wake,
};

use embassy_net::{Config, Ipv4Cidr, StackResources, StaticConfigV4};
use psram_capacity::{BYTES, OVERLAY, OverlayResources, Placed, initialize};
use static_cell::ConstStaticCell;
use tailtec_core::virtual_ip::VirtualIp;

#[test]
fn stack_placement_checks_alignment_and_capacity() {
    type Resources = StackResources<2>;
    const SLOT: usize = size_of::<Resources>();
    const PADDED: usize = SLOT.saturating_add(align_of::<Resources>());
    #[repr(align(16))]
    struct Aligned([MaybeUninit<u8>; PADDED]);
    let mut bytes = Aligned([MaybeUninit::uninit(); PADDED]);

    let short = bytes.0.get_mut(..SLOT.saturating_sub(1)).unwrap();
    assert!(Placed::<Resources>::stack(short).is_none());
    let misaligned = bytes.0.get_mut(1..=SLOT).unwrap();
    assert!(
        !misaligned
            .as_ptr()
            .addr()
            .is_multiple_of(align_of::<Resources>())
    );
    assert!(Placed::<Resources>::stack(misaligned).is_none());
    let padded = bytes.0.get_mut(1..).unwrap();
    let mut placed = Placed::<Resources>::stack(padded).unwrap();
    assert!(core::ptr::from_mut(placed.get_mut()).is_aligned());
}

struct WakeTarget(AtomicBool);

impl Wake for WakeTarget {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Relaxed);
    }
}

#[test]
fn cancelling_a_runner_releases_wakers_before_the_psram_slot_is_released() {
    #[repr(align(16))]
    struct Arena([u8; BYTES]);
    static STORAGE: ConstStaticCell<Arena> = ConstStaticCell::new(Arena([0; BYTES]));
    initialize(&mut STORAGE.take().0).unwrap();

    let packet = [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1,
    ];
    for _ in 0..2 {
        let owner = Arc::new(WakeTarget(AtomicBool::new(false)));
        let weak = Arc::downgrade(&owner);
        let mut lease = OVERLAY.lease().unwrap();
        {
            let mut placed = Placed::<OverlayResources>::stack(lease.storage()).unwrap();
            let mut link = VirtualIp::new();
            let (device, mut tunnel) = link.split(|_, _| true);
            let config = Config::ipv4_static(StaticConfigV4 {
                address: Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 1), 32),
                gateway: None,
                dns_servers: heapless::Vec::new(),
            });
            let (stack, mut runner) = embassy_net::new(device, config, placed.get_mut(), 1);
            let waker = Waker::from(Arc::clone(&owner));
            let mut cx = Context::from_waker(&waker);
            assert!(pin!(runner.run()).poll(&mut cx).is_pending());
            assert!(pin!(stack.wait_config_down()).poll(&mut cx).is_pending());
            owner.0.store(false, Relaxed);
            tunnel.try_receive(&[1; 32], &packet).unwrap();
            assert!(owner.0.load(Relaxed));
        }
        drop(owner);
        assert!(weak.upgrade().is_none());
        drop(lease);
    }
}
