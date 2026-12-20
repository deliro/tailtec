#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

extern crate alloc;

#[path = "../../firmware/src/net_runner.rs"]
mod net_runner;

use core::{
    cell::Cell,
    future::{Future, poll_fn},
    mem::MaybeUninit,
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};

use embassy_net::{Config, Ipv4Cidr, StackResources, StaticConfigV4, tcp::TcpSocket};
use embassy_net_driver::{Driver, HardwareAddress, LinkState, RxToken, TxToken};
use tailtec_core::virtual_ip::{Error, Ingress, MTU, RX_SLOTS, Stats, TX_SLOTS, VirtualIp};

const PEER: [u8; 32] = [9; 32];

const fn packet(id: u8) -> [u8; 20] {
    [
        0x45, 0, 0, 20, id, 0, 0, 0, 64, 6, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2,
    ]
}

fn tcp_control(id: u8, flags: u8) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..20].copy_from_slice(&packet(id));
    bytes[3] = 40;
    bytes[20..22].copy_from_slice(&1000_u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&1080_u16.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = flags;
    bytes
}

#[test]
fn only_retry_ingress_suppresses_the_direct_reset_to_an_initial_syn() {
    let mut link = VirtualIp::new();
    let retry = Cell::new(false);
    let mut context = Context::from_waker(Waker::noop());
    let (mut device, mut tunnel) = link.split_with_receive_burst(RX_SLOTS, |_, _| {
        if retry.get() {
            Ingress::AcceptWithTcpRetry
        } else {
            Ingress::Accept
        }
    });
    let outcomes = [
        (false, 0x02, 0x14),
        (true, 0x02, 0x14),
        (true, 0x10, 0x04),
        (true, 0x02, 0x12),
    ]
    .map(|(use_retry, incoming_flags, response_flags)| {
        retry.set(use_retry);
        tunnel
            .try_receive(&PEER, &tcp_control(99, incoming_flags))
            .unwrap();
        let (receive, transmit) = device.receive(&mut context).unwrap();
        receive.consume(|_| {});
        let reply = tcp_control(98, response_flags);
        transmit.consume(reply.len(), |bytes| bytes.copy_from_slice(&reply));
        match tunnel.poll_transmit(&context) {
            Poll::Ready(packet) => Some(packet.packet()[33]),
            Poll::Pending => None,
        }
    });
    assert_eq!(outcomes, [Some(0x14), None, Some(0x04), Some(0x12)]);
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn idle_listener_does_not_reschedule_itself_but_incoming_packets_wake_it() {
    static WAKE: net_runner::RunnerWakeSlot = net_runner::RunnerWakeSlot::new();
    let mut link = VirtualIp::new();
    let (device, mut tunnel) = link.split(|_, _| true);
    let mut resources = StackResources::<2>::new();
    let config = Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 2), 32),
        gateway: None,
        dns_servers: heapless::Vec::new(),
    });
    let (stack, mut runner) = embassy_net::new(device, config, &mut resources, 1);
    let mut runner = pin!(runner.run());
    let mut rx = [0; 64];
    let mut tx = [0; 64];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    let mut accept = pin!(socket.accept(1080));
    let wake_count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut context = Context::from_waker(&waker);
    let mut runner_poll = WAKE.take();
    let runner_poll = runner_poll.lease();

    for _ in 0..2 {
        runner_poll.defer();
        assert!(accept.as_mut().poll(&mut context).is_pending());
        assert!(runner_poll.poll(runner.as_mut(), &waker).is_pending());
    }
    let idle_wakes = wake_count.0.swap(0, Ordering::Relaxed);
    tunnel.try_receive(&PEER, &packet(1)).unwrap();
    assert_eq!((idle_wakes, wake_count.0.load(Ordering::Relaxed)), (0, 1));
}

#[test]
#[allow(
    unsafe_code,
    reason = "Exercise the same in-place initialization and destruction as PSRAM."
)]
fn stack_resources_release_registered_wakers_on_reuse_and_drop() {
    let mut storage = MaybeUninit::uninit();
    let resources = StackResources::<2>::init_in(&mut storage);
    let mut previous: Option<std::sync::Weak<Wakes>> = None;
    for _ in 0..2 {
        let mut link = VirtualIp::new();
        let (device, _tunnel) = link.split(|_, _| true);
        let config = Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 2), 32),
            gateway: None,
            dns_servers: heapless::Vec::new(),
        });
        let (stack, mut runner) = embassy_net::new(device, config, resources, 1);
        assert!(previous.is_none_or(|old| old.upgrade().is_none()));

        let parent = Arc::new(Wakes::default());
        previous = Some(Arc::downgrade(&parent));
        let waker = Waker::from(parent);
        let mut context = Context::from_waker(&waker);
        let mut runner = pin!(runner.run());
        assert!(runner.as_mut().poll(&mut context).is_pending());
        assert!(
            pin!(stack.wait_config_down())
                .poll(&mut context)
                .is_pending()
        );
    }
    // SAFETY: init_in initialized the slot and the final runner has been dropped.
    unsafe { storage.assume_init_drop() };
    assert!(previous.unwrap().upgrade().is_none());
}

#[test]
fn a_reused_runner_defers_wakes_between_leases() {
    static WAKE: net_runner::RunnerWakeSlot = net_runner::RunnerWakeSlot::new();
    let mut runner_poll = WAKE.take();
    for _ in 0..2 {
        let parent = Arc::new(Wakes::default());
        let parent_waker = Waker::from(Arc::clone(&parent));
        let runner_waker = {
            let lease = runner_poll.lease();
            let waker = capture_runner_waker(&lease, &parent_waker);
            waker.wake_by_ref();
            waker
        };
        let weak = Arc::downgrade(&parent);
        assert_eq!(parent.0.load(Ordering::Relaxed), 1);
        drop(parent_waker);
        drop(parent);
        assert!(weak.upgrade().is_none());
        runner_waker.wake();
    }
}

#[test]
fn runner_slots_keep_cross_thread_wakes_separate_and_retire_stale_wakes() {
    static FIRST: net_runner::RunnerWakeSlot = net_runner::RunnerWakeSlot::new();
    static SECOND: net_runner::RunnerWakeSlot = net_runner::RunnerWakeSlot::new();
    let mut first = FIRST.take();
    let mut second = SECOND.take();
    let first_parent = Arc::new(Wakes::default());
    let second_parent = Arc::new(Wakes::default());
    let first_parent_waker = Waker::from(Arc::clone(&first_parent));
    let second_parent_waker = Waker::from(Arc::clone(&second_parent));
    let first_lease = first.lease();
    let second_lease = second.lease();
    let first_waker = capture_runner_waker(&first_lease, &first_parent_waker);
    let second_waker = capture_runner_waker(&second_lease, &second_parent_waker);

    let cross_thread = first_waker.clone();
    std::thread::spawn(move || cross_thread.wake())
        .join()
        .unwrap();
    assert_eq!(first_parent.0.load(Ordering::Relaxed), 1);
    assert_eq!(second_parent.0.load(Ordering::Relaxed), 0);

    let racing_waker = first_waker.clone();
    let racing_thread = std::thread::spawn(move || racing_waker.wake());
    drop(first_lease);
    racing_thread.join().unwrap();
    assert!((1..=2).contains(&first_parent.0.load(Ordering::Relaxed)));
    let retired_parent = Arc::downgrade(&first_parent);
    drop(first_parent_waker);
    drop(first_parent);
    assert!(retired_parent.upgrade().is_none());
    drop(first);
    std::thread::spawn(move || first_waker.wake_by_ref())
        .join()
        .unwrap();
    second_waker.wake_by_ref();
    assert_eq!(second_parent.0.load(Ordering::Relaxed), 1);
}

#[test]
fn runner_wakes_the_parent_without_holding_a_critical_section() {
    use std::{
        sync::{Mutex, atomic::AtomicBool, mpsc},
        time::Duration,
    };

    const TEST_WAIT: Duration = Duration::from_secs(5);

    struct CheckWake {
        start: mpsc::Sender<()>,
        done: Mutex<mpsc::Receiver<()>>,
        observed: AtomicBool,
    }

    impl Wake for CheckWake {
        fn wake(self: Arc<Self>) {
            self.start.send(()).unwrap();
            let done = self.done.lock().unwrap();
            self.observed
                .store(done.recv_timeout(TEST_WAIT).is_ok(), Ordering::Relaxed);
        }
    }

    static WAKE: net_runner::RunnerWakeSlot = net_runner::RunnerWakeSlot::new();
    let (start_tx, start_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let parent = Arc::new(CheckWake {
        start: start_tx,
        done: Mutex::new(done_rx),
        observed: AtomicBool::new(false),
    });
    let parent_waker = Waker::from(Arc::clone(&parent));
    let mut runner = WAKE.take();
    let lease = runner.lease();
    let runner_waker = capture_runner_waker(&lease, &parent_waker);
    let observer = std::thread::spawn(move || {
        if start_rx.recv_timeout(TEST_WAIT).is_ok() {
            critical_section::with(|_| done_tx.send(()).unwrap());
        }
    });

    runner_waker.wake();
    observer.join().unwrap();
    // Invoking the parent under the critical section blocks the observer
    // until the callback times out and releases the section.
    assert!(parent.observed.load(Ordering::Relaxed));
}

fn capture_runner_waker(lease: &net_runner::RunnerPollLease<'_>, parent: &Waker) -> Waker {
    let runner = pin!(poll_fn(|cx| Poll::Ready(cx.waker().clone())));
    match lease.poll(runner, parent) {
        Poll::Ready(waker) => Some(waker),
        Poll::Pending => None,
    }
    .unwrap()
}

#[test]
fn native_ipv4_device_trims_wire_padding_and_wakes_the_stack() {
    let mut link = VirtualIp::new();
    let (mut device, mut tunnel) = link.split(|peer, _| peer == &PEER);
    let wake_count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut context = Context::from_waker(&waker);
    assert_eq!(device.hardware_address(), HardwareAddress::Ip);
    assert!(device.link_state(&mut context) == LinkState::Up);
    assert_eq!(device.capabilities().max_transmission_unit, MTU);
    assert!(device.receive(&mut context).is_none());

    let mut padded = [0; 32];
    padded[..20].copy_from_slice(&packet(1));
    tunnel.try_receive(&PEER, &padded).unwrap();
    assert_eq!(wake_count.0.load(Ordering::Relaxed), 1);

    let (receive, transmit) = device.receive(&mut context).unwrap();
    receive.consume(|bytes| assert_eq!(bytes, &packet(1)));
    transmit.consume(20, |bytes| bytes.copy_from_slice(&packet(2)));
    let Poll::Ready(outgoing) = tunnel.poll_transmit(&context) else {
        panic!("expected the generated egress packet")
    };
    assert_eq!(outgoing.packet(), &packet(2));
}

#[test]
fn bounded_queues_keep_order_under_backpressure() {
    let mut link = VirtualIp::new();
    let (mut device, mut tunnel) = link.split(|_, _| true);
    let wake_count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut context = Context::from_waker(&waker);

    for id in 0..RX_SLOTS {
        let id = u8::try_from(id).unwrap();
        tunnel.try_receive(&PEER, &packet(id)).unwrap();
    }
    for id in 0..TX_SLOTS {
        let id = u8::try_from(id).unwrap();
        device
            .transmit(&mut context)
            .unwrap()
            .consume(20, |bytes| bytes.copy_from_slice(&packet(id)));
    }
    {
        let mut wait = pin!(tunnel.wait_receive_ready());
        assert!(wait.as_mut().poll(&mut context).is_pending());
    }
    assert_eq!(tunnel.try_receive(&PEER, &packet(8)), Err(Error::Full));
    assert!(device.receive(&mut context).is_none());
    assert!(device.transmit(&mut context).is_none());
    let before = wake_count.0.load(Ordering::Relaxed);

    for id in 0..TX_SLOTS {
        let id = u8::try_from(id).unwrap();
        let Poll::Ready(outgoing) = tunnel.poll_transmit(&context) else {
            panic!("expected a queued packet")
        };
        assert_eq!(outgoing.packet(), &packet(id));
        drop(outgoing);
    }
    for id in 0..RX_SLOTS {
        let id = u8::try_from(id).unwrap();
        let (incoming, unused_tx) = device.receive(&mut context).unwrap();
        incoming.consume(|bytes| assert_eq!(bytes, &packet(id)));
        drop(unused_tx);
    }
    {
        let mut wait = pin!(tunnel.wait_receive_ready());
        assert!(wait.as_mut().poll(&mut context).is_ready());
    }
    assert!(wake_count.0.load(Ordering::Relaxed) > before);
    assert!(tunnel.poll_transmit(&context).is_pending());
    tunnel.try_receive(&PEER, &packet(8)).unwrap();
    let (reused, tx) = device.receive(&mut context).unwrap();
    reused.consume(|bytes| assert_eq!(bytes, &packet(8)));
    drop(tx);
    let stats = link.stats();
    assert_eq!(stats.rx_full_drops, 1);
    assert_eq!(stats.rx_policy_drops, 0);
    let rx_slots = u32::try_from(RX_SLOTS).unwrap();
    let tx_slots = u32::try_from(TX_SLOTS).unwrap();
    assert_eq!(stats.rx_backpressure_polls, 1);
    assert_eq!(stats.rx_copy_packets, rx_slots + 1);
    assert_eq!(stats.rx_copy_bytes, u64::from(rx_slots + 1) * 20);
    assert_eq!(stats.rx_peak_slots, RX_SLOTS);
    assert_eq!(stats.tx_in_place_packets, tx_slots);
    assert_eq!(stats.tx_in_place_bytes, u64::from(tx_slots) * 20);
    assert_eq!(stats.tx_backpressure_polls, 2);
    assert_eq!(stats.tx_peak_slots, TX_SLOTS);
}

#[test]
fn cancelling_a_wait_or_token_does_not_reserve_a_slot() {
    let mut link = VirtualIp::new();
    let (mut device, mut tunnel) = link.split(|_, _| true);
    let wake_count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut context = Context::from_waker(&waker);

    {
        let mut wait = pin!(tunnel.transmit());
        assert!(wait.as_mut().poll(&mut context).is_pending());
    }
    drop(device.transmit(&mut context).unwrap());
    assert!(tunnel.poll_transmit(&context).is_pending());

    device
        .transmit(&mut context)
        .unwrap()
        .consume(20, |bytes| bytes.copy_from_slice(&packet(2)));
    assert_eq!(wake_count.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(leased) = tunnel.poll_transmit(&context) else {
        panic!("expected egress lease")
    };
    assert_eq!(leased.packet(), &packet(2));
    drop(leased);

    assert!(tunnel.poll_transmit(&context).is_pending());
    for _ in 0..TX_SLOTS {
        device.transmit(&mut context).unwrap().consume(20, |_| ());
    }
    assert!(tunnel.poll_transmit(&context).is_pending());
    tunnel.try_receive(&PEER, &packet(3)).unwrap();
    {
        let _unused_tokens = device.receive(&mut context).unwrap();
    }
    let (incoming, _reused_tx) = device.receive(&mut context).unwrap();
    incoming.consume(|bytes| assert_eq!(bytes, &packet(3)));
}

#[test]
fn queued_packets_are_rechecked_and_cannot_cross_fresh_splits() {
    let mut link = VirtualIp::new();
    let allowed = Cell::new(true);
    let mut context = Context::from_waker(Waker::noop());
    {
        let (mut device, mut tunnel) = link.split(|peer, _| peer == &PEER && allowed.get());
        assert_eq!(tunnel.try_receive(&PEER, &[]), Err(Error::Packet));
        tunnel.try_receive(&PEER, &packet(1)).unwrap();
        allowed.set(false);
        assert!(device.receive(&mut context).is_none());
        allowed.set(true);
        assert!(device.receive(&mut context).is_none());

        let mut invalid = packet(2);
        invalid[3] = 19;
        assert_eq!(tunnel.try_receive(&PEER, &invalid), Err(Error::Packet));
        tunnel.try_receive(&PEER, &packet(2)).unwrap();
        device
            .transmit(&mut context)
            .unwrap()
            .consume(20, |bytes| bytes.copy_from_slice(&packet(3)));
    }
    assert_eq!(link.stats().rx_policy_drops, 1);
    {
        let (mut device, tunnel) = link.split(|_, _| true);
        assert!(device.receive(&mut context).is_none());
        assert!(tunnel.poll_transmit(&context).is_pending());
    }
    assert_eq!(link.stats(), Stats::default());
}
