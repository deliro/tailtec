use core::{
    future::Future,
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

use embassy_futures::join::join;
use embassy_net::{Config, Ipv4Cidr, StackResources, StaticConfigV4, tcp::TcpSocket};
use static_cell::ConstStaticCell;
use tailtec_core::virtual_ip::{TunnelPort, VirtualIp};

use super::{
    BANK, BLOCK_BYTES, BLOCKS, BYTES, Bank, BlockId, available, initialize, report, snapshot, take,
    wait_for_return,
};

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const PORT: u16 = 4321;

#[test]
fn return_rejects_storage_with_wrong_size_or_outside_the_bank() {
    static BANK_STORAGE: ConstStaticCell<[u8; BYTES]> = ConstStaticCell::new([0; BYTES]);
    static FOREIGN: ConstStaticCell<[u8; BLOCK_BYTES]> = ConstStaticCell::new([0; BLOCK_BYTES]);
    let mut bank = Bank::new(BANK_STORAGE.take());
    let block = bank.take().unwrap();
    let partial = block
        .storage
        .get_mut(..BLOCK_BYTES.saturating_sub(1))
        .unwrap();
    assert!(bank.parse_returned(partial).is_none());
    assert!(bank.parse_returned(FOREIGN.take()).is_none());
}

#[derive(Default)]
struct ReturnWake(AtomicUsize);

impl Wake for ReturnWake {
    fn wake(self: Arc<Self>) {
        let state = snapshot();
        assert_eq!((state.free, state.returned), (1, 1));
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn saturated_bank_recycles_cleared_blocks_after_refusal_release_and_drop() {
    static BANK_STORAGE: ConstStaticCell<[u8; BYTES]> = ConstStaticCell::new([0xa5; BYTES]);
    assert!(!available());
    assert!(take().is_none());
    assert_eq!(snapshot().blocks, 0);

    // The poisoned fixture verifies that each physical return clears its block.
    initialize(BANK_STORAGE.take()).unwrap();

    let mut leases = (0..BLOCKS).map(|_| take().unwrap()).collect::<Vec<_>>();
    let mut ids = leases
        .iter()
        .map(|grant| grant.id.get())
        .collect::<Vec<_>>();
    ids.sort_unstable();
    assert!(ids.into_iter().eq((0_u8..).take(BLOCKS)));
    assert!(available());
    assert!(take().is_none());
    let full = snapshot();
    assert_eq!((full.free, full.in_use, full.peak), (0, BLOCKS, BLOCKS));

    let notified = Arc::new(ReturnWake::default());
    let waker = Waker::from(Arc::clone(&notified));
    wait_for_return(&waker);
    assert_eq!(notified.0.load(Ordering::Relaxed), 0);

    let unused = leases.pop().unwrap();
    let id = unused.id;
    drop(unused);
    assert_eq!(notified.0.load(Ordering::Relaxed), 1);
    // Cover a return that races ahead of waiter registration after a failed take.
    wait_for_return(&waker);
    assert_eq!(notified.0.load(Ordering::Relaxed), 2);

    check_recycled(id);
    exercise_socket(id);
    drop(leases);

    let final_state = snapshot();
    assert_eq!(final_state.block_bytes, BLOCK_BYTES);
    assert_eq!((final_state.free, final_state.in_use), (BLOCKS, 0));
    assert_eq!(final_state.taken, BLOCKS.saturating_add(3));
    assert_eq!(final_state.taken, final_state.returned);
    report();
}

fn exercise_socket(id: BlockId) {
    let mut upstream = VirtualIp::new();
    let mut downstream = VirtualIp::new();
    let (client_device, mut client_link) = upstream.split(|_, _| true);
    let (server_device, mut server_link) = downstream.split(|_, _| true);
    let mut client_resources = StackResources::<2>::new();
    let mut server_resources = StackResources::<2>::new();
    let (client, mut client_runner) =
        embassy_net::new(client_device, config(CLIENT), &mut client_resources, 1);
    let (server, mut server_runner) =
        embassy_net::new(server_device, config(SERVER), &mut server_resources, 2);
    let (mut client_rx, mut client_tx, mut server_rx, mut server_tx) =
        ([0; 128], [0; 128], [0; 128], [0; 128]);
    let mut client = TcpSocket::new(client, &mut client_rx, &mut client_tx);
    let mut server = TcpSocket::new(server, &mut server_rx, &mut server_tx);
    let mut context = Context::from_waker(Waker::noop());

    poison_recycled();
    assert!(take().unwrap().install(&mut client).is_none());
    check_recycled(id);

    {
        let mut connect = pin!(join(client.connect((SERVER, PORT)), server.accept(PORT)));
        let mut client_runner = pin!(client_runner.run());
        let mut server_runner = pin!(server_runner.run());
        let outcome = (0..16).find_map(|_| {
            let _ = client_runner.as_mut().poll(&mut context);
            let _ = server_runner.as_mut().poll(&mut context);
            pump(&client_link, &mut server_link, &context);
            pump(&server_link, &mut client_link, &context);
            match connect.as_mut().poll(&mut context) {
                Poll::Ready(result) => Some(result),
                Poll::Pending => None,
            }
        });
        assert_eq!(outcome, Some((Ok(()), Ok(()))));
    }

    poison_recycled();
    let installed = take().unwrap().install(&mut client).unwrap();
    assert_eq!(installed.block_id(), id);
    assert!(take().is_none());
    assert!(client.release_send_buffer());
    assert!(!client.release_send_buffer());
    check_recycled(id);

    let installed = take().unwrap().install(&mut client).unwrap();
    assert_eq!(installed.block_id(), id);
    let body = [0x73; 256];
    assert_eq!(
        pin!(client.write(&body)).poll(&mut context),
        Poll::Ready(Ok(body.len()))
    );
    assert!(!client.release_send_buffer());
    assert!(take().is_none());
    drop(client);
    check_recycled(id);
}

fn config(address: Ipv4Addr) -> Config {
    Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(address, 24),
        gateway: None,
        dns_servers: heapless::Vec::new(),
    })
}

fn pump(source: &TunnelPort<'_>, destination: &mut TunnelPort<'_>, context: &Context<'_>) {
    if let Poll::Ready(packet) = source.poll_transmit(context) {
        destination.try_receive(&[1; 32], packet.packet()).unwrap();
    }
}

fn check_recycled(id: BlockId) {
    assert_eq!(snapshot().free, 1);
    BANK.lock(|slot| {
        let slot = slot.borrow();
        let block = slot.as_ref().unwrap().free.last().unwrap();
        assert_eq!(block.id, id);
        assert!(block.storage.iter().all(|byte| *byte == 0));
    });
}

fn poison_recycled() {
    BANK.lock(|slot| {
        let mut slot = slot.borrow_mut();
        let block = slot.as_mut().unwrap().free.last_mut().unwrap();
        block.storage.fill(0x5a);
    });
}
