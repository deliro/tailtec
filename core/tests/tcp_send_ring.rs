// Exercise the vendored TCP send ring without changing its public API.
#![allow(
    clippy::disallowed_macros,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "Fixture uses direct assertions and fixed valid indices."
)]

use smoltcp::storage::{self, Empty, Full};
use std::{collections::VecDeque, iter};

// Keep the production ring internal to smoltcp. Compile it with the host
// suite so its segmented storage is tested without upstream dev dependencies.
#[allow(
    dead_code,
    unexpected_cfgs,
    reason = "The included vendor modules have optional features and callers."
)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_const_for_fn,
    clippy::semicolon_if_nothing_returned,
    clippy::needless_pass_by_ref_mut,
    clippy::or_fun_call,
    clippy::use_self,
    reason = "Use the original vendor sources without applying Tailtec-specific lints."
)]
mod ring_buffer {
    include!("../../vendor/smoltcp/src/storage/ring_buffer.rs");

    pub mod send_ring {
        include!("../../vendor/smoltcp/src/storage/ring_buffer/tcp_send_ring.rs");
    }
}
use ring_buffer::{RingBuffer, send_ring::TcpSendRing};

#[test]
fn wraps_across_four_borrowed_spans() {
    let mut base = [0; 8];
    let mut storage = [0; 16];
    let mut ring = TcpSendRing::new(RingBuffer::new(base.as_mut_slice()));
    assert_eq!(ring.enqueue_slice(b"abcdefGH"), 8);
    ring.dequeue_allocated(6);
    assert_eq!(ring.enqueue_slice(b"IJKLMN"), 6);
    assert!(ring.extend(&mut Some(&mut storage)));
    assert_eq!(ring.enqueue_slice(b"OPQRSTUVWXYZ0123"), 16);
    ring.dequeue_allocated(1);
    assert_eq!(ring.enqueue_slice(b"4"), 1);
    let spans = [0, 1, 7, 23].map(|offset| ring.get_allocated(offset, usize::MAX));
    assert_eq!(
        spans,
        [b"H".as_slice(), b"IJKLMN", b"OPQRSTUVWXYZ0123", b"4"]
    );
    assert!(ring.release().is_none());
    ring.dequeue_allocated(23);
    assert!(ring.release().is_some());
    assert_eq!(ring.get_allocated(0, 8), b"4");
}

#[test]
fn fills_four_borrowed_spans_in_one_write() {
    let mut base = [0; 8];
    let mut storage = [0; 16];
    let mut ring = TcpSendRing::new(RingBuffer::new(base.as_mut_slice()));
    assert_eq!(ring.enqueue_slice(b"abcdefGH"), 8);
    ring.dequeue_allocated(6);
    assert_eq!(ring.enqueue_slice(b"IJKLMN"), 6);
    assert!(ring.extend(&mut Some(&mut storage)));
    assert_eq!(ring.enqueue_slice(b"OPQRSTUVWXYZ0123"), 16);
    ring.dequeue_allocated(4);
    assert_eq!(ring.enqueue_slice(b"4567"), 4);
    ring.dequeue_allocated(23);
    assert_eq!(ring.enqueue_slice(b"abcdefghijklmnopqrstuvwX"), 23);
    let spans = [0, 5, 21, 23].map(|offset| ring.get_allocated(offset, usize::MAX));
    assert_eq!(
        spans,
        [b"7abcd".as_slice(), b"efghijklmnopqrst", b"uv", b"w"]
    );
}

#[test]
fn matches_fifo_across_partial_producer_and_ack_boundaries() {
    let source: Vec<_> = (0..192_u16).map(|n| n.to_le_bytes()[0]).collect();
    let mut sample = 74_u32;
    for (base_size, extension_size) in [
        (0, 0),
        (0, 3),
        (1, 1),
        (2, 3),
        (7, 13),
        (8, 0),
        (13, 7),
        (64, 13),
    ] {
        let mut base = vec![0; base_size];
        let mut extra = vec![0; extension_size];
        let mut ring = TcpSendRing::new(RingBuffer::new(base.as_mut_slice()));
        let mut returned = Some(extra.as_mut_slice());
        let mut expected = VecDeque::<u8>::new();
        let mut positions = VecDeque::from_iter(
            iter::repeat_n(false, base_size).chain(iter::repeat_n(true, extension_size)),
        );
        for _ in 0..20_000 {
            sample = sample.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let action = (sample >> 16) % 9;
            let amount = usize::try_from(sample % 62).unwrap();
            let data = source
                .get(amount..amount.saturating_add(amount % 17))
                .unwrap();
            let has_loan = returned.is_none();
            let capacity = if has_loan { positions.len() } else { base_size };
            let expected_release = !has_loan
                || positions
                    .iter()
                    .take(expected.len())
                    .all(|is_loan| !is_loan);
            assert_eq!(ring.can_release(), expected_release);
            if expected.is_empty() && (2..=4).contains(&action) {
                positions.make_contiguous().sort_unstable();
            }
            match action {
                0 => {
                    assert_eq!(ring.extend(&mut returned), !has_loan && extension_size != 0);
                    if !has_loan {
                        positions.make_contiguous().sort_unstable();
                    }
                }
                1 => {
                    let result = ring.release();
                    assert_eq!(result.is_some(), has_loan && expected_release);
                    if result.is_some() {
                        returned = result;
                    }
                }
                2 | 3 => {
                    let expected_size = data.len().min(capacity.saturating_sub(expected.len()));
                    assert_eq!(ring.enqueue_slice(data), expected_size);
                    expected.extend(data.iter().take(expected_size).copied());
                }
                4 => {
                    let (size, ()) = ring.enqueue_many_with(|span| {
                        let size = span.len().min(data.len()) / 2;
                        let (input, _) = data.split_at(size);
                        let (destination, _) = span.split_at_mut(size);
                        destination.copy_from_slice(input);
                        (size, ())
                    });
                    expected.extend(data.iter().take(size).copied());
                }
                5..=7 => {
                    let count = expected.len().min(amount);
                    ring.dequeue_allocated(count);
                    expected.drain(..count);
                    if has_loan {
                        positions.rotate_left(count % positions.len());
                    }
                }
                _ => {
                    ring.clear();
                    expected.clear();
                    positions.make_contiguous().sort_unstable();
                }
            }
            let cap = if returned.is_some() {
                base_size
            } else {
                positions.len()
            };
            assert_eq!((ring.len(), ring.capacity()), (expected.len(), cap));
            let mut offset = 0;
            while offset < expected.len() {
                let chunk = ring.get_allocated(offset, usize::MAX);
                assert!(!chunk.is_empty(), "occupied ring byte unavailable");
                assert!(expected.iter().skip(offset).take(chunk.len()).eq(chunk));
                offset = offset.saturating_add(chunk.len());
            }
            assert_eq!(offset, expected.len());
        }
    }
}

#[test]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "The exhaustive fixture bounds capacities and indices to small positive values."
)]
fn reclaims_every_small_queue_layout_and_preserves_retransmit_offsets() {
    let data: Vec<_> = (0..100_u8).collect();
    for base_len in 1..=9 {
        for extra_len in 1..=10 {
            let capacity = base_len + extra_len;
            for base_start in 0..base_len {
                for head in 0..capacity {
                    for len in 0..=capacity {
                        let mut base = vec![0; base_len];
                        let mut extra = vec![0; extra_len];
                        let address = extra.as_mut_ptr();
                        let mut ring = TcpSendRing::new(RingBuffer::new(base.as_mut_slice()));
                        assert_eq!(ring.enqueue_slice(&data[..=base_start]), base_start + 1);
                        ring.dequeue_allocated(base_start);
                        assert!(ring.extend(&mut Some(extra.as_mut_slice())));

                        // Keep the first byte live while building the queue to
                        // preserve the physical base rotation on extension.
                        let initial_end = (head + len).clamp(1, capacity);
                        assert_eq!(
                            ring.enqueue_slice(&data[base_start + 1..base_start + initial_end]),
                            initial_end - 1
                        );
                        ring.dequeue_allocated(if len == 0 { initial_end } else { head });
                        let wrapped = (head + len).saturating_sub(capacity);
                        assert_eq!(
                            ring.enqueue_slice(&data[base_start + capacity..][..wrapped]),
                            wrapped
                        );
                        let expected = &data[base_start + head..][..len];
                        assert_queue(&ring, expected);
                        assert_eq!(
                            ring.can_release(),
                            (head..head + len).all(|offset| offset % capacity < base_len)
                        );
                        assert_eq!(ring.can_reclaim(), len <= base_len);
                        let excess = len.saturating_sub(base_len);
                        if excess != 0 {
                            assert!(ring.reclaim().is_none());
                            assert_eq!(ring.capacity(), capacity);
                            assert_queue(&ring, expected);
                            ring.dequeue_allocated(excess);
                        }
                        let expected = &expected[excess..];
                        let returned = ring.reclaim().unwrap();
                        assert_eq!(returned.as_mut_ptr(), address);
                        returned.fill(0xff);
                        assert!(ring.reclaim().is_none());
                        assert_eq!(ring.capacity(), base_len);
                        assert_queue(&ring, expected);
                        let acknowledged = expected.len() / 2;
                        ring.dequeue_allocated(acknowledged);
                        let mut next = expected[acknowledged..].to_vec();
                        let new = &data[50..][..base_len - next.len()];
                        assert_eq!(ring.enqueue_slice(new), new.len());
                        next.extend_from_slice(new);
                        assert_queue(&ring, &next);
                    }
                }
            }
        }
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    reason = "Read spans are bounded by the fixture's small queue capacity."
)]
fn assert_queue(ring: &TcpSendRing<'_>, expected: &[u8]) {
    assert_eq!(ring.len(), expected.len());
    for start in 0..=expected.len() {
        let mut offset = start;
        // A retransmission may start at any offset and span a backing boundary.
        while offset < expected.len() {
            let chunk = ring.get_allocated(offset, 3);
            assert_ne!(chunk, []);
            assert_eq!(chunk, &expected[offset..][..chunk.len()]);
            offset += chunk.len();
        }
    }
    assert_eq!(ring.get_allocated(expected.len(), 3), []);
}
