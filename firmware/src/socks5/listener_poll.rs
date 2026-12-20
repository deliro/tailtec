use core::{
    cell::Cell,
    future::Future,
    marker::PhantomData,
    num::NonZeroU8,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use futures_util::task::AtomicWaker;

pub const GROUP_SIZE: usize = 8;
const GROUPS: usize = 9;
const ALL_LANES: u8 = u8::MAX;

static OWNED: AtomicBool = AtomicBool::new(false);
static READY: AtomicU32 = AtomicU32::new(0);
// Only the service holding Dispatch writes these masks.
static ACTIVE: [AtomicU8; GROUPS] = [const { AtomicU8::new(ALL_LANES) }; GROUPS];
// Group timers can wake under the esp-rtos scheduler lock, just like network runners.
static PARENT: AtomicWaker = AtomicWaker::new();

struct Group(u32);

impl Group {
    const fn new(index: usize) -> Self {
        Self(1_u32 << index)
    }

    fn wake(&self) {
        if READY.fetch_or(self.0, Ordering::Relaxed) & self.0 == 0 {
            PARENT.wake();
        }
    }

    #[allow(
        unsafe_code,
        reason = "The waker points into the immutable static group table."
    )]
    const fn waker(&'static self) -> Waker {
        static VTABLE: RawWakerVTable = RawWakerVTable::new(
            |ptr| RawWaker::new(ptr, &VTABLE),
            wake_group,
            wake_group,
            |_| {},
        );
        // SAFETY: The data pointer is valid forever. The group holds only an
        // immutable mask and updates shared state through atomic operations.
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::from_ref(self).cast(), &VTABLE)) }
    }
}

#[allow(unsafe_code, reason = "Only Group::waker creates this raw waker.")]
fn wake_group(ptr: *const ()) {
    // SAFETY: Group::waker only supplies a pointer to a static Group.
    unsafe { &*ptr.cast::<Group>() }.wake();
}

static GROUP_WAKERS: [Waker; GROUPS] = [
    Group::new(0).waker(),
    Group::new(1).waker(),
    Group::new(2).waker(),
    Group::new(3).waker(),
    Group::new(4).waker(),
    Group::new(5).waker(),
    Group::new(6).waker(),
    Group::new(7).waker(),
    Group::new(8).waker(),
];

pub struct Dispatch {
    ready: Cell<u32>,
}

impl Dispatch {
    pub fn claim() -> Option<Self> {
        OWNED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        READY.store(0, Ordering::Relaxed);
        for active in &ACTIVE {
            active.store(ALL_LANES, Ordering::Relaxed);
        }
        Some(Self {
            ready: Cell::new(0),
        })
    }

    pub fn start_poll(&self, parent: &Waker) {
        // Register before taking the ready mask so a concurrent wake either
        // belongs to this batch or schedules the next one.
        PARENT.register(parent);
        // Wakes caused during any group poll remain pending for the next turn.
        self.ready.set(READY.swap(0, Ordering::Relaxed));
    }

    #[allow(
        clippy::unused_self,
        reason = "The dispatch borrow ties the compact listener index to its service lifetime."
    )]
    pub fn listener(&self, index: usize) -> Option<Listener<'_>> {
        if index >= GROUPS * GROUP_SIZE {
            return None;
        }
        let id = NonZeroU8::new(u8::try_from(index.saturating_add(1)).ok()?)?;
        Some(Listener(id, PhantomData))
    }
}

impl Drop for Dispatch {
    fn drop(&mut self) {
        // Old socket wakers can only mark a group ready. The parent must be
        // detached before a later SOCKS service can take ownership.
        drop(PARENT.take());
        OWNED.store(false, Ordering::Release);
    }
}

// A compact index keeps the pinned listener futures in their original arena.
// The borrow prevents a future from retaining its index across route changes.
#[derive(Clone, Copy)]
pub struct Listener<'a>(NonZeroU8, PhantomData<&'a Dispatch>);

impl Listener<'_> {
    fn group(self) -> usize {
        usize::from(self.0.get().saturating_sub(1)) / GROUP_SIZE
    }

    fn waker(self) -> &'static Waker {
        GROUP_WAKERS.get(self.group()).unwrap_or(Waker::noop())
    }

    pub fn poll<F: Future>(self, future: Pin<&mut F>) -> Poll<F::Output> {
        let result = future.poll(&mut Context::from_waker(self.waker()));
        if let Some(active) = ACTIVE.get(self.group()) {
            let mask = 1_u8 << (usize::from(self.0.get().saturating_sub(1)) % GROUP_SIZE);
            let previous = active.load(Ordering::Relaxed);
            active.store(
                if result.is_pending() {
                    previous & !mask
                } else {
                    previous | mask
                },
                Ordering::Relaxed,
            );
        }
        result
    }
}

pub fn poll_lanes<T, R>(
    lanes: &mut [T],
    dispatch: Option<&Dispatch>,
    first_group: usize,
    cx: &mut Context<'_>,
    mut poll: impl FnMut(&mut T, &mut Context<'_>) -> Poll<R>,
) -> Poll<R> {
    let Some(dispatch) = dispatch else {
        for lane in lanes {
            if let Poll::Ready(value) = poll(lane, cx) {
                return Poll::Ready(value);
            }
        }
        return Poll::Pending;
    };
    let ready = dispatch.ready.get() >> first_group;
    for (offset, group) in lanes.chunks_mut(GROUP_SIZE).enumerate() {
        let mut selected = if ready & (1_u32 << offset) != 0 {
            ALL_LANES
        } else {
            ACTIVE
                .get(first_group.saturating_add(offset))
                .map_or(ALL_LANES, |active| active.load(Ordering::Relaxed))
        };
        while selected != 0 {
            let index = selected.trailing_zeros() as usize;
            selected &= selected.saturating_sub(1);
            let Some(lane) = group.get_mut(index) else {
                break;
            };
            if let Poll::Ready(value) = poll(lane, cx) {
                return Poll::Ready(value);
            }
        }
    }
    Poll::Pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::{future::poll_fn, pin::pin};
    use std::{sync::Arc, task::Wake};

    #[derive(Default)]
    struct Signal(AtomicU32);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    #[allow(
        clippy::panic_in_result_fn,
        reason = "Assertions check the scheduler trace. The result reports fixture setup failures."
    )]
    fn idle_groups_park_and_keep_wakes_across_polls() -> Result<(), &'static str> {
        let parent = Arc::new(Signal::default());
        let waker = Waker::from(Arc::clone(&parent));
        let mut cx = Context::from_waker(&waker);
        let dispatch = Dispatch::claim().ok_or("dispatch unavailable")?;
        assert!(Dispatch::claim().is_none());

        // The running 64-slot layout uses 4 fast, 20 compact and 40 PSRAM lanes.
        let mut fast = [0, 1, 2, 3];
        let mut compact = core::array::from_fn::<_, 20, _>(|index| index.saturating_add(8));
        let mut extra = core::array::from_fn::<_, 40, _>(|index| index.saturating_add(32));
        let active = Cell::new(None);
        let self_wake = Cell::new(Some(32));
        let mut run = || {
            let mut visits = std::vec::Vec::new();
            dispatch.start_poll(cx.waker());
            let mut poll = |index: &mut usize, cx: &mut Context<'_>| {
                assert!(cx.waker().will_wake(&waker));
                visits.push(*index);
                if let Some(listener) = dispatch.listener(*index) {
                    let accept = poll_fn(|cx| {
                        if active.get() == Some(*index) {
                            Poll::Ready(())
                        } else {
                            if self_wake.get() == Some(*index) {
                                self_wake.set(None);
                                cx.waker().wake_by_ref();
                            }
                            Poll::Pending
                        }
                    });
                    let _ = listener.poll(pin!(accept));
                }
                Poll::<()>::Pending
            };
            let _ = poll_lanes(&mut fast, Some(&dispatch), 0, &mut cx, &mut poll);
            let _ = poll_lanes(&mut compact, Some(&dispatch), 1, &mut cx, &mut poll);
            let _ = poll_lanes(&mut extra, Some(&dispatch), 4, &mut cx, &mut poll);
            visits
        };
        assert_eq!(run().len(), 64);
        assert_eq!(run(), (32..40).collect::<std::vec::Vec<_>>());
        assert_eq!(run(), [0_usize; 0]);

        let last = dispatch.listener(71).ok_or("last listener missing")?;
        last.waker().wake_by_ref();
        last.waker().wake_by_ref();
        active.set(Some(71));
        assert_eq!(parent.0.load(Ordering::Relaxed), 2);
        assert_eq!(run(), (64..72).collect::<std::vec::Vec<_>>());
        assert_eq!(run(), [71]);
        active.set(None);
        assert_eq!(run(), [71]);
        assert_eq!(run(), [0_usize; 0]);

        // A single parent wake covers distinct groups in the next batch.
        let first = dispatch.listener(0).ok_or("first listener missing")?;
        let start = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            for listener in [first, last] {
                let waker = listener.waker();
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    waker.wake_by_ref();
                    waker.wake_by_ref();
                });
            }
            start.wait();
        });
        assert_eq!(parent.0.load(Ordering::Relaxed), 3);
        assert_eq!(run(), [0, 1, 2, 3, 64, 65, 66, 67, 68, 69, 70, 71]);
        assert_eq!(run(), [0_usize; 0]);

        // The next poll re-registers the parent after the wake was consumed.
        last.waker().wake_by_ref();
        assert_eq!(parent.0.load(Ordering::Relaxed), 4);
        assert_eq!(run(), (64..72).collect::<std::vec::Vec<_>>());

        let stale = last.waker();
        drop(dispatch);
        stale.wake_by_ref();
        assert_eq!(parent.0.load(Ordering::Relaxed), 4);
        let replacement = Dispatch::claim().ok_or("dispatch could not restart")?;
        assert_eq!(
            ACTIVE.last().map(|active| active.load(Ordering::Relaxed)),
            Some(ALL_LANES)
        );
        let next_parent = Arc::new(Signal::default());
        let next_waker = Waker::from(Arc::clone(&next_parent));
        replacement.start_poll(&next_waker);
        replacement
            .listener(71)
            .ok_or("replacement listener missing")?
            .waker()
            .wake_by_ref();
        assert_eq!(next_parent.0.load(Ordering::Relaxed), 1);
        assert_eq!(parent.0.load(Ordering::Relaxed), 4);
        Ok(())
    }
}
