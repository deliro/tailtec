use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use futures_util::task::AtomicWaker;
use static_cell::ConstStaticCell;

struct RunnerWake {
    // esp-rtos wakes timers with its scheduler lock held. Do not acquire
    // the global critical section here: radio wakes can enter the scheduler.
    parent: AtomicWaker,
    deferred: AtomicBool,
}

pub struct RunnerWakeSlot(ConstStaticCell<RunnerWake>);

impl RunnerWakeSlot {
    pub const fn new() -> Self {
        Self(ConstStaticCell::new(RunnerWake {
            parent: AtomicWaker::new(),
            deferred: AtomicBool::new(true),
        }))
    }

    pub fn take(&'static self) -> RunnerPoll {
        let state = self.0.take();
        let waker = state.waker();
        RunnerPoll { state, waker }
    }
}

#[allow(
    unsafe_code,
    reason = "The runner waker borrows its shared state for the lifetime of the program."
)]
impl RunnerWake {
    const fn waker(&'static self) -> Waker {
        // SAFETY: The vtable accepts only a pointer to a shared `RunnerWake`
        // in static storage. Its synchronized fields allow calls on any thread.
        unsafe { Waker::new(core::ptr::from_ref(self).cast(), &Self::VTABLE) }
    }

    const VTABLE: RawWakerVTable =
        RawWakerVTable::new(Self::clone_waker, Self::wake, Self::wake, Self::drop_waker);

    const fn clone_waker(data: *const ()) -> RawWaker {
        RawWaker::new(data, &Self::VTABLE)
    }

    unsafe fn wake(data: *const ()) {
        // SAFETY: `waker` supplies the original pointer and retains its provenance.
        let state = unsafe { &*data.cast::<Self>() };
        if !state.deferred.load(Relaxed) {
            state.parent.wake();
        }
    }

    const fn drop_waker(_: *const ()) {}
}

pub struct RunnerPoll {
    state: &'static RunnerWake,
    waker: Waker,
}

impl RunnerPoll {
    pub const fn lease(&mut self) -> RunnerPollLease<'_> {
        RunnerPollLease(self)
    }
}

pub struct RunnerPollLease<'a>(&'a mut RunnerPoll);

impl RunnerPollLease<'_> {
    // Embassy sockets wake their runner even when a socket operation returns
    // Pending. Defer those wakes until the runner is polled later in this turn
    // so they do not schedule another poll of the same sockets.
    pub fn defer(&self) {
        self.0.state.deferred.store(true, Relaxed);
    }

    #[inline(never)]
    pub fn poll<F: Future>(&self, runner: Pin<&mut F>, parent: &Waker) -> Poll<F::Output> {
        // Waking consumes the registration and queues our next poll.
        self.0.state.parent.register(parent);
        self.0.state.deferred.store(false, Relaxed);
        runner.poll(&mut Context::from_waker(&self.0.waker))
    }
}

impl Drop for RunnerPollLease<'_> {
    fn drop(&mut self) {
        self.defer();
        drop(self.0.state.parent.take());
    }
}
