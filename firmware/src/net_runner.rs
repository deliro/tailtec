use alloc::{sync::Arc, task::Wake};
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    task::{Context, Poll, Waker},
};

use embassy_sync::waitqueue::AtomicWaker;

struct RunnerWake {
    parent: AtomicWaker,
    deferred: AtomicBool,
}

impl Wake for RunnerWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.deferred.load(Relaxed) {
            self.parent.wake();
        }
    }
}

pub struct RunnerPoll {
    state: Arc<RunnerWake>,
    waker: Waker,
}

impl RunnerPoll {
    pub fn new() -> Self {
        let state = Arc::new(RunnerWake {
            parent: AtomicWaker::new(),
            deferred: AtomicBool::new(true),
        });
        let waker = Waker::from(Arc::clone(&state));
        Self { state, waker }
    }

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
        self.0.state.parent.register(parent);
        self.0.state.deferred.store(false, Relaxed);
        runner.poll(&mut Context::from_waker(&self.0.waker))
    }
}

impl Drop for RunnerPollLease<'_> {
    fn drop(&mut self) {
        self.defer();
    }
}
