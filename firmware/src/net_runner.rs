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

    // Embassy sockets wake their runner even when a socket operation returns
    // Pending. Defer those wakes until the runner is polled later in this turn
    // so they do not schedule another poll of the same sockets.
    pub fn defer(&self) {
        self.state.deferred.store(true, Relaxed);
    }

    #[inline(never)]
    pub fn poll<F: Future>(&self, runner: Pin<&mut F>, parent: &Waker) -> Poll<F::Output> {
        self.state.parent.register(parent);
        self.state.deferred.store(false, Relaxed);
        runner.poll(&mut Context::from_waker(&self.waker))
    }
}

impl Drop for RunnerPoll {
    fn drop(&mut self) {
        self.defer();
    }
}
