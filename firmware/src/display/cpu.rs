use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

use embassy_time::Instant;
use rtos_trace::{RtosTrace, TaskInfo};

static RECORDING: AtomicBool = AtomicBool::new(false);
static IDLE: AtomicBool = AtomicBool::new(false);
static IDLE_SINCE: AtomicU32 = AtomicU32::new(0);
static IDLE_MICROS: AtomicU32 = AtomicU32::new(0);

pub(super) struct Sample {
    at: Instant,
    idle_micros: u32,
}

impl Sample {
    pub(super) fn start(now: Instant) -> Self {
        RECORDING.store(true, Relaxed);
        Self::read(now)
    }

    pub(super) fn stop() {
        RECORDING.store(false, Relaxed);
    }

    pub(super) fn read(now: Instant) -> Self {
        Self {
            at: now,
            idle_micros: IDLE_MICROS.load(Relaxed),
        }
    }

    pub(super) fn busy_percent(&self, previous: &Self) -> Option<u32> {
        let elapsed = self.at.saturating_duration_since(previous.at).as_micros();
        let idle = u64::from(self.idle_micros.wrapping_sub(previous.idle_micros));
        if elapsed > u64::from(u32::MAX) {
            return None;
        }
        let busy = elapsed.saturating_sub(idle);
        u32::try_from(busy.saturating_mul(100).checked_div(elapsed)?).ok()
    }
}

fn micros_low() -> u32 {
    u32::try_from(Instant::now().as_micros() & u64::from(u32::MAX)).unwrap_or_default()
}

// This firmware runs the scheduler only on CPU0. The hooks delimit RTOS
// idle time, including interrupt work that occurs without leaving idle.
struct IdleTime;

rtos_trace::global_trace!(IdleTime);

impl RtosTrace for IdleTime {
    fn system_idle() {
        if RECORDING.load(Relaxed) {
            IDLE_SINCE.store(micros_low(), Relaxed);
            IDLE.store(true, Relaxed);
        }
    }

    fn task_exec_begin(_id: u32) {
        if IDLE.load(Relaxed) {
            IDLE.store(false, Relaxed);
            let idle = micros_low().wrapping_sub(IDLE_SINCE.load(Relaxed));
            IDLE_MICROS.fetch_add(idle, Relaxed);
        }
    }

    fn start() {}
    fn stop() {}
    fn task_new(_id: u32) {}
    fn task_send_info(_id: u32, _info: TaskInfo) {}
    fn task_new_stackless(_id: u32, _name: &'static str, _priority: u32) {}
    fn task_terminate(_id: u32) {}
    fn task_exec_end() {}
    fn task_ready_begin(_id: u32) {}
    fn task_ready_end(_id: u32) {}
    fn isr_enter() {}
    fn isr_exit() {}
    fn isr_exit_to_scheduler() {}
    fn name_marker(_id: u32, _name: &'static str) {}
    fn marker(_id: u32) {}
    fn marker_begin(_id: u32) {}
    fn marker_end(_id: u32) {}
}
