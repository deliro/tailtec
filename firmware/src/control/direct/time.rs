use embassy_time::Instant;
use tailtec_core::wireguard::Now;

pub fn clock(time: u64, received: Instant) -> Now {
    let elapsed = received.elapsed();
    let nanos = elapsed
        .as_micros()
        .checked_rem(1_000_000)
        .unwrap_or_default()
        .saturating_mul(1000);
    Now::new(
        Instant::now().as_micros().saturating_mul(1000),
        time.saturating_add(elapsed.as_secs()),
        u32::try_from(nanos).unwrap_or_default(),
    )
}
