#![allow(
    clippy::disallowed_macros,
    reason = "Host tests assert on exact schedule transitions."
)]

#[path = "../../firmware/src/wifi/clock_refresh.rs"]
mod clock_refresh;

use core::{
    cell::Cell,
    future::{Future as _, pending, poll_fn},
    pin::pin,
    task::{Context, Poll, Waker},
};

use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Instant, MockDriver, Timer};

#[test]
fn service_runs_during_refresh_and_uses_the_renewed_cutoff_during_an_outage() {
    let driver = MockDriver::get();
    let original = (1000, Instant::now());
    let mut clock = clock_refresh::RefreshClock::new(original);
    assert_eq!(clock.anchor(), original);
    let published = Cell::new(original);
    let attempts = Cell::new(0_u8);
    let service_polls = Cell::new(0_u8);
    let mut context = Context::from_waker(Waker::noop());
    let fetch = async || {
        let count = attempts.get().saturating_add(1);
        attempts.set(count);
        match count {
            1 => Err("unavailable"),
            2 => {
                Timer::after_secs(2).await;
                Ok((2000, Instant::now()))
            }
            _ => pending().await,
        }
    };
    let service = poll_fn(|_| {
        service_polls.set(service_polls.get().saturating_add(1));
        Poll::<()>::Pending
    });
    let mut supervisor = pin!(select(
        clock.maintain(fetch, |sample| published.set(sample)),
        service,
    ));
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(attempts.get(), 0);

    driver.advance(clock_refresh::REFRESH_AGE);
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(attempts.get(), 1);
    assert_eq!(published.get(), original);
    driver.advance(Duration::from_secs(59));
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(attempts.get(), 1);
    driver.advance(Duration::from_secs(1));
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(attempts.get(), 2);
    assert_eq!(service_polls.get(), 4);
    assert_eq!(published.get(), original);

    driver.advance(Duration::from_secs(2));
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    let refreshed = (2000, Instant::now());
    assert_eq!(published.get(), refreshed);
    driver.advance(
        original
            .1
            .saturating_add(clock_refresh::MAX_AGE)
            .duration_since(Instant::now()),
    );
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(attempts.get(), 2);

    driver.advance(Duration::from_secs(62));
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(attempts.get(), 3);
    driver.advance(Duration::from_secs(12 * 60 * 60 - 1));
    assert!(supervisor.as_mut().poll(&mut context).is_pending());
    assert_eq!(published.get(), refreshed);
    driver.advance(Duration::from_secs(1));
    assert!(matches!(
        supervisor.as_mut().poll(&mut context),
        Poll::Ready(Either::First(()))
    ));
    assert_eq!(service_polls.get(), 8);
    check_canceled_probe(driver, &mut context);
}

fn check_canceled_probe(driver: &MockDriver, context: &mut Context<'_>) {
    let mut clock = clock_refresh::RefreshClock::new((3000, Instant::now()));
    let attempts = Cell::new(0_u8);
    let fetch = async || {
        attempts.set(attempts.get().saturating_add(1));
        pending().await
    };
    {
        let mut old_watch = pin!(clock.maintain(fetch, |_| {}));
        assert!(old_watch.as_mut().poll(context).is_pending());
        driver.advance(clock_refresh::REFRESH_AGE);
        assert!(old_watch.as_mut().poll(context).is_pending());
        assert_eq!(attempts.get(), 1);
    }
    let mut new_watch = pin!(clock.maintain(fetch, |_| {}));
    assert!(new_watch.as_mut().poll(context).is_pending());
    driver.advance(Duration::from_secs(59));
    assert!(new_watch.as_mut().poll(context).is_pending());
    assert_eq!(attempts.get(), 1);
    driver.advance(Duration::from_secs(1));
    assert!(new_watch.as_mut().poll(context).is_pending());
    assert_eq!(attempts.get(), 2);
}
