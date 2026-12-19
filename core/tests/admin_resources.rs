#[path = "../../firmware/src/psram_windows/direct_route.rs"]
mod direct_route;

use std::{
    future::{Future, pending},
    pin::pin,
    sync::Barrier,
    task::{Context, Waker},
    thread,
};

use tailtec_core::admin::{ProfileGate, ProfileOutcome, ProfileState};

#[test]
fn cancels_and_reuses_profile_reservations() -> Result<(), &'static str> {
    let profile = ProfileGate::new();
    let mut context = Context::from_waker(Waker::noop());
    {
        let mut request = pin!(async {
            let _receipt = profile.reserve().ok_or("first reservation")?;
            pending::<Result<(), &'static str>>().await
        });
        if !request.as_mut().poll(&mut context).is_pending() || profile.reserve().is_some() {
            return Err("a second request entered before cancellation");
        }
    }
    if profile.state() != ProfileState::Idle || profile.reserve().is_none() {
        return Err("cancelled reservation was not reusable");
    }
    Ok(())
}

#[test]
fn cancelled_profile_reply_reports_failure_and_allows_retry() -> Result<(), &'static str> {
    let profile = ProfileGate::new();
    profile
        .reserve()
        .ok_or("previous reservation")?
        .finish(ProfileOutcome::Saved);
    let mut context = Context::from_waker(Waker::noop());
    {
        let mut reply = pin!(async {
            let _receipt = profile.reserve().ok_or("reply reservation")?.responding();
            pending::<Result<(), &'static str>>().await
        });
        if !reply.as_mut().poll(&mut context).is_pending()
            || profile.state() != ProfileState::Pending
            || profile.reserve().is_some()
        {
            return Err("reply lost its reservation");
        }
    }
    if profile.state() != ProfileState::Failed {
        return Err("cancelled reply failed to replace the saved outcome");
    }
    profile
        .reserve()
        .ok_or("retry after reply cancellation")?
        .responding()
        .finish(ProfileOutcome::Saved);
    (profile.state() == ProfileState::Saved)
        .then_some(())
        .ok_or("retry did not publish the saved outcome")
}

#[test]
fn racing_profile_reservations_keep_one_owner_and_replace_outcomes() -> Result<(), &'static str> {
    let profile = ProfileGate::new();
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let contender = || {
            barrier.wait();
            let receipt = profile.reserve();
            barrier.wait();
            receipt.is_some()
        };
        let other = scope.spawn(contender);
        let ours = contender();
        if other.join().map_err(|_| "contender panicked")? == ours {
            return Err("expected one current owner");
        }
        Ok(())
    })?;
    if profile.state() != ProfileState::Idle {
        return Err("cancellation did not restore idle");
    }
    profile
        .reserve()
        .ok_or("reuse after cancellation")?
        .finish(ProfileOutcome::Failed);
    let abandoned = profile.reserve().ok_or("reuse after failed attempt")?;
    drop(abandoned);
    if profile.state() != ProfileState::Failed {
        return Err("cancel lost the previous outcome");
    }
    profile
        .reserve()
        .ok_or("reuse after cancellation")?
        .finish(ProfileOutcome::Saved);
    (profile.state() == ProfileState::Saved)
        .then_some(())
        .ok_or("saved outcome missing")
}

#[test]
fn only_one_route_lease_survives_until_cancellation_and_reuse() -> Result<(), &'static str> {
    let mut buffer = [1_u8, 2, 3];
    let mut other = [4_u8; 3];
    let window = direct_route::Window::new();
    if window.take().is_some() || window.install(&mut buffer).is_none() {
        return Err("initial window state");
    }
    let mut context = Context::from_waker(Waker::noop());
    {
        let mut session = pin!(async {
            let mut lease = window.take().ok_or("initial lease")?;
            lease.bytes().fill(42);
            pending::<Result<(), &'static str>>().await
        });
        if !session.as_mut().poll(&mut context).is_pending()
            || window.take().is_some()
            || window.install(&mut other).is_some()
        {
            return Err("active lease lost exclusivity");
        }
    }
    let mut reused = window
        .take()
        .ok_or("lease not returned after cancellation")?;
    if reused.bytes() != [42, 42, 42] {
        return Err("lease returned different storage");
    }
    drop(reused);
    window.take().map(drop).ok_or("second lease not returned")
}
