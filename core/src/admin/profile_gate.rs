use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProfileState {
    Idle,
    Pending,
    Saved,
    Failed,
}

#[derive(Clone, Copy)]
pub enum ProfileOutcome {
    Saved,
    Failed,
}

pub struct ProfileGate(AtomicU8);

impl ProfileGate {
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU8::new(ProfileState::Idle as u8))
    }

    #[must_use]
    pub fn state(&self) -> ProfileState {
        match self.0.load(Relaxed) {
            value if value == ProfileState::Pending as u8 => ProfileState::Pending,
            value if value == ProfileState::Saved as u8 => ProfileState::Saved,
            value if value == ProfileState::Failed as u8 => ProfileState::Failed,
            _ => ProfileState::Idle,
        }
    }

    /// The mailbox synchronizes profile credentials independently. The atomic
    /// serializes reservations and publishes their outcomes.
    #[must_use]
    pub fn reserve(&self) -> Option<ProfileReceipt<'_>> {
        let previous = self.state();
        if previous == ProfileState::Pending {
            return None;
        }
        self.0
            .compare_exchange(
                previous as u8,
                ProfileState::Pending as u8,
                Relaxed,
                Relaxed,
            )
            .ok()?;
        Some(ProfileReceipt {
            gate: self,
            next: previous,
        })
    }
}

impl Default for ProfileGate {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ProfileReceipt<'a> {
    gate: &'a ProfileGate,
    next: ProfileState,
}

impl ProfileReceipt<'_> {
    /// Once the pending reply can reach the caller, cancellation is an outcome.
    #[must_use]
    pub const fn responding(mut self) -> Self {
        self.next = ProfileState::Failed;
        self
    }

    pub fn finish(mut self, outcome: ProfileOutcome) {
        self.next = match outcome {
            ProfileOutcome::Saved => ProfileState::Saved,
            ProfileOutcome::Failed => ProfileState::Failed,
        };
    }
}

impl Drop for ProfileReceipt<'_> {
    fn drop(&mut self) {
        self.gate.0.store(self.next as u8, Relaxed);
    }
}
