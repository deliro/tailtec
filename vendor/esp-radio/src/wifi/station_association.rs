use super::{ConnectionError, WifiError};

/// Stage at which a station association failed.
#[derive(Debug)]
pub enum StationAssociationError {
    /// The driver rejected this profile.
    Profile(WifiError),
    /// The driver could not prepare for an association.
    Prepare(WifiError),
    /// The driver accepted the connect request and later reported an association failure.
    Attempt(ConnectionError),
}

impl StationAssociationError {
    pub(super) const fn rejected_connect(error: WifiError) -> Self {
        match error {
            WifiError::InvalidSsid | WifiError::InvalidPassword => Self::Profile(error),
            _ => Self::Prepare(error),
        }
    }
}
