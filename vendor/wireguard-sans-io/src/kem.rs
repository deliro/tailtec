//! ML-KEM-768 integration for the Tailscale handshake.

use zeroize::Zeroizing;

use crate::consts::{KEM_CIPHERTEXT_LEN, KEM_KEY_LEN};
use crate::{EntropySource, Error};

pub(crate) type EncapsulationKeyBytes = [u8; KEM_KEY_LEN];
pub(crate) type Ciphertext = [u8; KEM_CIPHERTEXT_LEN];
type SharedSecret = Zeroizing<[u8; 32]>;

#[path = "kem/native.rs"]
mod backend;
#[cfg(miri)]
#[path = "kem/miri.rs"]
mod miri;
#[path = "kem/workspace.rs"]
mod workspace;

pub(crate) use backend::{EphemeralKem, encapsulate};
#[cfg(feature = "reusable-kem-workspace")]
pub use workspace::KemWorkspaceReserve;
pub(crate) use workspace::WorkspaceSource;

#[cfg(test)]
pub(crate) use workspace::fail_next_allocation;
