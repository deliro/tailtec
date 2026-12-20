//! RustCrypto ML-KEM-768 integration for the Tailscale handshake.

use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate, KeyExport, Seed};
use zeroize::Zeroizing;

use crate::consts::{KEM_CIPHERTEXT_LEN, KEM_KEY_LEN};
use crate::{EntropySource, Error};

pub(crate) type EncapsulationKeyBytes = [u8; KEM_KEY_LEN];
pub(crate) type Ciphertext = [u8; KEM_CIPHERTEXT_LEN];
type SharedSecret = Zeroizing<[u8; 32]>;

/// Keep only the seed between messages. The expanded key exists for the
/// duration of an individual KEM operation.
pub(crate) struct EphemeralKem(Zeroizing<Seed>);

impl EphemeralKem {
    pub(crate) fn generate(rng: &mut dyn EntropySource) -> Result<Self, Error> {
        let mut seed = Zeroizing::new(Seed::default());
        rng.fill(seed.as_mut_slice())
            .map_err(|_| Error::EntropyFailure)?;
        Ok(Self(seed))
    }

    #[inline(never)]
    pub(crate) fn encapsulation_key(&self) -> Result<EncapsulationKeyBytes, Error> {
        let dk = DecapsulationKey::from_seed(*self.0);
        Ok(dk.encapsulation_key().to_bytes().into())
    }

    #[inline(never)]
    pub(crate) fn decapsulate(&self, ciphertext: &Ciphertext) -> Result<SharedSecret, Error> {
        let dk = DecapsulationKey::from_seed(*self.0);
        Ok(Zeroizing::new(dk.decapsulate(ciphertext.into()).into()))
    }
}

#[inline(never)]
pub(crate) fn encapsulate(
    encoded: &EncapsulationKeyBytes,
    rng: &mut dyn EntropySource,
) -> Result<(Ciphertext, SharedSecret), Error> {
    let ek = EncapsulationKey::new(encoded.into()).map_err(|_| Error::InvalidPublicKey)?;
    // RustCrypto's RNG-taking API requires infallible entropy. Supply its
    // explicit randomness API with a fresh, fully initialized 32-byte
    // sample so that a hardware entropy failure aborts the handshake.
    let mut random = Zeroizing::new(B32::default());
    rng.fill(random.as_mut_slice())
        .map_err(|_| Error::EntropyFailure)?;
    let (ciphertext, shared) = ek.encapsulate_deterministic(&random);
    Ok((ciphertext.into(), Zeroizing::new(shared.into())))
}
