#![allow(unsafe_code)]

use super::workspace::{Workspace, WorkspaceLease, WorkspaceSource};
use super::{Ciphertext, EncapsulationKeyBytes, EntropySource, Error, SharedSecret, Zeroizing};
use crate::consts::{KEM_CIPHERTEXT_LEN, KEM_KEY_LEN};
use core::ffi::c_int;

type Seed = [u8; 64];
type DecapsulationKey = [u8; 2400];
type SecretBytes = [u8; 32];

unsafe extern "C" {
    fn tailtec_mlkem768_keypair_derand(
        pk: &mut EncapsulationKeyBytes,
        sk: &mut DecapsulationKey,
        coins: &Seed,
        workspace: &mut Workspace,
    ) -> c_int;
    fn tailtec_mlkem768_enc_derand(
        ct: &mut Ciphertext,
        ss: &mut SecretBytes,
        pk: &EncapsulationKeyBytes,
        coins: &SecretBytes,
        workspace: &mut Workspace,
    ) -> c_int;
    fn tailtec_mlkem768_dec(
        ss: &mut SecretBytes,
        ct: &Ciphertext,
        sk: &DecapsulationKey,
        workspace: &mut Workspace,
    ) -> c_int;
}

/// Keep only the seed between messages. The expanded key exists for the
/// duration of an individual KEM operation.
pub(crate) struct EphemeralKem(Zeroizing<Seed>);

impl EphemeralKem {
    pub(crate) fn generate(rng: &mut dyn EntropySource) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; 64]);
        rng.fill(seed.as_mut_slice())
            .map_err(|_| Error::EntropyFailure)?;
        Ok(Self(seed))
    }

    #[inline(never)]
    pub(crate) fn encapsulation_key(
        &self,
        source: WorkspaceSource,
    ) -> Result<EncapsulationKeyBytes, Error> {
        let mut workspace = WorkspaceLease::try_new(source)?;
        let mut pk = [0; KEM_KEY_LEN];
        let mut sk = Zeroizing::new([0; 2400]);
        // SAFETY: Buffers are distinct and sized for the ML-KEM-768 C API.
        check(unsafe {
            tailtec_mlkem768_keypair_derand(&mut pk, &mut sk, &self.0, &mut workspace)
        })?;
        Ok(pk)
    }

    #[inline(never)]
    pub(crate) fn decapsulate(
        &self,
        ciphertext: &Ciphertext,
        source: WorkspaceSource,
    ) -> Result<SharedSecret, Error> {
        let mut workspace = WorkspaceLease::try_new(source)?;
        let mut pk = [0; KEM_KEY_LEN];
        let mut sk = Zeroizing::new([0; 2400]);
        let mut ss = Zeroizing::new([0; 32]);
        // SAFETY: Buffers are distinct and sized for the ML-KEM-768 C API.
        check(unsafe {
            tailtec_mlkem768_keypair_derand(&mut pk, &mut sk, &self.0, &mut workspace)
        })?;
        // SAFETY: Key generation succeeded. Buffers are distinct and sized
        // for the ML-KEM-768 C API.
        check(unsafe { tailtec_mlkem768_dec(&mut ss, ciphertext, &sk, &mut workspace) })?;
        Ok(ss)
    }
}

#[inline(never)]
pub(crate) fn encapsulate(
    encoded: &EncapsulationKeyBytes,
    rng: &mut dyn EntropySource,
    source: WorkspaceSource,
) -> Result<(Ciphertext, SharedSecret), Error> {
    let mut random = Zeroizing::new([0; 32]);
    rng.fill(random.as_mut_slice())
        .map_err(|_| Error::EntropyFailure)?;
    let mut workspace = WorkspaceLease::try_new(source)?;
    let mut ct = [0; KEM_CIPHERTEXT_LEN];
    let mut ss = Zeroizing::new([0; 32]);
    // SAFETY: Buffers are distinct and sized for the ML-KEM-768 C API.
    check(unsafe {
        tailtec_mlkem768_enc_derand(&mut ct, &mut ss, encoded, &random, &mut workspace)
    })?;
    Ok((ct, ss))
}

fn check(result: c_int) -> Result<(), Error> {
    match result {
        0 => Ok(()),
        -2 => Err(Error::KemWorkspaceUnavailable),
        -4 => Err(Error::InvalidPublicKey),
        _ => Err(Error::Internal),
    }
}
