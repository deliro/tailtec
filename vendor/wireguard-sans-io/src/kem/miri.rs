//! Rust stand-ins for the C calls while Miri checks the FFI and workspace.

#![allow(unsafe_code)]

use core::ffi::c_int;
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};

use super::workspace::{Workspace, tailtec_mlkem_workspace_alloc, tailtec_mlkem_workspace_free};
use super::{Ciphertext, EncapsulationKeyBytes};

fn with_workspace(workspace: &mut Workspace, operation: impl FnOnce() -> c_int) -> c_int {
    // Model a C call that allocates, accesses and releases temporary storage.
    let scratch = tailtec_mlkem_workspace_alloc(workspace, 1088, 32).cast::<u8>();
    if scratch.is_null() {
        return -2;
    }
    // SAFETY: The workspace allocated at least one initialized byte here.
    unsafe { scratch.write(0) };
    let result = operation();
    tailtec_mlkem_workspace_free(workspace, scratch.cast(), 1088);
    result
}

#[unsafe(no_mangle)]
extern "C" fn tailtec_mlkem768_keypair_derand(
    pk: &mut EncapsulationKeyBytes,
    sk: &mut [u8; 2400],
    coins: &[u8; 64],
    workspace: &mut Workspace,
) -> c_int {
    with_workspace(workspace, || {
        let Some(seed) = sk.first_chunk_mut::<64>() else {
            return -1;
        };
        *seed = *coins;
        // The stand-in keeps the seed as its private representation. Both
        // sides of the actual C call use the standard expanded secret key.
        let dk = DecapsulationKey::from_seed((*coins).into());
        *pk = dk.encapsulation_key().to_bytes().into();
        0
    })
}

#[unsafe(no_mangle)]
extern "C" fn tailtec_mlkem768_enc_derand(
    ct: &mut Ciphertext,
    ss: &mut [u8; 32],
    pk: &EncapsulationKeyBytes,
    coins: &[u8; 32],
    workspace: &mut Workspace,
) -> c_int {
    with_workspace(workspace, || {
        let Ok(ek) = EncapsulationKey::new(pk.into()) else {
            return -4;
        };
        let (ciphertext, shared) = ek.encapsulate_deterministic(coins.into());
        *ct = ciphertext.into();
        *ss = shared.into();
        0
    })
}

#[unsafe(no_mangle)]
extern "C" fn tailtec_mlkem768_dec(
    ss: &mut [u8; 32],
    ct: &Ciphertext,
    sk: &[u8; 2400],
    workspace: &mut Workspace,
) -> c_int {
    with_workspace(workspace, || {
        let Some(seed) = sk.first_chunk::<64>() else {
            return -1;
        };
        let dk = DecapsulationKey::from_seed((*seed).into());
        *ss = dk.decapsulate(ct.into()).into();
        0
    })
}
