#![allow(
    unsafe_code,
    reason = "The vendor permutation uses the Xtensa windowed ABI."
)]

use core::arch::global_asm;

global_asm!(include_str!("xtensa.S"));

unsafe extern "C" {
    fn tailtec_chacha20_permute(state: &mut [u32; 16]);
}

pub(super) fn permute(state: &[u32; 16]) -> [u32; 16] {
    let mut worked = *state;
    // SAFETY: The assembly uses the windowed C ABI and accesses only the
    // aligned 64-byte state and its own stack frame.
    unsafe { tailtec_chacha20_permute(&mut worked) };
    worked
}
