//! Bounded storage for the temporary allocations in one ML-KEM operation.

#![allow(unsafe_code)]

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::ffi::c_void;
use core::mem::align_of;
use core::ptr::{NonNull, null_mut};
use zeroize::Zeroize;

use crate::Error;

/// The peak is the 1,248-byte outer decapsulation allocation plus the
/// 13,088 bytes of ciphertext recomputation, with each request rounded to 32.
const CAPACITY: usize = 14 * 1024;

#[repr(C, align(32))]
struct AlignedStorage([u8; CAPACITY]);

/// The C interface uses an opaque pointer to this exclusively borrowed value.
#[repr(C)]
pub(super) struct Workspace {
    storage: NonNull<AlignedStorage>,
    used: usize,
}

#[cfg(test)]
std::thread_local!(static FAIL_NEXT_ALLOCATION: core::cell::Cell<Option<()>> = const { core::cell::Cell::new(None) });

#[cfg(test)]
pub(crate) fn fail_next_allocation() {
    FAIL_NEXT_ALLOCATION.set(Some(()));
}

impl Workspace {
    pub(super) fn try_new() -> Result<Self, Error> {
        #[cfg(test)]
        if FAIL_NEXT_ALLOCATION.take().is_some() {
            return Err(Error::KemWorkspaceUnavailable);
        }
        // SAFETY: AlignedStorage has a nonzero valid layout and admits all-zero
        // initialization. Its matching deallocation is in Drop.
        let storage = unsafe { alloc_zeroed(Layout::new::<AlignedStorage>()) };
        let storage = NonNull::new(storage.cast()).ok_or(Error::KemWorkspaceUnavailable)?;
        Ok(Self { storage, used: 0 })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // SAFETY: This Workspace owns the initialized allocation and the
        // synchronous C call has returned. Both accesses use its original layout.
        unsafe {
            self.storage.as_mut().0.zeroize();
            dealloc(
                self.storage.as_ptr().cast(),
                Layout::new::<AlignedStorage>(),
            );
        }
    }
}

const ALIGNMENT: usize = align_of::<AlignedStorage>();

#[unsafe(no_mangle)]
pub(super) extern "C" fn tailtec_mlkem_workspace_alloc(
    workspace: &mut Workspace,
    size: usize,
    align: usize,
) -> *mut c_void {
    if align != ALIGNMENT {
        return null_mut();
    }
    let Some(end) = size
        .checked_next_multiple_of(ALIGNMENT)
        .and_then(|len| workspace.used.checked_add(len))
        .filter(|&end| end <= CAPACITY)
    else {
        return null_mut();
    };
    let ptr = workspace
        .storage
        .as_ptr()
        .cast::<u8>()
        .wrapping_add(workspace.used);
    workspace.used = end;
    ptr.cast()
}

#[unsafe(no_mangle)]
pub(super) extern "C" fn tailtec_mlkem_workspace_free(
    workspace: &mut Workspace,
    ptr: *mut c_void,
    size: usize,
) {
    // The pinned implementation wipes each allocation and releases it in
    // reverse order. A non-top release cannot make live storage reusable.
    let start = size
        .checked_next_multiple_of(ALIGNMENT)
        .and_then(|len| workspace.used.checked_sub(len));
    if let Some(start) = start
        && workspace
            .storage
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(start)
            .cast()
            == ptr
    {
        workspace.used = start;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn workspace_alignment_exhaustion_and_reuse() {
        let mut workspace = Workspace::try_new().unwrap();
        let first = tailtec_mlkem_workspace_alloc(&mut workspace, 1, ALIGNMENT);
        let rest = tailtec_mlkem_workspace_alloc(
            &mut workspace,
            CAPACITY.saturating_sub(ALIGNMENT),
            ALIGNMENT,
        );
        assert!(!first.is_null());
        assert!(!rest.is_null());
        assert!(first.cast::<AlignedStorage>().is_aligned());
        assert!(rest.cast::<AlignedStorage>().is_aligned());
        assert_ne!(first, rest);
        // SAFETY: These pointers are live, distinct allocations of at least
        // one byte from the workspace. Neither has been freed.
        unsafe {
            first.cast::<u8>().write(1);
            rest.cast::<u8>().write(2);
        }
        assert!(tailtec_mlkem_workspace_alloc(&mut workspace, 1, ALIGNMENT).is_null());
        assert!(tailtec_mlkem_workspace_alloc(&mut workspace, usize::MAX, ALIGNMENT).is_null());
        // An out-of-order free must leave the later allocation live.
        tailtec_mlkem_workspace_free(&mut workspace, first, 1);
        assert!(tailtec_mlkem_workspace_alloc(&mut workspace, 1, ALIGNMENT).is_null());
        tailtec_mlkem_workspace_free(&mut workspace, rest, CAPACITY.saturating_sub(ALIGNMENT));
        tailtec_mlkem_workspace_free(&mut workspace, first, 1);
        assert_eq!(
            tailtec_mlkem_workspace_alloc(&mut workspace, CAPACITY, ALIGNMENT),
            first
        );
        drop(workspace);
    }
}
