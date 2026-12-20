//! Bounded storage for the temporary allocations in one ML-KEM operation.

#![allow(unsafe_code)]

use alloc::{
    alloc::{Layout, alloc_zeroed},
    boxed::Box,
};
#[cfg(feature = "reusable-kem-workspace")]
use core::cell::RefCell;
use core::ffi::c_void;
use core::mem::align_of;
use core::ops::{Deref, DerefMut};
use core::ptr::{NonNull, null_mut};
use zeroize::Zeroize;

use crate::Error;

/// The peak is the 1,248-byte outer decapsulation allocation plus the
/// 13,088 bytes of ciphertext recomputation, with each request rounded to 32.
const CAPACITY: usize = 14 * 1024;

#[repr(C, align(32))]
struct AlignedStorage([u8; CAPACITY]);

fn allocate() -> Result<Box<AlignedStorage>, Error> {
    #[cfg(test)]
    if FAIL_NEXT_ALLOCATION.take().is_some() {
        return Err(Error::KemWorkspaceUnavailable);
    }
    // SAFETY: AlignedStorage has a nonzero valid layout and admits all-zero
    // initialization. The Box takes ownership with the same layout.
    let storage = unsafe { alloc_zeroed(Layout::new::<AlignedStorage>()) };
    let storage = NonNull::new(storage.cast()).ok_or(Error::KemWorkspaceUnavailable)?;
    // SAFETY: The pointer owns the initialized allocation obtained above.
    Ok(unsafe { Box::from_raw(storage.as_ptr()) })
}

/// One preallocated workspace shared by tunnels using the same execution context.
///
/// The application may create this before enabling components that use the same
/// heap. A native operation borrows it synchronously and returns it scrubbed.
#[cfg(feature = "reusable-kem-workspace")]
pub struct KemWorkspaceReserve(critical_section::Mutex<RefCell<Option<Box<AlignedStorage>>>>);

#[cfg(feature = "reusable-kem-workspace")]
impl core::fmt::Debug for KemWorkspaceReserve {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KemWorkspaceReserve")
    }
}

#[cfg(feature = "reusable-kem-workspace")]
impl KemWorkspaceReserve {
    /// Number of scratch bytes in the preallocated workspace.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAPACITY
    }

    /// Reserve one workspace from the global allocator.
    ///
    /// # Errors
    /// Returns [`Error::KemWorkspaceUnavailable`] if allocation fails.
    pub fn try_new() -> Result<Self, Error> {
        Ok(Self(critical_section::Mutex::new(RefCell::new(Some(
            allocate()?,
        )))))
    }

    fn take(&self) -> Option<Box<AlignedStorage>> {
        critical_section::with(|cs| self.0.borrow_ref_mut(cs).take())
    }

    fn put(&self, storage: Box<AlignedStorage>) {
        drop(critical_section::with(|cs| {
            self.0.borrow_ref_mut(cs).replace(storage)
        }));
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) enum WorkspaceSource {
    #[default]
    Heap,
    #[cfg(feature = "reusable-kem-workspace")]
    Reserved(&'static KemWorkspaceReserve),
}

/// The C interface uses an opaque pointer to this exclusively borrowed value.
#[repr(C)]
pub(super) struct Workspace {
    storage: NonNull<AlignedStorage>,
    used: usize,
}

pub(super) struct WorkspaceLease {
    workspace: Workspace,
    source: WorkspaceSource,
}

#[cfg(test)]
std::thread_local!(static FAIL_NEXT_ALLOCATION: core::cell::Cell<Option<()>> = const { core::cell::Cell::new(None) });

#[cfg(test)]
pub(crate) fn fail_next_allocation() {
    FAIL_NEXT_ALLOCATION.set(Some(()));
}

impl WorkspaceLease {
    pub(super) fn try_new(source: WorkspaceSource) -> Result<Self, Error> {
        #[cfg(feature = "reusable-kem-workspace")]
        if let WorkspaceSource::Reserved(reserve) = source
            && let Some(storage) = reserve.take()
        {
            return Ok(Self::from_storage(storage, source));
        }
        let _ = source;
        Ok(Self::from_storage(allocate()?, WorkspaceSource::Heap))
    }

    fn from_storage(storage: Box<AlignedStorage>, source: WorkspaceSource) -> Self {
        Self {
            workspace: Workspace {
                storage: NonNull::from(Box::leak(storage)),
                used: 0,
            },
            source,
        }
    }
}

impl Deref for WorkspaceLease {
    type Target = Workspace;

    fn deref(&self) -> &Workspace {
        &self.workspace
    }
}

impl DerefMut for WorkspaceLease {
    fn deref_mut(&mut self) -> &mut Workspace {
        &mut self.workspace
    }
}

impl Drop for WorkspaceLease {
    fn drop(&mut self) {
        // SAFETY: from_storage transferred the Box here and the synchronous
        // native call has returned. Reconstruct the original owner once.
        let mut storage = unsafe { Box::from_raw(self.workspace.storage.as_ptr()) };
        storage.0.zeroize();
        match self.source {
            WorkspaceSource::Heap => drop(storage),
            #[cfg(feature = "reusable-kem-workspace")]
            WorkspaceSource::Reserved(reserve) => reserve.put(storage),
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
        let mut workspace = WorkspaceLease::try_new(WorkspaceSource::Heap).unwrap();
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

    #[cfg(feature = "reusable-kem-workspace")]
    #[test]
    #[allow(clippy::unwrap_used)]
    fn reserved_workspace_is_exclusive_and_scrubbed_on_error() {
        static RESERVE: std::sync::OnceLock<KemWorkspaceReserve> = std::sync::OnceLock::new();
        let reserve = RESERVE.get_or_init(|| KemWorkspaceReserve::try_new().unwrap());
        let source = WorkspaceSource::Reserved(reserve);
        let mut first = None;
        let result = (|| {
            let mut workspace = WorkspaceLease::try_new(source)?;
            let bytes = tailtec_mlkem_workspace_alloc(&mut workspace, CAPACITY, ALIGNMENT);
            assert!(!bytes.is_null());
            first = Some(bytes);
            assert!(reserve.take().is_none());
            fail_next_allocation();
            assert!(matches!(
                WorkspaceLease::try_new(source),
                Err(Error::KemWorkspaceUnavailable)
            ));
            let mut fallback = WorkspaceLease::try_new(source)?;
            let fallback_bytes = tailtec_mlkem_workspace_alloc(&mut fallback, CAPACITY, ALIGNMENT);
            assert!(!fallback_bytes.is_null());
            assert_ne!(bytes, fallback_bytes);
            // SAFETY: bytes points to the exclusive live allocation above.
            unsafe { bytes.cast::<u8>().write_bytes(0xa5, CAPACITY) };
            Err::<(), _>(Error::Internal)
        })();
        assert_eq!(result, Err(Error::Internal));

        fail_next_allocation();
        let mut reused = WorkspaceLease::try_new(source).unwrap();
        let bytes = tailtec_mlkem_workspace_alloc(&mut reused, CAPACITY, ALIGNMENT);
        assert_eq!(Some(bytes), first);
        // SAFETY: The entire initialized allocation is exclusively borrowed.
        let contents = unsafe { core::slice::from_raw_parts(bytes.cast::<u8>(), CAPACITY) };
        assert!(contents.iter().all(|&byte| byte == 0));
        // Reusing the reserve must leave the injected heap failure unconsumed.
        assert!(matches!(
            WorkspaceLease::try_new(WorkspaceSource::Heap),
            Err(Error::KemWorkspaceUnavailable)
        ));
    }
}
