//! Access to the shared index that survives a panic in a lock holder.
//!
//! A thread that panics while it holds the write lock poisons it. The poison
//! says nothing about the tree on disk and everything about the cached state a
//! half-done update may have left behind. Recovery drops that state, rebuilds
//! the index from disk, and clears the flag in the same step, so exactly one
//! access pays and the rest see a healthy lock. A rebuild that fails reports
//! its error and leaves the flag set, so the next access tries again rather
//! than serving the partial state.

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::workspace_index::rebuild;
use super::{IndexError, WorkspaceIndex};

/// Write access to the shared index, rebuilt from disk first if the lock is
/// poisoned.
pub fn write_index(
    index: &RwLock<WorkspaceIndex>,
) -> Result<RwLockWriteGuard<'_, WorkspaceIndex>, IndexError> {
    match index.write() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            rebuild(&mut guard)?;
            index.clear_poison();
            Ok(guard)
        }
    }
}

/// Read access to the shared index, recovered through [`write_index`] first if
/// the lock is poisoned.
pub fn read_index(
    index: &RwLock<WorkspaceIndex>,
) -> Result<RwLockReadGuard<'_, WorkspaceIndex>, IndexError> {
    match index.read() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            // The poisoned read guard still holds the lock; release it before
            // asking for write access, or the request waits on itself.
            drop(poisoned);
            write_index(index).map(RwLockWriteGuard::downgrade)
        }
    }
}
