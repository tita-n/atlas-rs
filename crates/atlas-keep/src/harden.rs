use nix::sys::mman::{mlockall, MlockAllFlags};
use nix::sys::resource::{setrlimit, Resource};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HardenError {
    #[error("failed to disable core dumps: {0}")]
    CoreDumpLimit(nix::errno::Errno),
    #[error("failed to lock process memory: {0}")]
    MemoryLock(nix::errno::Errno),
}

/// Sets both core-file limits to zero so a crash cannot write secret memory to
/// disk. The service unit also sets `LimitCORE=0` as a second layer.
pub fn disable_core_dumps() -> Result<(), HardenError> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(HardenError::CoreDumpLimit)
}

/// Locks current and future process pages in memory with `mlockall(2)` so the
/// kernel cannot swap secret memory. The service unit raises `LimitMEMLOCK`
/// for the dedicated Keep account.
pub fn lock_process_memory() -> Result<(), HardenError> {
    mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE)
        .map_err(HardenError::MemoryLock)
}

pub fn harden_process() -> Result<(), HardenError> {
    disable_core_dumps()?;
    lock_process_memory()
}
