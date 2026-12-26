use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use thiserror::Error;

use nix::unistd::geteuid;

const PRIVATE_DIR_MODE: u32 = 0o700;

#[derive(Debug, Error)]
pub enum PathsError {
    #[error("Keep state directory I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("Keep state directory must be a real UID-owned 0700 directory")]
    UnsafeStateDirectory,
    #[error("Keep state directory must be an absolute path")]
    RelativeStateDirectory,
}

/// Keep's persistent layout below one private state directory.
///
/// The base directory holds the private vault directory, value-free audit
/// log, and one-use operation records. Nothing here is ever exposed through
/// the model-facing socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepPaths {
    state_dir: PathBuf,
}

impl KeepPaths {
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, PathsError> {
        let state_dir = state_dir.into();
        if !state_dir.is_absolute() {
            return Err(PathsError::RelativeStateDirectory);
        }
        Ok(Self { state_dir })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn vault_root(&self) -> PathBuf {
        self.state_dir.join("vault")
    }

    pub fn operations_dir(&self) -> PathBuf {
        self.state_dir.join("operations")
    }

    pub fn payments_dir(&self) -> PathBuf {
        self.state_dir.join("payments")
    }

    pub fn audit_file(&self) -> PathBuf {
        self.state_dir.join("audit.log")
    }

    /// Creates or validates the base state directory. Existing paths must
    /// already be real UID-owned directories without group/other access.
    pub fn ensure_state_dir(&self) -> Result<(), PathsError> {
        match fs::symlink_metadata(&self.state_dir) {
            Ok(metadata) => validate_private_directory(&metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(PRIVATE_DIR_MODE)
                    .create(&self.state_dir)?;
                let metadata = fs::symlink_metadata(&self.state_dir)?;
                validate_private_directory(&metadata)?;
            }
            Err(error) => return Err(PathsError::Io(error)),
        }
        Ok(())
    }
}

pub(crate) fn validate_private_directory(metadata: &fs::Metadata) -> Result<(), PathsError> {
    if !metadata.file_type().is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != geteuid().as_raw()
    {
        return Err(PathsError::UnsafeStateDirectory);
    }
    Ok(())
}
