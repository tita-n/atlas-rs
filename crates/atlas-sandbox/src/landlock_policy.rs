use std::fs;
use std::path::{Path, PathBuf};

use landlock::{
    path_beneath_rules, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, ABI,
};

use crate::{validate_workspace, SandboxError};

/// Validated writable filesystem roots for a Landlock domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPolicy {
    writable_roots: Vec<PathBuf>,
}

impl LandlockPolicy {
    /// Builds a policy for the validated workspace plus private `/tmp` and `/dev`.
    pub fn for_workspace(workspace: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let workspace = validate_workspace(workspace.as_ref())?;
        Self::new([workspace, PathBuf::from("/tmp"), PathBuf::from("/dev")])
    }

    /// Validates explicit writable roots.
    ///
    /// Every root must be absolute, exist, resolve without symlink escape, be a
    /// regular file or directory, and not expose `/`, `/proc`, or `/sys`.
    pub fn new<I, P>(writable_roots: I) -> Result<Self, SandboxError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut roots = Vec::new();
        for path in writable_roots {
            let canonical = validate_writable_root(path.as_ref())?;
            if !roots.contains(&canonical) {
                roots.push(canonical);
            }
        }
        Ok(Self {
            writable_roots: roots,
        })
    }

    /// Canonical writable roots allowed by this policy.
    pub fn writable_roots(&self) -> &[PathBuf] {
        &self.writable_roots
    }

    /// Applies the Landlock ruleset to the calling thread and fails closed if
    /// the kernel does not enforce it.
    pub fn apply(&self) -> Result<(), SandboxError> {
        let abi = ABI::V5;
        let access_rw = AccessFs::from_all(abi);
        let access_ro = AccessFs::from_read(abi);

        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(access_rw)
            .map_err(landlock_error)?
            .create()
            .map_err(landlock_error)?
            .add_rules(path_beneath_rules(["/"], access_ro))
            .map_err(landlock_error)?
            .add_rules(path_beneath_rules(self.writable_roots.iter(), access_rw))
            .map_err(landlock_error)?
            .no_new_privs(true);

        let status = ruleset.restrict_self().map_err(landlock_error)?;
        // Fail closed unless every requested access right is enforced; a
        // partially enforced ruleset could silently allow writes (for
        // example truncation or device ioctls) outside the workspace.
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(SandboxError::LandlockUnavailable {
                reason: format!(
                    "the running kernel did not fully enforce the Landlock ruleset ({:?})",
                    status.ruleset
                ),
            });
        }
        if !status.no_new_privs {
            return Err(SandboxError::LandlockUnavailable {
                reason: "no_new_privs was not enforced with the Landlock ruleset".to_owned(),
            });
        }
        Ok(())
    }
}

fn validate_writable_root(path: &Path) -> Result<PathBuf, SandboxError> {
    if !path.is_absolute() {
        return Err(invalid_landlock(path, "path must be absolute"));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|error| invalid_landlock(path, format!("cannot resolve: {error}")))?;
    let metadata = fs::metadata(&canonical)
        .map_err(|error| invalid_landlock(path, format!("cannot inspect: {error}")))?;
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(invalid_landlock(
            path,
            "path must be a regular file or directory",
        ));
    }
    if canonical == Path::new("/")
        || canonical.starts_with("/proc")
        || canonical.starts_with("/sys")
    {
        return Err(invalid_landlock(
            path,
            "path must not be root, /proc, or /sys",
        ));
    }
    Ok(canonical)
}

fn invalid_landlock(path: &Path, reason: impl Into<String>) -> SandboxError {
    SandboxError::InvalidLandlockPath {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn landlock_error(error: impl std::fmt::Display) -> SandboxError {
    SandboxError::LandlockUnavailable {
        reason: error.to_string(),
    }
}
