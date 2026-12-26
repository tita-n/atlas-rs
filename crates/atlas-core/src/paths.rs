//! XDG paths and private permissions for Atlas-owned files.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::APP_NAME;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdgEnv {
    pub home: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub xdg_cache_home: Option<PathBuf>,
    pub xdg_state_home: Option<PathBuf>,
    pub xdg_runtime_dir: Option<PathBuf>,
}

impl XdgEnv {
    pub fn from_env() -> Self {
        fn non_empty(name: &str) -> Option<PathBuf> {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        }

        Self {
            home: non_empty("HOME"),
            xdg_config_home: non_empty("XDG_CONFIG_HOME"),
            xdg_data_home: non_empty("XDG_DATA_HOME"),
            xdg_cache_home: non_empty("XDG_CACHE_HOME"),
            xdg_state_home: non_empty("XDG_STATE_HOME"),
            xdg_runtime_dir: non_empty("XDG_RUNTIME_DIR"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtlasPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl AtlasPaths {
    pub fn from_env() -> Result<Self, PathError> {
        Self::resolve(&XdgEnv::from_env())
    }

    pub fn resolve(env: &XdgEnv) -> Result<Self, PathError> {
        let config_dir = base_dir(
            "XDG_CONFIG_HOME",
            env.xdg_config_home.as_deref(),
            env.home.as_deref(),
            ".config",
        )?;
        let data_dir = base_dir(
            "XDG_DATA_HOME",
            env.xdg_data_home.as_deref(),
            env.home.as_deref(),
            ".local/share",
        )?;
        let cache_dir = base_dir(
            "XDG_CACHE_HOME",
            env.xdg_cache_home.as_deref(),
            env.home.as_deref(),
            ".cache",
        )?;
        let state_dir = base_dir(
            "XDG_STATE_HOME",
            env.xdg_state_home.as_deref(),
            env.home.as_deref(),
            ".local/state",
        )?;
        let runtime = env
            .xdg_runtime_dir
            .as_deref()
            .ok_or(PathError::MissingRuntimeDir)?;
        ensure_absolute("XDG_RUNTIME_DIR", runtime)?;

        Ok(Self {
            config_dir,
            data_dir,
            cache_dir,
            state_dir,
            runtime_dir: runtime.join(APP_NAME),
        })
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn database_file(&self) -> PathBuf {
        self.data_dir.join("atlas.db")
    }

    pub fn model_catalog_file(&self) -> PathBuf {
        self.cache_dir.join("models.dev.json")
    }

    pub fn autonomy_file(&self) -> PathBuf {
        self.state_dir.join("autonomy.json")
    }

    pub fn personality_file(&self) -> PathBuf {
        self.config_dir.join("personality.md")
    }

    pub fn autonomy_evidence_file(&self) -> PathBuf {
        self.state_dir.join("autonomy.sha256")
    }

    pub fn socket_file(&self) -> PathBuf {
        self.runtime_dir.join("daemon.sock")
    }

    /// Create all Atlas directories with mode 0700 and reject symlinks.
    pub fn ensure_private_dirs(&self) -> Result<(), PathError> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.cache_dir,
            &self.state_dir,
            &self.runtime_dir,
        ] {
            ensure_private_dir(dir)?;
        }
        Ok(())
    }
}

fn base_dir(
    name: &'static str,
    explicit: Option<&Path>,
    home: Option<&Path>,
    home_suffix: &str,
) -> Result<PathBuf, PathError> {
    if let Some(path) = explicit {
        ensure_absolute(name, path)?;
        return Ok(path.join(APP_NAME));
    }
    let home = home.ok_or(PathError::MissingHome { need: name })?;
    ensure_absolute("HOME", home)?;
    Ok(home.join(home_suffix).join(APP_NAME))
}

fn ensure_absolute(name: &'static str, path: &Path) -> Result<(), PathError> {
    if !path.is_absolute() {
        return Err(PathError::RelativeBase {
            name,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => check_directory(path, &metadata)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|source| PathError::CreateDir {
                path: path.to_path_buf(),
                source,
            })?;
            let metadata =
                fs::symlink_metadata(path).map_err(|source| PathError::ReadMetadata {
                    path: path.to_path_buf(),
                    source,
                })?;
            check_directory(path, &metadata)?;
        }
        Err(source) => {
            return Err(PathError::ReadMetadata {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
        PathError::SetPermissions {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn check_directory(path: &Path, metadata: &fs::Metadata) -> Result<(), PathError> {
    if metadata.file_type().is_symlink() {
        return Err(PathError::UnsafePath {
            path: path.to_path_buf(),
            reason: "refusing symlinked Atlas directory",
        });
    }
    if !metadata.is_dir() {
        return Err(PathError::UnsafePath {
            path: path.to_path_buf(),
            reason: "Atlas path is not a directory",
        });
    }
    Ok(())
}

/// Create or tighten a private file to mode 0600, rejecting symlinks.
pub fn ensure_private_file(path: &Path) -> Result<(), PathError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => check_private_file(path, &metadata)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata =
                        fs::symlink_metadata(path).map_err(|source| PathError::ReadMetadata {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    check_private_file(path, &metadata)?;
                }
                Err(source) => {
                    return Err(PathError::OpenFile {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            }
            let metadata =
                fs::symlink_metadata(path).map_err(|source| PathError::ReadMetadata {
                    path: path.to_path_buf(),
                    source,
                })?;
            check_private_file(path, &metadata)?;
        }
        Err(source) => {
            return Err(PathError::ReadMetadata {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        PathError::SetPermissions {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn check_private_file(path: &Path, metadata: &fs::Metadata) -> Result<(), PathError> {
    if metadata.file_type().is_symlink() {
        return Err(PathError::UnsafePath {
            path: path.to_path_buf(),
            reason: "refusing symlinked Atlas file",
        });
    }
    if !metadata.is_file() {
        return Err(PathError::UnsafePath {
            path: path.to_path_buf(),
            reason: "Atlas path is not a regular file",
        });
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("XDG_RUNTIME_DIR is required to locate the Atlas socket")]
    MissingRuntimeDir,
    #[error("HOME is required because {need} is not set")]
    MissingHome { need: &'static str },
    #[error("{name} must be an absolute path, got {path:?}")]
    RelativeBase { name: &'static str, path: PathBuf },
    #[error("unsafe Atlas path {path:?}: {reason}")]
    UnsafePath { path: PathBuf, reason: &'static str },
    #[error("failed to create directory {path:?}: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to inspect {path:?}: {source}")]
    ReadMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to create file {path:?}: {source}")]
    OpenFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to set permissions on {path:?}: {source}")]
    SetPermissions {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}
