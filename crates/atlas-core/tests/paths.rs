use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

use atlas_core::paths::{ensure_private_file, AtlasPaths, PathError, XdgEnv};

fn mode(path: &std::path::Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

fn private_env(root: &std::path::Path) -> XdgEnv {
    XdgEnv {
        home: Some(root.join("home")),
        xdg_config_home: Some(root.join("config")),
        xdg_data_home: Some(root.join("data")),
        xdg_cache_home: Some(root.join("cache")),
        xdg_state_home: Some(root.join("state")),
        xdg_runtime_dir: Some(root.join("runtime")),
    }
}

#[test]
fn resolves_defaults_under_home_and_runtime() {
    let env = XdgEnv {
        home: Some(PathBuf::from("/home/alice")),
        xdg_config_home: None,
        xdg_data_home: None,
        xdg_cache_home: None,
        xdg_state_home: None,
        xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
    };
    let paths = AtlasPaths::resolve(&env).expect("defaults resolve");
    assert_eq!(paths.config_dir, PathBuf::from("/home/alice/.config/atlas"));
    assert_eq!(
        paths.data_dir,
        PathBuf::from("/home/alice/.local/share/atlas")
    );
    assert_eq!(paths.cache_dir, PathBuf::from("/home/alice/.cache/atlas"));
    assert_eq!(
        paths.state_dir,
        PathBuf::from("/home/alice/.local/state/atlas")
    );
    assert_eq!(paths.runtime_dir, PathBuf::from("/run/user/1000/atlas"));
    assert_eq!(paths.config_file(), paths.config_dir.join("config.toml"));
    assert_eq!(paths.database_file(), paths.data_dir.join("atlas.db"));
    assert_eq!(
        paths.model_catalog_file(),
        paths.cache_dir.join("models.dev.json")
    );
    assert_eq!(
        paths.personality_file(),
        paths.config_dir.join("personality.md")
    );
    assert_eq!(paths.socket_file(), paths.runtime_dir.join("daemon.sock"));
}

#[test]
fn honors_explicit_xdg_bases() {
    let env = XdgEnv {
        home: Some(PathBuf::from("/home/alice")),
        xdg_config_home: Some(PathBuf::from("/tmp/cfg")),
        xdg_data_home: Some(PathBuf::from("/tmp/dat")),
        xdg_cache_home: Some(PathBuf::from("/tmp/cache")),
        xdg_state_home: Some(PathBuf::from("/tmp/st")),
        xdg_runtime_dir: Some(PathBuf::from("/tmp/run")),
    };
    let paths = AtlasPaths::resolve(&env).expect("explicit bases resolve");
    assert_eq!(paths.config_dir, PathBuf::from("/tmp/cfg/atlas"));
    assert_eq!(paths.data_dir, PathBuf::from("/tmp/dat/atlas"));
    assert_eq!(paths.cache_dir, PathBuf::from("/tmp/cache/atlas"));
    assert_eq!(paths.state_dir, PathBuf::from("/tmp/st/atlas"));
    assert_eq!(paths.runtime_dir, PathBuf::from("/tmp/run/atlas"));
}

#[test]
fn requires_runtime_dir_and_home_when_needed() {
    let no_runtime = XdgEnv {
        xdg_runtime_dir: None,
        ..private_env(std::path::Path::new("/tmp/example"))
    };
    assert!(matches!(
        AtlasPaths::resolve(&no_runtime),
        Err(PathError::MissingRuntimeDir)
    ));

    let no_home = XdgEnv {
        home: None,
        xdg_config_home: None,
        xdg_data_home: Some(PathBuf::from("/tmp/data")),
        xdg_cache_home: Some(PathBuf::from("/tmp/cache")),
        xdg_state_home: Some(PathBuf::from("/tmp/state")),
        xdg_runtime_dir: Some(PathBuf::from("/tmp/runtime")),
    };
    assert!(matches!(
        AtlasPaths::resolve(&no_home),
        Err(PathError::MissingHome { .. })
    ));
}

#[test]
fn rejects_relative_xdg_bases() {
    let mut env = private_env(std::path::Path::new("/tmp/example"));
    env.xdg_data_home = Some(PathBuf::from("relative/data"));
    assert!(matches!(
        AtlasPaths::resolve(&env),
        Err(PathError::RelativeBase {
            name: "XDG_DATA_HOME",
            ..
        })
    ));

    env = private_env(std::path::Path::new("/tmp/example"));
    env.xdg_runtime_dir = Some(PathBuf::from("relative/run"));
    assert!(matches!(
        AtlasPaths::resolve(&env),
        Err(PathError::RelativeBase {
            name: "XDG_RUNTIME_DIR",
            ..
        })
    ));
}

#[test]
fn creates_private_directories_and_tightens_existing_modes() {
    let root = tempfile::tempdir().expect("tempdir");
    let env = private_env(root.path());
    let paths = AtlasPaths::resolve(&env).expect("paths");

    fs::create_dir_all(&paths.data_dir).expect("pre-create data dir");
    fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o755)).expect("loosen mode");

    paths
        .ensure_private_dirs()
        .expect("directories exist privately");

    for dir in [
        &paths.config_dir,
        &paths.data_dir,
        &paths.cache_dir,
        &paths.state_dir,
        &paths.runtime_dir,
    ] {
        assert!(dir.is_dir(), "{dir:?} must be a directory");
        assert_eq!(mode(dir), 0o700, "{dir:?} must be 0700");
    }
}

#[test]
fn refuses_symlinked_or_non_directory_atlas_paths() {
    let root = tempfile::tempdir().expect("tempdir");
    let env = private_env(root.path());
    let paths = AtlasPaths::resolve(&env).expect("paths");
    fs::create_dir_all(root.path().join("real")).expect("real dir");
    if let Some(parent) = paths.config_dir.parent() {
        fs::create_dir_all(parent).expect("config parent");
    }
    symlink(root.path().join("real"), &paths.config_dir).expect("symlink");

    let error = paths
        .ensure_private_dirs()
        .expect_err("symlink must be rejected");
    assert!(matches!(error, PathError::UnsafePath { .. }));

    let root = tempfile::tempdir().expect("tempdir");
    let env = private_env(root.path());
    let paths = AtlasPaths::resolve(&env).expect("paths");
    if let Some(parent) = paths.data_dir.parent() {
        fs::create_dir_all(parent).expect("data parent");
    }
    fs::write(&paths.data_dir, b"not a dir").expect("file");
    let error = paths
        .ensure_private_dirs()
        .expect_err("file must be rejected");
    assert!(matches!(error, PathError::UnsafePath { .. }));
}

#[test]
fn private_file_creation_uses_0600_and_rejects_symlinks() {
    let root = tempfile::tempdir().expect("tempdir");
    let db = root.path().join("atlas.db");
    ensure_private_file(&db).expect("create private file");
    assert_eq!(mode(&db), 0o600);

    fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).expect("loosen mode");
    ensure_private_file(&db).expect("tighten private file");
    assert_eq!(mode(&db), 0o600);

    let target = root.path().join("target");
    fs::write(&target, b"x").expect("target file");
    let link = root.path().join("link.db");
    symlink(&target, &link).expect("symlink");
    let error = ensure_private_file(&link).expect_err("symlink must be rejected");
    assert!(matches!(error, PathError::UnsafePath { .. }));
}
