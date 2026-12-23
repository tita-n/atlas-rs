use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use atlas_core::config::{Config, ProviderKind};

fn temp_paths(root: &Path) -> atlas_core::paths::AtlasPaths {
    atlas_core::paths::AtlasPaths::resolve(&atlas_core::paths::XdgEnv {
        home: Some(root.join("home")),
        xdg_config_home: Some(root.join("config")),
        xdg_data_home: Some(root.join("data")),
        xdg_cache_home: Some(root.join("cache")),
        xdg_state_home: Some(root.join("state")),
        xdg_runtime_dir: Some(root.join("runtime")),
    })
    .expect("paths")
}

fn run_setup(root: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atlas"))
        .arg("setup")
        .args(args)
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atlas setup");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(stdin.as_bytes())
        .expect("write setup stdin");
    child.wait_with_output().expect("wait for setup")
}

fn config_path(root: &Path) -> PathBuf {
    temp_paths(root).config_file()
}

fn prepare_paths(root: &Path) {
    let paths = temp_paths(root);
    paths.ensure_private_dirs().expect("private dirs");
}

#[test]
fn setup_asks_only_for_api_key_and_saves_private_default_openai_config() {
    let root = tempfile::tempdir().expect("tempdir");
    prepare_paths(root.path());
    let output = run_setup(root.path(), &[], "sk-test-secret\n");
    assert!(
        output.status.success(),
        "setup failed: stderr={} stdout={}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("API key:"), "stderr: {stderr}");
    assert!(
        !stdout.contains("sk-test-secret"),
        "stdout leaked key: {stdout}"
    );
    assert!(
        !stderr.contains("sk-test-secret"),
        "stderr leaked key: {stderr}"
    );
    assert!(stdout.contains("provider: openai"), "stdout: {stdout}");

    let path = config_path(root.path());
    let mode = fs::metadata(&path)
        .expect("config metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let config = Config::load(&path).expect("load config");
    let provider = config.provider.expect("provider configured");
    assert_eq!(provider.kind, ProviderKind::Openai);
    assert_eq!(provider.api_key, "sk-test-secret");
    assert_eq!(provider.base_url, None);
}

#[test]
fn setup_accepts_provider_flag_custom_base_url_and_inferred_anthropic_key() {
    let root = tempfile::tempdir().expect("tempdir");
    prepare_paths(root.path());
    let output = run_setup(
        root.path(),
        &[
            "--provider",
            "anthropic",
            "--base-url",
            "http://127.0.0.1:8080/v1",
        ],
        "sk-ant-custom\n",
    );
    assert!(
        output.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = Config::load(&config_path(root.path())).expect("load config");
    let provider = config.provider.expect("provider");
    assert_eq!(provider.kind, ProviderKind::Anthropic);
    assert_eq!(provider.api_key, "sk-ant-custom");
    assert_eq!(
        provider.base_url.as_deref(),
        Some("http://127.0.0.1:8080/v1")
    );

    let inferred_root = tempfile::tempdir().expect("tempdir");
    prepare_paths(inferred_root.path());
    let inferred = run_setup(inferred_root.path(), &[], "sk-ant-inferred\n");
    assert!(
        inferred.status.success(),
        "inferred setup failed: {}",
        String::from_utf8_lossy(&inferred.stderr)
    );
    let inferred_config = Config::load(&config_path(inferred_root.path())).expect("load config");
    let inferred_provider = inferred_config.provider.expect("provider");
    assert_eq!(inferred_provider.kind, ProviderKind::Anthropic);
    assert_eq!(inferred_provider.api_key, "sk-ant-inferred");
}

#[test]
fn setup_allows_openai_custom_base_url_and_preserves_existing_config() {
    let root = tempfile::tempdir().expect("tempdir");
    prepare_paths(root.path());
    let path = config_path(root.path());
    fs::write(
        &path,
        "[logging]\nlevel = \"debug\"\n\n[protocol]\nmax_message_bytes = 8192\n",
    )
    .expect("existing config");

    let output = run_setup(
        root.path(),
        &["--base-url", "https://llm.example.test/v1"],
        "sk-openai-custom\n",
    );
    assert!(
        output.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = Config::load(&path).expect("load config");
    assert_eq!(config.logging.level, atlas_core::config::LogLevel::Debug);
    assert_eq!(config.protocol.max_message_bytes, 8192);
    let provider = config.provider.expect("provider");
    assert_eq!(provider.kind, ProviderKind::Openai);
    assert_eq!(provider.api_key, "sk-openai-custom");
    assert_eq!(
        provider.base_url.as_deref(),
        Some("https://llm.example.test/v1")
    );
}

#[test]
fn setup_rejects_empty_key_invalid_base_url_and_symlinked_config() {
    let root = tempfile::tempdir().expect("tempdir");
    prepare_paths(root.path());

    let empty = run_setup(root.path(), &[], "\n");
    assert!(!empty.status.success());
    assert!(
        String::from_utf8_lossy(&empty.stderr).contains("API key"),
        "stderr: {}",
        String::from_utf8_lossy(&empty.stderr)
    );
    assert!(!config_path(root.path()).exists());

    let bad_url = run_setup(
        root.path(),
        &["--base-url", "ftp://example.test/v1"],
        "sk-test\n",
    );
    assert!(!bad_url.status.success());
    let stderr = String::from_utf8_lossy(&bad_url.stderr);
    assert!(stderr.contains("base_url"), "stderr: {stderr}");
    assert!(!config_path(root.path()).exists());

    let target = root.path().join("target.toml");
    fs::write(&target, "untouched\n").expect("target");
    symlink(&target, config_path(root.path())).expect("symlink config");
    let linked = run_setup(root.path(), &[], "sk-test\n");
    assert!(!linked.status.success());
    assert!(
        String::from_utf8_lossy(&linked.stderr).contains("symlink"),
        "stderr: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert_eq!(
        fs::read_to_string(&target).expect("target contents"),
        "untouched\n"
    );
}
