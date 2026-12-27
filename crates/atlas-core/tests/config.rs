use std::fs;

use atlas_core::config::{Config, ConfigError, LogLevel, MAX_MESSAGE_BYTES, MIN_MESSAGE_BYTES};

#[test]
fn default_config_is_valid_and_round_trips_toml() {
    let config = Config::default();
    config.validate().expect("default config must validate");
    assert_eq!(config.logging.level, LogLevel::Info);
    assert_eq!(
        config.protocol.max_message_bytes,
        atlas_core::config::DEFAULT_MAX_MESSAGE_BYTES
    );

    let encoded = toml::to_string(&config).expect("config serializes");
    let decoded = Config::from_toml_str(&encoded).expect("rounded config parses");
    assert_eq!(decoded, config);
}

#[test]
fn parses_partial_config_and_keeps_defaults() {
    let config = Config::from_toml_str("[protocol]\nmax_message_bytes = 4096\n")
        .expect("partial config parses");
    assert_eq!(config.protocol.max_message_bytes, 4096);
    assert_eq!(config.logging.level, LogLevel::Info);
}

#[test]
fn parses_each_log_level_case_insensitively() {
    for (text, expected) in [
        ("trace", LogLevel::Trace),
        ("DEBUG", LogLevel::Debug),
        ("Info", LogLevel::Info),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
    ] {
        let config = Config::from_toml_str(&format!("[logging]\nlevel = \"{text}\"\n"))
            .expect("log level parses");
        assert_eq!(config.logging.level, expected);
    }
}

#[test]
fn rejects_unknown_fields() {
    let error = Config::from_toml_str("[protocol]\nmax_message_bytes = 4096\nsurprise = true\n")
        .expect_err("unknown field must fail");
    assert!(matches!(error, ConfigError::Parse { .. }));
    assert!(error.to_string().contains("surprise"));
}

#[test]
fn rejects_unknown_log_level() {
    let error = Config::from_toml_str("[logging]\nlevel = \"loud\"\n")
        .expect_err("unknown level must fail");
    assert!(matches!(error, ConfigError::Parse { .. }));
}

#[test]
fn rejects_message_limits_outside_safe_range() {
    let too_small = Config::from_toml_str(&format!(
        "[protocol]\nmax_message_bytes = {}\n",
        MIN_MESSAGE_BYTES - 1
    ))
    .expect_err("too-small limit must fail");
    assert!(matches!(too_small, ConfigError::Invalid { .. }));
    assert!(too_small.to_string().contains("max_message_bytes"));

    let too_large = Config::from_toml_str(&format!(
        "[protocol]\nmax_message_bytes = {}\n",
        MAX_MESSAGE_BYTES + 1
    ))
    .expect_err("too-large limit must fail");
    assert!(matches!(too_large, ConfigError::Invalid { .. }));
}

#[test]
fn rejects_malformed_toml() {
    let error = Config::from_toml_str("[protocol\nmax_message_bytes = 1\n")
        .expect_err("malformed toml must fail");
    assert!(matches!(error, ConfigError::Parse { .. }));
}

#[test]
fn missing_file_loads_defaults_but_existing_file_is_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing.toml");
    assert_eq!(
        Config::load(&missing).expect("missing uses defaults"),
        Config::default()
    );

    let present = dir.path().join("config.toml");
    fs::write(&present, "[protocol]\nmax_message_bytes = 8192\n").expect("write config");
    let loaded = Config::load(&present).expect("existing config loads");
    assert_eq!(loaded.protocol.max_message_bytes, 8192);
}

#[test]
fn unreadable_configuration_path_is_an_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let error = Config::load(dir.path()).expect_err("directory path cannot be read as a file");
    assert!(matches!(error, ConfigError::Read { .. }));
}

#[test]
fn provider_config_round_trips_with_optional_base_url() {
    let config = Config::from_toml_str(
        "[provider]\nkind = \"anthropic\"\napi_key = \"sk-ant-test\"\nbase_url = \"https://example.test/v1\"\n",
    )
    .expect("provider config parses");
    let provider = config.provider.as_ref().expect("provider section");
    assert_eq!(provider.kind.as_str(), "anthropic");
    assert_eq!(provider.api_key, "sk-ant-test");
    assert_eq!(
        provider.base_url.as_deref(),
        Some("https://example.test/v1")
    );

    let encoded = toml::to_string_pretty(&config).expect("config serializes");
    let decoded = Config::from_toml_str(&encoded).expect("config round trips");
    assert_eq!(decoded, config);

    let no_base = Config::from_toml_str("[provider]\nkind = \"openai\"\napi_key = \"sk-test\"\n")
        .expect("provider without base url parses");
    assert_eq!(no_base.provider.expect("provider").base_url, None);

    let default_encoded = toml::to_string_pretty(&Config::default()).expect("defaults serialize");
    assert!(
        !default_encoded.contains("[provider]"),
        "unconfigured provider should be omitted: {default_encoded}"
    );
}

#[test]
fn provider_credentials_are_redacted_from_debug_but_remain_persistable() {
    let secret = "atlas-config-canary-secret-123";
    let config = Config::from_toml_str(&format!(
        "[provider]\nkind = \"openai\"\napi_key = \"{secret}\"\n"
    ))
    .expect("provider config parses");

    let debug = format!("{config:?}");
    assert!(
        !debug.contains(secret),
        "config Debug leaked provider credential: {debug}"
    );
    let serialized = toml::to_string(&config).expect("credential config persists");
    assert!(
        serialized.contains(secret),
        "provider credential must remain persistable in private config"
    );
}

#[test]
fn rejects_invalid_provider_configuration() {
    for (input, needle) in [
        (
            "[provider]\nkind = \"openai\"\napi_key = \"   \"\n",
            "api_key",
        ),
        (
            "[provider]\nkind = \"openai\"\napi_key = \"sk-test\"\nbase_url = \"ftp://example.test/v1\"\n",
            "base_url",
        ),
        (
            "[provider]\nkind = \"openai\"\napi_key = \"sk-test\"\nbase_url = \"https://example.test/v1?x=1\"\n",
            "base_url",
        ),
        (
            "[provider]\nkind = \"openai\"\napi_key = \"line\\nbreak\"\n",
            "api_key",
        ),
        (
            "[provider]\nkind = \"bogus\"\napi_key = \"sk-test\"\n",
            "kind",
        ),
    ] {
        let error = Config::from_toml_str(input).expect_err("invalid provider config must fail");
        assert!(
            error.to_string().to_lowercase().contains(needle),
            "error for {input:?} should mention {needle}: {error}"
        );
    }
}

#[test]
fn saves_config_privately_and_rejects_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.toml");
    let mut config = Config::from_toml_str("[logging]\nlevel = \"debug\"\n").expect("config");
    config.provider = Some(atlas_core::config::ProviderConfig {
        kind: atlas_core::config::ProviderKind::Openai,
        api_key: "sk-saved".to_owned(),
        base_url: Some("https://example.test/v1".to_owned()),
        model: None,
        fallback: None,
    });
    config.save(&path).expect("save config");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "config with API key must be private");
    let loaded = Config::load(&path).expect("load saved config");
    assert_eq!(loaded, config);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("loosen");
    config.save(&path).expect("resave config");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "existing loose config must be tightened");

    let target = dir.path().join("target.toml");
    fs::write(&target, "[logging]\nlevel = \"warn\"\n").expect("target");
    let link = dir.path().join("linked.toml");
    symlink(&target, &link).expect("symlink");
    let error = config
        .save(&link)
        .expect_err("symlink config must be refused");
    assert!(
        error.to_string().contains("symlink"),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read_to_string(&target).expect("target contents"),
        "[logging]\nlevel = \"warn\"\n"
    );
}
