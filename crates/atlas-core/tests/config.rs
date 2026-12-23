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
