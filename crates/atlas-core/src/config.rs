//! Validated Atlas configuration loaded from TOML.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::paths::ensure_private_file;

pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const MIN_MESSAGE_BYTES: usize = 256;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Config {
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub protocol: ProtocolConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderConfig>,
    #[serde(default, skip_serializing_if = "VoiceServiceConfig::is_disabled")]
    pub voice: VoiceServiceConfig,
}

/// Configuration for the daemon's live voice worker (microphone and speakers).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceServiceConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_audio_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mic_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaker_target: Option<String>,
}

impl VoiceServiceConfig {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
            && self.models_dir.is_none()
            && self.profile_path.is_none()
            && self.raw_audio_dir.is_none()
            && self.mic_target.is_none()
            && self.speaker_target.is_none()
    }
}

impl Config {
    /// Parse TOML and validate the resulting configuration.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(input).map_err(|source| ConfigError::Parse { source })?;
        config.validate()?;
        Ok(config)
    }

    /// Load configuration from `path`. A missing file means defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(ConfigError::UnsafePath {
                    path: path.to_path_buf(),
                    message: "refusing symlinked Atlas config file".to_owned(),
                });
            }
            Ok(_) => {}
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
        let input = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&input)
    }

    /// Validate and write configuration with private file permissions.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let encoded =
            toml::to_string_pretty(self).map_err(|source| ConfigError::Serialize { source })?;
        ensure_private_file(path).map_err(|error| ConfigError::UnsafePath {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
        fs::write(path, encoded).map_err(|source| ConfigError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Check semantic constraints that serde alone cannot express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let limit = self.protocol.max_message_bytes;
        if !(MIN_MESSAGE_BYTES..=MAX_MESSAGE_BYTES).contains(&limit) {
            return Err(ConfigError::Invalid {
                message: format!(
                    "protocol.max_message_bytes must be between {MIN_MESSAGE_BYTES} and {MAX_MESSAGE_BYTES}, got {limit}"
                ),
            });
        }
        if let Some(provider) = &self.provider {
            provider.validate()?;
        }
        if let Some(target) = &self.voice.mic_target {
            validate_voice_target(target, "voice.mic_target")?;
        }
        if let Some(target) = &self.voice.speaker_target {
            validate_voice_target(target, "voice.speaker_target")?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        struct RawConfig {
            logging: LoggingConfig,
            protocol: ProtocolConfig,
            provider: Option<ProviderConfig>,
            voice: VoiceServiceConfig,
        }

        let raw = RawConfig::deserialize(deserializer)?;
        Ok(Self {
            logging: raw.logging,
            protocol: raw.protocol,
            provider: raw.provider,
            voice: raw.voice,
        })
    }
}

fn validate_voice_target(target: &str, field: &str) -> Result<(), ConfigError> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|ch| ch.is_control()) {
        return Err(ConfigError::Invalid {
            message: format!("{field} must be a short non-empty device target"),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: LogLevel,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtocolConfig {
    pub max_message_bytes: usize,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

/// Supported model provider wire protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Openai,
    Anthropic,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Optional fallback endpoint tried after eligible network/transient errors.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackProviderConfig {
    pub kind: ProviderKind,
    pub api_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl fmt::Debug for FallbackProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FallbackProviderConfig")
            .field("kind", &self.kind)
            .field("api_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .finish()
    }
}

impl FallbackProviderConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        validate_endpoint(
            self.kind,
            &self.api_key,
            self.base_url.as_deref(),
            self.model.as_deref(),
            "provider.fallback",
        )
    }
}

/// Configured model provider credentials and optional custom endpoint.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub api_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<FallbackProviderConfig>,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("api_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("fallback", &self.fallback)
            .finish()
    }
}

impl ProviderConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        validate_endpoint(
            self.kind,
            &self.api_key,
            self.base_url.as_deref(),
            self.model.as_deref(),
            "provider",
        )?;
        if let Some(fallback) = &self.fallback {
            fallback.validate()?;
        }
        Ok(())
    }
}

fn validate_endpoint(
    _kind: ProviderKind,
    api_key: &str,
    base_url: Option<&str>,
    model: Option<&str>,
    prefix: &str,
) -> Result<(), ConfigError> {
    if api_key.trim().is_empty() {
        return Err(ConfigError::Invalid {
            message: format!("{prefix}.api_key must not be empty"),
        });
    }
    if api_key.chars().any(char::is_control) {
        return Err(ConfigError::Invalid {
            message: format!("{prefix}.api_key must not contain control characters"),
        });
    }
    if let Some(base_url) = base_url {
        validate_base_url(base_url).map_err(|reason| ConfigError::Invalid {
            message: format!("{prefix}.base_url {reason}"),
        })?;
    }
    if let Some(model) = model {
        if model.trim().is_empty() {
            return Err(ConfigError::Invalid {
                message: format!("{prefix}.model must not be empty"),
            });
        }
        if model.chars().any(char::is_control) {
            return Err(ConfigError::Invalid {
                message: format!("{prefix}.model must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_base_url(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw).map_err(|error| format!("is not a valid URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("scheme must be http or https".to_owned());
    }
    if parsed.host_str().is_none() {
        return Err("must include a host".to_owned());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("must not include a query or fragment".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub fn as_tracing_level(self) -> tracing::Level {
        match self {
            Self::Trace => tracing::Level::TRACE,
            Self::Debug => tracing::Level::DEBUG,
            Self::Info => tracing::Level::INFO,
            Self::Warn => tracing::Level::WARN,
            Self::Error => tracing::Level::ERROR,
        }
    }
}

impl FromStr for LogLevel {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "unknown log level {other:?}; expected trace, debug, info, warn, or error"
            )),
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LogLevel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file: {source}")]
    Parse {
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid configuration: {message}")]
    Invalid { message: String },
    #[error("unsafe configuration path {path:?}: {message}")]
    UnsafePath { path: PathBuf, message: String },
    #[error("failed to serialize configuration: {source}")]
    Serialize {
        #[source]
        source: toml::ser::Error,
    },
    #[error("failed to write config file {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
