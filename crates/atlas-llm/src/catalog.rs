//! models.dev catalog client with a private on-disk cache.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atlas_core::paths::ensure_private_file;
use serde::{Deserialize, Serialize};

pub const MODELS_DEV_URL: &str = "https://models.dev/api.json";
pub const CATALOG_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const CATALOG_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by the model catalog client.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("invalid model catalog URL: {0}")]
    InvalidUrl(String),
    #[error("HTTP request for model catalog failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("model catalog source returned HTTP {status}: {message}")]
    Api { status: u16, message: String },
    #[error("invalid model catalog: {0}")]
    Invalid(String),
    #[error("model catalog cache error: {0}")]
    Cache(String),
    #[error("model catalog I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Model pricing in USD per million tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelCost {
    pub input_per_million: f64,
    pub output_per_million: f64,
    pub cache_read_per_million: Option<f64>,
    pub cache_write_per_million: Option<f64>,
}

/// One model entry from models.dev.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogModel {
    pub id: String,
    pub name: String,
    pub context_window: Option<u64>,
    pub max_output_tokens: Option<u64>,
    pub cost: Option<ModelCost>,
    pub reasoning: bool,
    pub tool_call: bool,
}

/// One provider entry from models.dev.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogProvider {
    pub id: String,
    pub name: String,
    pub api_base: Option<String>,
    pub env: Vec<String>,
    pub doc: Option<String>,
    pub models: BTreeMap<String, CatalogModel>,
}

/// Parsed models.dev catalog of providers, context limits, and prices.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ModelCatalog {
    pub providers: BTreeMap<String, CatalogProvider>,
}

impl ModelCatalog {
    pub fn from_json(raw: &str) -> Result<Self, CatalogError> {
        let raw_providers: BTreeMap<String, RawProvider> =
            serde_json::from_str(raw).map_err(|error| CatalogError::Invalid(error.to_string()))?;
        let mut providers = BTreeMap::new();
        for (provider_key, raw_provider) in raw_providers {
            let id = if raw_provider.id.is_empty() {
                provider_key.clone()
            } else {
                raw_provider.id
            };
            let name = if raw_provider.name.is_empty() {
                id.clone()
            } else {
                raw_provider.name
            };
            let mut models = BTreeMap::new();
            for (model_key, raw_model) in raw_provider.models {
                let model_id = if raw_model.id.is_empty() {
                    model_key.clone()
                } else {
                    raw_model.id
                };
                let model_name = if raw_model.name.is_empty() {
                    model_id.clone()
                } else {
                    raw_model.name
                };
                let cost = raw_model
                    .cost
                    .and_then(|cost| match (cost.input, cost.output) {
                        (Some(input_per_million), Some(output_per_million)) => Some(ModelCost {
                            input_per_million,
                            output_per_million,
                            cache_read_per_million: cost.cache_read,
                            cache_write_per_million: cost.cache_write,
                        }),
                        _ => None,
                    });
                models.insert(
                    model_key,
                    CatalogModel {
                        id: model_id,
                        name: model_name,
                        context_window: raw_model.limit.as_ref().and_then(|limit| limit.context),
                        max_output_tokens: raw_model.limit.as_ref().and_then(|limit| limit.output),
                        cost,
                        reasoning: raw_model.reasoning,
                        tool_call: raw_model.tool_call,
                    },
                );
            }
            providers.insert(
                provider_key,
                CatalogProvider {
                    id,
                    name,
                    api_base: raw_provider.api,
                    env: raw_provider.env,
                    doc: raw_provider.doc,
                    models,
                },
            );
        }
        Ok(Self { providers })
    }

    pub fn provider(&self, provider_id: &str) -> Option<&CatalogProvider> {
        self.providers.get(provider_id)
    }

    pub fn model(&self, provider_id: &str, model_id: &str) -> Option<&CatalogModel> {
        self.providers
            .get(provider_id)
            .and_then(|provider| provider.models.get(model_id))
    }
}

#[derive(Debug, Deserialize)]
struct RawProvider {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    api: Option<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    doc: Option<String>,
    #[serde(default)]
    models: BTreeMap<String, RawModel>,
}

#[derive(Debug, Deserialize)]
struct RawModel {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    limit: Option<RawLimit>,
    #[serde(default)]
    cost: Option<RawCost>,
    #[serde(default)]
    reasoning: bool,
    #[serde(default)]
    tool_call: bool,
}

#[derive(Debug, Deserialize)]
struct RawLimit {
    #[serde(default)]
    context: Option<u64>,
    #[serde(default)]
    output: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawCost {
    #[serde(default)]
    input: Option<f64>,
    #[serde(default)]
    output: Option<f64>,
    #[serde(default)]
    cache_read: Option<f64>,
    #[serde(default)]
    cache_write: Option<f64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheEnvelope {
    fetched_at_unix_secs: u64,
    body: String,
}

struct CachedCatalog {
    fetched_at: SystemTime,
    catalog: ModelCatalog,
}

/// Loads the models.dev catalog, caching it on disk and refreshing daily.
#[derive(Debug, Clone)]
pub struct ModelCatalogClient {
    client: reqwest::Client,
    source_url: String,
    cache_path: PathBuf,
    refresh_interval: Duration,
}

impl ModelCatalogClient {
    pub fn new(cache_path: impl Into<PathBuf>) -> Result<Self, CatalogError> {
        let client = reqwest::Client::builder()
            .build()
            .map_err(CatalogError::Http)?;
        Ok(Self {
            client,
            source_url: MODELS_DEV_URL.to_owned(),
            cache_path: cache_path.into(),
            refresh_interval: CATALOG_REFRESH_INTERVAL,
        })
    }

    /// Overrides the source URL, intended for tests or a local mirror.
    pub fn with_source_url(mut self, url: impl Into<String>) -> Result<Self, CatalogError> {
        let url = url.into();
        let parsed = reqwest::Url::parse(&url)
            .map_err(|error| CatalogError::InvalidUrl(error.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(CatalogError::InvalidUrl(
                "URL scheme must be http or https".to_owned(),
            ));
        }
        if parsed.host_str().is_none() {
            return Err(CatalogError::InvalidUrl(
                "URL must include a host".to_owned(),
            ));
        }
        self.source_url = url;
        Ok(self)
    }

    pub fn with_refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    pub fn cache_path(&self) -> &Path {
        &self.cache_path
    }

    /// Returns a fresh cached catalog when available, otherwise fetches and
    /// caches a new one. A failed refresh falls back to a valid stale cache.
    pub async fn load(&self, now: SystemTime) -> Result<ModelCatalog, CatalogError> {
        let cached = self.read_cache().unwrap_or_default();
        if let Some(cached) = &cached {
            let fresh = now
                .duration_since(cached.fetched_at)
                .map(|age| age < self.refresh_interval)
                .unwrap_or(false);
            if fresh {
                return Ok(cached.catalog.clone());
            }
        }

        match self.fetch().await {
            Ok((catalog, body)) => {
                self.write_cache(now, &body)?;
                Ok(catalog)
            }
            Err(error) => match cached {
                Some(cached) => Ok(cached.catalog),
                None => Err(error),
            },
        }
    }

    async fn fetch(&self) -> Result<(ModelCatalog, String), CatalogError> {
        let response = self
            .client
            .get(&self.source_url)
            .timeout(CATALOG_REQUEST_TIMEOUT)
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            let message = crate::provider::api_error_message(&body);
            return Err(CatalogError::Api {
                status: status.as_u16(),
                message,
            });
        }
        let catalog = ModelCatalog::from_json(&body)?;
        Ok((catalog, body))
    }

    fn read_cache(&self) -> Result<Option<CachedCatalog>, CatalogError> {
        let metadata = match fs::symlink_metadata(&self.cache_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(CatalogError::Io(error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(CatalogError::Cache(
                "refusing symlink or non-file cache path".to_owned(),
            ));
        }
        let data = fs::read_to_string(&self.cache_path)?;
        let envelope: CacheEnvelope =
            serde_json::from_str(&data).map_err(|error| CatalogError::Cache(error.to_string()))?;
        let catalog = ModelCatalog::from_json(&envelope.body)?;
        Ok(Some(CachedCatalog {
            fetched_at: UNIX_EPOCH + Duration::from_secs(envelope.fetched_at_unix_secs),
            catalog,
        }))
    }

    fn write_cache(&self, fetched_at: SystemTime, body: &str) -> Result<(), CatalogError> {
        ensure_private_file(&self.cache_path)
            .map_err(|error| CatalogError::Cache(error.to_string()))?;
        let fetched_at_unix_secs = fetched_at
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let envelope = CacheEnvelope {
            fetched_at_unix_secs,
            body: body.to_owned(),
        };
        let encoded = serde_json::to_string(&envelope)
            .map_err(|error| CatalogError::Cache(error.to_string()))?;
        fs::write(&self.cache_path, encoded)?;
        Ok(())
    }
}
