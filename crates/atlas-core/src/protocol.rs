//! Versioned JSON messages exchanged over the daemon Unix socket.

use serde::{Deserialize, Serialize};

use crate::state::AssistantState;
use crate::PROTOCOL_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Ping,
    Status,
    Shutdown,
    Ask,
    Memory,
}

impl Method {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Status => "status",
            Self::Shutdown => "shutdown",
            Self::Ask => "ask",
            Self::Memory => "memory",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "ping" => Some(Self::Ping),
            "status" => Some(Self::Status),
            "shutdown" => Some(Self::Shutdown),
            "ask" => Some(Self::Ask),
            "memory" => Some(Self::Memory),
            _ => None,
        }
    }
}

/// Daemon-owned memory management operations. The CLI must not write the
/// database directly while the daemon owns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "operation",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum MemoryRequest {
    List,
    EditFact { id: i64, key: String, value: String },
    DeleteFact { id: i64 },
    EditCorrection { id: i64, correction: String },
    DeleteCorrection { id: i64 },
    Import { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub id: u64,
    pub method: Method,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryRequest>,
    /// Categories approved once by the owner for this ask turn when autonomy
    /// is set to scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_scope: Option<Vec<String>>,
}

impl Request {
    pub fn new(id: u64, method: Method) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            method,
            message: None,
            memory: None,
            task_scope: None,
        }
    }

    pub fn ask(id: u64, message: impl Into<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            method: Method::Ask,
            message: Some(message.into()),
            memory: None,
            task_scope: None,
        }
    }

    pub fn ask_with_scope(
        id: u64,
        message: impl Into<String>,
        task_scope: Option<Vec<String>>,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            method: Method::Ask,
            message: Some(message.into()),
            memory: None,
            task_scope,
        }
    }

    pub fn memory(id: u64, memory: MemoryRequest) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            method: Method::Memory,
            message: None,
            memory: Some(memory),
            task_scope: None,
        }
    }

    pub fn parse(input: &str) -> Result<Self, RequestParseError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawRequest {
            version: u32,
            id: u64,
            method: String,
            #[serde(default)]
            message: Option<String>,
            #[serde(default)]
            memory: Option<MemoryRequest>,
            #[serde(default)]
            task_scope: Option<Vec<String>>,
        }

        let raw: RawRequest = serde_json::from_str(input)?;
        if raw.version != PROTOCOL_VERSION {
            return Err(RequestParseError::UnsupportedVersion {
                id: raw.id,
                version: raw.version,
            });
        }
        let method = Method::parse(&raw.method).ok_or(RequestParseError::UnknownMethod {
            id: raw.id,
            method: raw.method,
        })?;
        Ok(Self {
            version: raw.version,
            id: raw.id,
            method,
            message: raw.message,
            memory: raw.memory,
            task_scope: raw.task_scope,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RequestParseError {
    #[error("invalid request JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported protocol version {version}; supported is {PROTOCOL_VERSION}")]
    UnsupportedVersion { id: u64, version: u32 },
    #[error("unknown method {method:?}")]
    UnknownMethod { id: u64, method: String },
}

impl RequestParseError {
    /// Request id when the envelope was structurally valid enough to expose one.
    pub fn id(&self) -> Option<u64> {
        match self {
            Self::Json(_) => None,
            Self::UnsupportedVersion { id, .. } | Self::UnknownMethod { id, .. } => Some(*id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidJson,
    UnsupportedVersion,
    UnknownMethod,
    InvalidRequest,
    OversizedMessage,
    InternalError,
    Unauthorized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusInfo {
    pub daemon_version: String,
    pub protocol_version: u32,
    pub pid: u32,
    pub state: AssistantState,
    pub schema_version: u32,
    pub started_at: u64,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerResult {
    pub answer: String,
    pub facts_stored: usize,
    pub corrections_stored: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryFact {
    pub id: i64,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryCorrection {
    pub id: i64,
    pub correction: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum MemoryResult {
    List {
        facts: Vec<MemoryFact>,
        corrections: Vec<MemoryCorrection>,
    },
    FactUpdated(MemoryFact),
    FactDeleted {
        id: i64,
    },
    CorrectionUpdated(MemoryCorrection),
    CorrectionDeleted {
        id: i64,
    },
    Imported {
        messages: usize,
        facts: usize,
        corrections: usize,
        skipped: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ResponseResult {
    Pong,
    Status(StatusInfo),
    Shutdown,
    Answer(AnswerResult),
    Memory(MemoryResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u32,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResponseResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorPayload>,
}

impl Response {
    pub fn ok(id: u64, result: ResponseResult) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: u64, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            result: None,
            error: Some(ErrorPayload {
                code,
                message: message.into(),
            }),
        }
    }

    pub fn parse(input: &str) -> Result<Self, ResponseParseError> {
        let response: Self = serde_json::from_str(input)?;
        if response.version != PROTOCOL_VERSION {
            return Err(ResponseParseError::UnsupportedVersion {
                id: response.id,
                version: response.version,
            });
        }
        if response.result.is_some() == response.error.is_some() {
            return Err(ResponseParseError::Invalid {
                id: response.id,
                message: "response must contain exactly one of result or error",
            });
        }
        Ok(response)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResponseParseError {
    #[error("invalid response JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported protocol version {version}; supported is {PROTOCOL_VERSION}")]
    UnsupportedVersion { id: u64, version: u32 },
    #[error("invalid response: {message}")]
    Invalid { id: u64, message: &'static str },
}
