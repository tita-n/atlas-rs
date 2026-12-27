//! Client library for the Atlas daemon socket.

use std::io;
use std::path::{Path, PathBuf};

use atlas_core::protocol::{
    AnswerResult, ErrorCode, MemoryRequest, MemoryResult, Method, Request, Response,
    ResponseParseError, ResponseResult, StatusInfo,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::UnixStream;
use tokio_util::codec::{Framed, LinesCodec, LinesCodecError};

pub struct Client {
    framed: Framed<UnixStream, LinesCodec>,
    next_id: u64,
}

impl Client {
    pub async fn connect(path: &Path, max_message_bytes: usize) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(path)
            .await
            .map_err(|source| ClientError::Connect {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(Self {
            framed: Framed::new(stream, LinesCodec::new_with_max_length(max_message_bytes)),
            next_id: 1,
        })
    }

    pub async fn ping(&mut self) -> Result<(), ClientError> {
        match self.request(Method::Ping).await? {
            ResponseResult::Pong => Ok(()),
            other => Err(ClientError::UnexpectedResult {
                expected: "pong",
                got: result_name(&other),
            }),
        }
    }

    pub async fn status(&mut self) -> Result<StatusInfo, ClientError> {
        match self.request(Method::Status).await? {
            ResponseResult::Status(status) => Ok(status),
            other => Err(ClientError::UnexpectedResult {
                expected: "status",
                got: result_name(&other),
            }),
        }
    }

    pub async fn shutdown(&mut self) -> Result<(), ClientError> {
        match self.request(Method::Shutdown).await? {
            ResponseResult::Shutdown => Ok(()),
            other => Err(ClientError::UnexpectedResult {
                expected: "shutdown",
                got: result_name(&other),
            }),
        }
    }

    pub async fn ask(&mut self, message: &str) -> Result<AnswerResult, ClientError> {
        self.ask_with_scope(message, None).await
    }

    pub async fn ask_with_scope(
        &mut self,
        message: &str,
        task_scope: Option<Vec<String>>,
    ) -> Result<AnswerResult, ClientError> {
        let id = self.next_id();
        match self
            .send_request(&Request::ask_with_scope(id, message, task_scope))
            .await?
        {
            ResponseResult::Answer(result) => Ok(result),
            other => Err(ClientError::UnexpectedResult {
                expected: "answer",
                got: result_name(&other),
            }),
        }
    }

    pub async fn memory(&mut self, request: MemoryRequest) -> Result<MemoryResult, ClientError> {
        let id = self.next_id();
        match self.send_request(&Request::memory(id, request)).await? {
            ResponseResult::Memory(result) => Ok(result),
            other => Err(ClientError::UnexpectedResult {
                expected: "memory",
                got: result_name(&other),
            }),
        }
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    pub async fn request(&mut self, method: Method) -> Result<ResponseResult, ClientError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(ClientError::RequestIdExhausted)?;
        self.send_request(&Request::new(id, method)).await
    }

    pub async fn send_request(&mut self, request: &Request) -> Result<ResponseResult, ClientError> {
        let encoded = serde_json::to_string(request)?;
        self.framed
            .send(encoded)
            .await
            .map_err(ClientError::Write)?;

        let frame = self.framed.next().await.ok_or(ClientError::Disconnected)?;
        let line = frame.map_err(ClientError::Read)?;
        let response = Response::parse(&line)?;
        if response.id != request.id {
            return Err(ClientError::ResponseId {
                expected: request.id,
                actual: response.id,
            });
        }
        if let Some(error) = response.error {
            return Err(ClientError::Daemon {
                code: error.code,
                message: error.message,
            });
        }
        response.result.ok_or(ClientError::MissingResult)
    }
}

fn result_name(result: &ResponseResult) -> &'static str {
    match result {
        ResponseResult::Pong => "pong",
        ResponseResult::Status(_) => "status",
        ResponseResult::Shutdown => "shutdown",
        ResponseResult::Answer(_) => "answer",
        ResponseResult::Memory(_) => "memory",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("failed to connect to Atlas daemon at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to encode request: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("failed to write request to daemon: {0}")]
    Write(#[source] LinesCodecError),
    #[error("failed to read response from daemon: {0}")]
    Read(#[source] LinesCodecError),
    #[error("daemon closed the connection before responding")]
    Disconnected,
    #[error("invalid response from daemon: {0}")]
    Protocol(#[from] ResponseParseError),
    #[error("response id {actual} does not match request id {expected}")]
    ResponseId { expected: u64, actual: u64 },
    #[error("daemon rejected the request with {code:?}: {message}")]
    Daemon { code: ErrorCode, message: String },
    #[error("daemon returned {got} where {expected} was expected")]
    UnexpectedResult {
        expected: &'static str,
        got: &'static str,
    },
    #[error("request id space is exhausted")]
    RequestIdExhausted,
    #[error("daemon response did not contain a result")]
    MissingResult,
}
