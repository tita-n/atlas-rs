//! Structured logging with secret redaction.

use std::io::{self, Write};
use std::sync::{Arc, Mutex, OnceLock};

use regex::Regex;
use tracing_subscriber::fmt::MakeWriter;

use crate::config::LogLevel;

pub const REDACTED: &str = "[REDACTED]";

const RULES: &[(&str, &str)] = &[
    // Quoted JSON-style fields such as "password":"value".
    (
        r#"(?i)("(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|authorization|credential)s?"\s*:\s*")((?:[^"\\]|\\.)*)(")"#,
        "${1}[REDACTED]${3}",
    ),
    // Authorization header (with or without a Bearer prefix).
    (
        r#"(?i)\b(Authorization\s*[:=]\s*)(?:Bearer\s+)?[^\s,;&"'}]+"#,
        "${1}[REDACTED]",
    ),
    // Standalone Bearer tokens.
    (
        r#"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"#,
        "${1}[REDACTED]",
    ),
    // Header or key/value fields such as api_key=value or password: value.
    (
        r#"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|credential)(\s*[=:]\s*)([^\s,;&"'}]+)"#,
        "${1}${2}[REDACTED]",
    ),
    // Passwords embedded in URLs.
    (
        r#"(?i)\b(https?://[^/\s:@]+:)([^@\s]+)(@)"#,
        "${1}[REDACTED]${3}",
    ),
    // Common standalone API token prefixes.
    (
        r#"\b(?:sk-(?:ant-|proj-)?|ghp_|gho_|github_pat_|xox[baprs]-|AKIA)[A-Za-z0-9_-]{8,}\b"#,
        REDACTED,
    ),
];

struct Rule {
    regex: Regex,
    replacement: &'static str,
}

fn rules() -> &'static [Rule] {
    static COMPILED: OnceLock<Vec<Rule>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|(pattern, replacement)| {
                Regex::new(pattern)
                    .ok()
                    .map(|regex| Rule { regex, replacement })
            })
            .collect()
    })
}

/// Redact common credential shapes from a log line.
pub fn redact(input: &str) -> String {
    let mut output = input.to_owned();
    for rule in rules() {
        output = rule
            .regex
            .replace_all(&output, rule.replacement)
            .into_owned();
    }
    output
}

/// A writer that redacts complete lines before forwarding them.
pub struct RedactingWriter<W: Write> {
    inner: W,
    pending: Vec<u8>,
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
        }
    }

    fn flush_complete_lines(&mut self) -> io::Result<()> {
        while let Some(index) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=index).collect();
            let redacted = redact(&String::from_utf8_lossy(&line));
            self.inner.write_all(redacted.as_bytes())?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        self.flush_complete_lines()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            let redacted = redact(&String::from_utf8_lossy(&self.pending));
            self.pending.clear();
            self.inner.write_all(redacted.as_bytes())?;
        }
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// Writer factory for the daemon's stderr JSON logs.
#[derive(Debug, Clone, Copy, Default)]
pub struct StderrMakeWriter;

impl<'a> MakeWriter<'a> for StderrMakeWriter {
    type Writer = RedactingWriter<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(io::stderr())
    }
}

#[derive(Clone, Debug)]
pub struct CaptureSink(Arc<Mutex<Vec<u8>>>);

impl Write for CaptureSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// In-memory log capture used by tests to assert redaction.
#[derive(Clone, Debug, Default)]
pub struct LogCapture {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl LogCapture {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contents(&self) -> String {
        let guard = self
            .buffer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        String::from_utf8_lossy(&guard).into_owned()
    }
}

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = RedactingWriter<CaptureSink>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(CaptureSink(Arc::clone(&self.buffer)))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LoggingError {
    #[error("failed to initialize logging: {0}")]
    Init(String),
}

/// Install the process-wide JSON logger writing redacted lines to stderr.
pub fn init_logging(level: LogLevel) -> Result<(), LoggingError> {
    tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_max_level(level.as_tracing_level())
        .with_writer(StderrMakeWriter)
        .try_init()
        .map_err(|error| LoggingError::Init(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_redaction_rule_compiles() {
        assert_eq!(rules().len(), RULES.len());
    }
}
