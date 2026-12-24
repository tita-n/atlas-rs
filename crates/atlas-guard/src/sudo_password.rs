//! Sudo password storage in the desktop system keyring.
//!
//! The password is entered once and stored through `secret-tool` (libsecret /
//! Secret Service, backed by the desktop keyring such as KWallet or GNOME
//! Keyring). It is passed to `secret-tool` only on stdin, never in argument
//! vectors, environment variables, logs, or rendered output. `SudoPassword`
//! redacts debug output, is not serializable, and wipes its bytes on drop.
//! The keyring attribute namespace is fixed; alternate application profiles
//! exist only so tests can use isolated entries without touching the real one.

use std::env;
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::dangerous_approval::{PasswordAuthority, TypedPassword};

/// Fixed absolute path to the libsecret command-line client.
pub const SECRET_TOOL_PATH: &str = "/usr/bin/secret-tool";
pub const DEFAULT_KEYRING_APPLICATION: &str = "atlas";
pub const SUDO_PASSWORD_PURPOSE: &str = "sudo-password";
const KEYRING_LABEL_ARG: &str = "--label=Atlas sudo password";
const MAX_PASSWORD_BYTES: usize = 4096;
const MAX_APPLICATION_BYTES: usize = 128;

/// The sudo password once loaded from the keyring.
///
/// It cannot be serialized or displayed, debug output is redacted, and its
/// bytes are zeroed on drop.
pub struct SudoPassword {
    bytes: Zeroizing<Vec<u8>>,
}

impl SudoPassword {
    pub fn new(value: impl Into<String>) -> Result<Self, SudoPasswordError> {
        let value = value.into();
        let bytes = value.into_bytes();
        Self::from_bytes(bytes)
    }

    fn from_bytes(bytes: Vec<u8>) -> Result<Self, SudoPasswordError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() {
            return Err(SudoPasswordError::EmptyPassword);
        }
        if bytes.len() > MAX_PASSWORD_BYTES {
            return Err(SudoPasswordError::PasswordTooLong {
                max: MAX_PASSWORD_BYTES,
            });
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| SudoPasswordError::InvalidStoredPassword)?;
        if text.chars().any(char::is_control) {
            return Err(SudoPasswordError::ControlCharacter);
        }
        Ok(Self { bytes })
    }

    /// Bytes for credential use (for example piping to `sudo -S`). Callers
    /// must never log, print, or place these in model context.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }
}

impl fmt::Debug for SudoPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SudoPassword([REDACTED])")
    }
}

impl Drop for SudoPassword {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Errors from validating or storing the sudo password.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SudoPasswordError {
    #[error("sudo password must not be empty")]
    EmptyPassword,
    #[error("sudo password exceeds {max} bytes")]
    PasswordTooLong { max: usize },
    #[error("sudo password must not contain control characters")]
    ControlCharacter,
    #[error("stored sudo password is invalid")]
    InvalidStoredPassword,
    #[error("keyring application profile {value:?} is invalid")]
    InvalidApplication { value: String },
    #[error("no sudo password is stored in the keyring")]
    PasswordNotFound,
    #[error("keyring tool {program} is unavailable for {operation}: {detail}")]
    KeyringUnavailable {
        operation: &'static str,
        program: PathBuf,
        detail: String,
    },
    #[error("keyring {operation} failed with exit status {status:?}")]
    KeyringCommandFailed {
        operation: &'static str,
        status: Option<i32>,
    },
}

/// Store and retrieve the sudo password from the session keyring.
pub struct SudoPasswordStore {
    client: KeyringClient,
}

impl SudoPasswordStore {
    /// The real Atlas keyring entry (`application=atlas purpose=sudo-password`).
    pub fn new() -> Self {
        Self {
            client: KeyringClient::new(SECRET_TOOL_PATH, DEFAULT_KEYRING_APPLICATION),
        }
    }

    /// A store using a separate validated application attribute.
    ///
    /// Production uses [`SudoPasswordStore::new`]. This lets tests create
    /// uniquely named entries and clear only their own data instead of
    /// touching the real Atlas sudo-password entry.
    pub fn for_application(application: impl Into<String>) -> Result<Self, SudoPasswordError> {
        let application = application.into();
        validate_application(&application)?;
        Ok(Self {
            client: KeyringClient::new(SECRET_TOOL_PATH, &application),
        })
    }

    /// Stores the password in the system keyring, replacing any previous value.
    pub fn store(&self, password: &SudoPassword) -> Result<(), SudoPasswordError> {
        self.client.store(password)
    }

    /// Loads the stored password. Callers must never display or log it.
    pub fn load(&self) -> Result<SudoPassword, SudoPasswordError> {
        self.client.lookup()
    }

    /// Removes the stored password from the keyring.
    pub fn clear(&self) -> Result<(), SudoPasswordError> {
        self.client.clear()
    }

    /// Reports whether a password is stored without exposing it.
    pub fn is_stored(&self) -> Result<bool, SudoPasswordError> {
        match self.load() {
            Ok(_) => Ok(true),
            Err(SudoPasswordError::PasswordNotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

impl Default for SudoPasswordStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordAuthority for SudoPasswordStore {
    fn verify(&self, candidate: &TypedPassword) -> Result<bool, String> {
        let stored = self.load().map_err(|error| error.to_string())?;
        Ok(constant_time_eq(stored.as_bytes(), candidate.as_bytes()))
    }
}

struct KeyringClient {
    program: PathBuf,
    application: String,
}

struct ToolOutput {
    status: ExitStatus,
    stdout: Zeroizing<Vec<u8>>,
    stderr_was_empty: bool,
}

impl KeyringClient {
    fn new(program: impl Into<PathBuf>, application: &str) -> Self {
        Self {
            program: program.into(),
            application: application.to_owned(),
        }
    }

    fn store(&self, password: &SudoPassword) -> Result<(), SudoPasswordError> {
        let output = self.run(
            "store",
            &[
                "store",
                KEYRING_LABEL_ARG,
                "application",
                &self.application,
                "purpose",
                SUDO_PASSWORD_PURPOSE,
            ],
            Some(password.as_bytes()),
            false,
        )?;
        if output.status.success() {
            Ok(())
        } else {
            Err(SudoPasswordError::KeyringCommandFailed {
                operation: "store",
                status: output.status.code(),
            })
        }
    }

    fn lookup(&self) -> Result<SudoPassword, SudoPasswordError> {
        let output = self.run(
            "lookup",
            &[
                "lookup",
                "application",
                &self.application,
                "purpose",
                SUDO_PASSWORD_PURPOSE,
            ],
            None,
            true,
        )?;
        if !output.status.success() {
            return if output.stderr_was_empty {
                Err(SudoPasswordError::PasswordNotFound)
            } else {
                Err(SudoPasswordError::KeyringUnavailable {
                    operation: "lookup",
                    program: self.program.clone(),
                    detail: "secret-tool reported an error".to_owned(),
                })
            };
        }
        SudoPassword::from_bytes(output.stdout.to_vec())
    }

    fn clear(&self) -> Result<(), SudoPasswordError> {
        let output = self.run(
            "clear",
            &[
                "clear",
                "application",
                &self.application,
                "purpose",
                SUDO_PASSWORD_PURPOSE,
            ],
            None,
            false,
        )?;
        if output.status.success() {
            Ok(())
        } else {
            Err(SudoPasswordError::KeyringCommandFailed {
                operation: "clear",
                status: output.status.code(),
            })
        }
    }

    fn run(
        &self,
        operation: &'static str,
        args: &[&str],
        input: Option<&[u8]>,
        capture_stdout: bool,
    ) -> Result<ToolOutput, SudoPasswordError> {
        let mut command = Command::new(&self.program);
        command
            .args(args)
            .env_clear()
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(if capture_stdout {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::piped());
        for key in [
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
            "HOME",
            "DISPLAY",
            "WAYLAND_DISPLAY",
        ] {
            if let Some(value) = env::var_os(key) {
                command.env(key, value);
            }
        }

        let mut child = command
            .spawn()
            .map_err(|error| SudoPasswordError::KeyringUnavailable {
                operation,
                program: self.program.clone(),
                detail: format!("could not start secret-tool: {error}"),
            })?;

        let write_error = if let Some(bytes) = input {
            let mut stdin =
                child
                    .stdin
                    .take()
                    .ok_or_else(|| SudoPasswordError::KeyringUnavailable {
                        operation,
                        program: self.program.clone(),
                        detail: "secret-tool stdin pipe was unavailable".to_owned(),
                    })?;
            let result = stdin.write_all(bytes).and_then(|()| stdin.flush());
            drop(stdin);
            result.err()
        } else {
            None
        };

        let output =
            child
                .wait_with_output()
                .map_err(|error| SudoPasswordError::KeyringUnavailable {
                    operation,
                    program: self.program.clone(),
                    detail: format!("could not wait for secret-tool: {error}"),
                })?;
        if let Some(error) = write_error {
            return Err(SudoPasswordError::KeyringUnavailable {
                operation,
                program: self.program.clone(),
                detail: format!("could not send password to secret-tool: {error}"),
            });
        }

        Ok(ToolOutput {
            status: output.status,
            stdout: Zeroizing::new(output.stdout),
            stderr_was_empty: output.stderr.is_empty(),
        })
    }
}

fn validate_application(value: &str) -> Result<(), SudoPasswordError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_APPLICATION_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(SudoPasswordError::InvalidApplication {
            value: value.to_owned(),
        })
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    std::hint::black_box(difference) == 0
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;

    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
    }

    fn write_script(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("fake-secret-tool.sh");
        fs::write(&path, body).expect("write script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode script");
        path
    }

    fn fixture() -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("atlas-secret-tool-")
            .tempdir()
            .expect("tempdir");
        let base = dir.path();
        let stored = base.join("stored-secret");
        let args = base.join("args.txt");
        let env_dump = base.join("env.txt");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"store\" ]; then\n\
               printf '%s\\n' \"$@\" > {args}\n\
               /usr/bin/env > {env}\n\
               /bin/cat > {stored}\n\
               exit 0\n\
             elif [ \"$1\" = \"lookup\" ]; then\n\
               if [ -f {stored} ]; then /bin/cat {stored}; exit 0; else exit 1; fi\n\
             elif [ \"$1\" = \"clear\" ]; then\n\
               /bin/rm -f {stored}\n\
               exit 0\n\
             fi\n\
             exit 9\n",
            args = shell_quote(&args),
            env = shell_quote(&env_dump),
            stored = shell_quote(&stored),
        );
        let program = write_script(base, &script);
        (dir, program, stored, args, env_dump)
    }

    #[test]
    fn store_lookup_clear_use_stdin_and_filtered_environment() {
        let (dir, program, stored, args, env_dump) = fixture();
        let client = KeyringClient::new(&program, "atlas-unit-test");
        let secret_text = "correct horse $! * battery";
        let password = SudoPassword::new(secret_text).expect("password");

        client.store(&password).expect("store");
        assert_eq!(
            fs::read(&stored).expect("stored secret"),
            secret_text.as_bytes()
        );

        let recorded_args = fs::read_to_string(&args).expect("args");
        let arg_lines: Vec<&str> = recorded_args.lines().collect();
        assert_eq!(
            arg_lines,
            vec![
                "store",
                "--label=Atlas sudo password",
                "application",
                "atlas-unit-test",
                "purpose",
                "sudo-password",
            ]
        );
        assert!(
            !recorded_args.contains(secret_text),
            "secret must never appear in argv: {recorded_args}"
        );
        let env = fs::read_to_string(&env_dump).expect("env");
        assert!(!env.contains(secret_text), "secret leaked into env: {env}");
        assert!(
            !env.contains("API_KEY") && !env.contains("OPENAI_API_KEY"),
            "unrelated environment must not reach secret-tool: {env}"
        );

        let loaded = client.lookup().expect("lookup");
        assert_eq!(loaded.as_bytes(), secret_text.as_bytes());
        assert_eq!(loaded.byte_len(), secret_text.len());
        assert_eq!(format!("{loaded:?}"), "SudoPassword([REDACTED])");

        client.clear().expect("clear");
        assert!(matches!(
            client.lookup(),
            Err(SudoPasswordError::PasswordNotFound)
        ));
        drop(dir);
    }

    #[test]
    fn command_failures_are_classified_and_never_echo_secrets() {
        let dir = tempfile::Builder::new()
            .prefix("atlas-secret-tool-fail-")
            .tempdir()
            .expect("tempdir");
        let failing_store = write_script(dir.path(), "#!/bin/sh\n/bin/cat >/dev/null\nexit 7\n");
        let client = KeyringClient::new(&failing_store, "atlas-unit-test");
        let password = SudoPassword::new("never-log-me").expect("password");
        let error = client.store(&password).expect_err("store must fail");
        assert_eq!(
            error,
            SudoPasswordError::KeyringCommandFailed {
                operation: "store",
                status: Some(7),
            }
        );
        assert!(!format!("{error}").contains("never-log-me"));
        assert!(!format!("{error:?}").contains("never-log-me"));

        let error_script = dir.path().join("error-secret-tool.sh");
        fs::write(
            &error_script,
            "#!/bin/sh\nprintf 'keyring unavailable\\n' >&2\nexit 3\n",
        )
        .expect("write error script");
        fs::set_permissions(&error_script, fs::Permissions::from_mode(0o700)).expect("mode");
        let error_client = KeyringClient::new(&error_script, "atlas-unit-test");
        assert_eq!(
            error_client.lookup().expect_err("lookup error"),
            SudoPasswordError::KeyringUnavailable {
                operation: "lookup",
                program: error_script,
                detail: "secret-tool reported an error".to_owned(),
            }
        );

        let missing = KeyringClient::new(dir.path().join("no-such-secret-tool"), "atlas-unit-test");
        assert!(matches!(
            missing.lookup(),
            Err(SudoPasswordError::KeyringUnavailable {
                operation: "lookup",
                ..
            })
        ));
        assert!(matches!(
            missing.store(&password),
            Err(SudoPasswordError::KeyringUnavailable {
                operation: "store",
                ..
            })
        ));
    }

    #[test]
    fn password_and_application_validation_is_strict() {
        assert_eq!(
            SudoPassword::new("").expect_err("empty"),
            SudoPasswordError::EmptyPassword
        );
        assert_eq!(
            SudoPassword::new("two\nlines").expect_err("newline"),
            SudoPasswordError::ControlCharacter
        );
        assert_eq!(
            SudoPassword::new("tab\tpassword").expect_err("tab"),
            SudoPasswordError::ControlCharacter
        );
        assert_eq!(
            SudoPassword::new("x".repeat(MAX_PASSWORD_BYTES + 1)).expect_err("too long"),
            SudoPasswordError::PasswordTooLong {
                max: MAX_PASSWORD_BYTES
            }
        );
        assert!(
            !format!("{:?}", SudoPassword::new("top-secret").expect("password"))
                .contains("top-secret")
        );
        for valid in ["atlas", "atlas-test_1.2", "A0-z_."] {
            validate_application(valid).expect("valid application");
        }
        for invalid in ["", "has space", "bad=value", "semi;colon", "emoji-é"] {
            assert!(
                matches!(
                    validate_application(invalid),
                    Err(SudoPasswordError::InvalidApplication { .. })
                ),
                "{invalid:?} must be rejected"
            );
        }
    }
}
