//! Privilege-free helper that applies Landlock and seccomp to itself and then
//! `exec`s one sandboxed command. Invoked inside bubblewrap by
//! `BubblewrapSandbox`.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use atlas_sandbox::{seccomp::SeccompMode, LandlockPolicy, HELPER_EXIT_CODE};

fn main() {
    if let Err(message) = run() {
        eprintln!("atlas-sandbox-helper: {message}");
        std::process::exit(HELPER_EXIT_CODE);
    }
}

fn run() -> Result<(), String> {
    let request = parse_args(std::env::args_os().skip(1))?;
    let policy =
        LandlockPolicy::for_workspace(&request.workspace).map_err(|error| error.to_string())?;
    policy.apply().map_err(|error| error.to_string())?;
    atlas_sandbox::seccomp::apply(request.mode).map_err(|error| error.to_string())?;
    exec_command(&request)
}

struct HelperRequest {
    workspace: PathBuf,
    mode: SeccompMode,
    program: OsString,
    args: Vec<OsString>,
}

fn parse_args<I>(args: I) -> Result<HelperRequest, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let mut workspace: Option<PathBuf> = None;
    let mut mode: Option<SeccompMode> = None;
    let remaining: Vec<OsString>;

    loop {
        let Some(token) = iter.next() else {
            return Err("missing --workspace, --network, and -- command".to_owned());
        };
        match token.to_str() {
            Some("--") => {
                remaining = iter.collect();
                break;
            }
            Some("--workspace") => {
                if workspace.is_some() {
                    return Err("duplicate --workspace".to_owned());
                }
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value for --workspace".to_owned())?;
                workspace = Some(PathBuf::from(value));
            }
            Some("--network") => {
                if mode.is_some() {
                    return Err("duplicate --network".to_owned());
                }
                let value = iter
                    .next()
                    .ok_or_else(|| "missing value for --network".to_owned())?;
                let value = value
                    .into_string()
                    .map_err(|_| "invalid UTF-8 value for --network".to_owned())?;
                mode = Some(match value.as_str() {
                    "isolated" => SeccompMode::from_network_enabled(false),
                    "enabled" => SeccompMode::from_network_enabled(true),
                    other => return Err(format!("invalid --network mode {other:?}")),
                });
            }
            _ => {
                return Err(format!(
                    "unknown argument {:?} before --",
                    token.to_string_lossy()
                ));
            }
        }
    }

    let workspace = workspace.ok_or_else(|| "missing --workspace".to_owned())?;
    let mode = mode.ok_or_else(|| "missing --network".to_owned())?;
    let mut command = remaining.into_iter();
    let program = command
        .next()
        .ok_or_else(|| "missing command after --".to_owned())?;
    let args = command.collect();
    Ok(HelperRequest {
        workspace,
        mode,
        program,
        args,
    })
}

fn exec_command(request: &HelperRequest) -> Result<(), String> {
    let mut command = Command::new(&request.program);
    command.args(&request.args);
    let error = command.exec();
    Err(format!(
        "failed to exec {}: {error}",
        Path::new(&request.program).display()
    ))
}
