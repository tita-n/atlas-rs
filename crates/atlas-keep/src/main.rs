use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use atlas_keep::{
    harden_before_start, run_daemon, systemd_credential_directory, DaemonConfig, DaemonError,
    KeepDaemon, KeepPaths, TerminalPrompt,
};
use nix::unistd::geteuid;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("atlas-keepd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_args()?;
    harden_before_start()?;
    let daemon = Arc::new(KeepDaemon::open(
        config,
        &TerminalPrompt,
        std::time::Instant::now(),
    )?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let listener = runtime.block_on(async { daemon.bind_socket() })?;
    let socket_path = daemon.config().socket_path();
    let result = runtime.block_on(run_daemon(
        Arc::clone(&daemon),
        listener,
        std::future::pending(),
    ));
    let _ = std::fs::remove_file(&socket_path);
    result?;
    Ok(())
}

fn parse_args() -> Result<DaemonConfig, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => {}
        Some("-h") | Some("--help") => {
            eprintln!("{USAGE}");
            std::process::exit(0);
        }
        _ => {
            return Err(USAGE.into());
        }
    }
    let mut state_dir = PathBuf::from("/var/lib/atlas-keep");
    let mut runtime_dir = PathBuf::from("/run/atlas-keep");
    let mut owner = std::env::var("ATLAS_KEEP_OWNER").ok();
    let mut idle_lock_secs = 300_u64;
    let mut credential_dir = systemd_credential_directory();
    let mut initialize = false;
    let mut allowed_uid = std::env::var("ATLAS_KEEP_AGENT_UID")
        .ok()
        .map(|value| value.parse::<u32>())
        .transpose()
        .map_err(|_| "ATLAS_KEEP_AGENT_UID must be a numeric uid")?
        .unwrap_or_else(|| geteuid().as_raw());

    while let Some(flag) = args.next() {
        let value = |args: &mut std::iter::Skip<std::env::Args>,
                     flag: &str|
         -> Result<String, Box<dyn std::error::Error>> {
            Ok(args
                .next()
                .ok_or_else(|| format!("{flag} requires a value"))?)
        };
        match flag.as_str() {
            "--state-dir" => state_dir = PathBuf::from(value(&mut args, &flag)?),
            "--runtime-dir" => runtime_dir = PathBuf::from(value(&mut args, &flag)?),
            "--owner" => owner = Some(value(&mut args, &flag)?),
            "--idle-lock-secs" => {
                idle_lock_secs = value(&mut args, &flag)?.parse()?;
            }
            "--credential-dir" => {
                credential_dir = Some(OsString::from(value(&mut args, &flag)?));
            }
            "--allowed-agent-uid" => {
                allowed_uid = value(&mut args, &flag)?.parse()?;
            }
            "--initialize" => initialize = true,
            other => {
                return Err(format!("unknown atlas-keepd option: {other}\n{USAGE}").into());
            }
        }
    }
    let owner = owner.ok_or("--owner or ATLAS_KEEP_OWNER is required")?;
    let config = DaemonConfig {
        paths: KeepPaths::new(state_dir)?,
        runtime_dir,
        owner,
        allowed_agent_uid: allowed_uid,
        idle_timeout: Duration::from_secs(idle_lock_secs),
        credential_directory: credential_dir,
        initialize_if_missing: initialize,
    };
    validate_daemon_config(&config)?;
    Ok(config)
}

fn validate_daemon_config(config: &DaemonConfig) -> Result<(), DaemonError> {
    // KeepDaemon::open performs the same validation; this catches bad CLI
    // values before process hardening locks memory.
    if config.owner.is_empty() {
        return Err(DaemonError::InvalidConfig(
            "owner must not be empty".to_owned(),
        ));
    }
    if config.idle_timeout.is_zero() {
        return Err(DaemonError::InvalidConfig(
            "idle lock timeout must be greater than zero".to_owned(),
        ));
    }
    Ok(())
}

const USAGE: &str = "usage: atlas-keepd serve --state-dir DIR --runtime-dir DIR --owner NAME [--idle-lock-secs N] [--credential-dir DIR] [--allowed-agent-uid UID] [--initialize]";
