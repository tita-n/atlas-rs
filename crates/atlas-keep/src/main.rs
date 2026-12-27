use std::ffi::{CString, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atlas_keep::{
    harden_before_start, install_recovery_passphrase, run_daemon, systemd_credential_directory,
    verify_recovery_passphrase, DaemonConfig, DaemonError, KeepDaemon, KeepPaths, MasterKey,
    SecretPrompt, TerminalPrompt,
};
use nix::unistd::{geteuid, initgroups, setgid, setuid, User};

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
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().and_then(|arg| arg.to_str()) == Some("recovery") {
        return run_recovery(&args[1..], &TerminalPrompt);
    }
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

struct RecoveryOptions {
    owner: String,
    state_dir: PathBuf,
    credential_dir: Option<OsString>,
    drop_to: Option<String>,
}

fn run_recovery(
    args: &[OsString],
    prompt: &impl SecretPrompt,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(action) = args.first().and_then(|arg| arg.to_str()) else {
        return Err(RECOVERY_USAGE.into());
    };
    if matches!(action, "-h" | "--help") {
        println!("{RECOVERY_USAGE}");
        return Ok(());
    }
    let setup = match action {
        "setup" => true,
        "verify" => false,
        _ => return Err(RECOVERY_USAGE.into()),
    };
    let mut owner = std::env::var("ATLAS_KEEP_OWNER").ok();
    let mut state_dir = PathBuf::from("/var/lib/atlas-keep");
    let mut credential_dir = systemd_credential_directory();
    let mut drop_to = None;
    let mut iter = args.iter().skip(1);
    while let Some(flag) = iter.next() {
        let flag = flag
            .to_str()
            .ok_or_else(|| format!("invalid option encoding\n{RECOVERY_USAGE}"))?;
        let mut value = |flag: &str| -> Result<String, Box<dyn std::error::Error>> {
            let raw = iter
                .next()
                .ok_or_else(|| format!("{flag} requires a value"))?;
            Ok(raw
                .to_str()
                .ok_or_else(|| format!("{flag} must be valid UTF-8"))?
                .to_owned())
        };
        match flag {
            "--owner" => owner = Some(value(flag)?),
            "--state-dir" => state_dir = PathBuf::from(value(flag)?),
            "--credential-dir" => credential_dir = Some(OsString::from(value(flag)?)),
            "--drop-to" => drop_to = Some(value(flag)?),
            other => {
                return Err(format!("unknown recovery option: {other}\n{RECOVERY_USAGE}").into())
            }
        }
    }
    let options = RecoveryOptions {
        owner: owner.ok_or("--owner or ATLAS_KEEP_OWNER is required")?,
        state_dir,
        credential_dir,
        drop_to,
    };
    let paths = KeepPaths::new(options.state_dir.clone())?;
    let vault_root = paths.vault_root();
    if setup {
        let master_key = MasterKey::load_systemd_credential(options.credential_dir.as_deref())?;
        let first = prompt.read_secret("New Keep recovery passphrase")?;
        let second = prompt.read_secret("Confirm Keep recovery passphrase")?;
        if first.as_slice() != second.as_slice() {
            return Err("recovery passphrases do not match".into());
        }
        drop_privileges(options.drop_to.as_deref())?;
        install_recovery_passphrase(
            &vault_root,
            &options.owner,
            master_key,
            &first,
            Instant::now(),
        )?;
        verify_recovery_passphrase(&vault_root, &options.owner, &first, Instant::now())?;
        println!(
            "Keep recovery passphrase installed and verified for owner {}.",
            options.owner
        );
    } else {
        let passphrase = prompt.read_secret("Keep recovery passphrase")?;
        drop_privileges(options.drop_to.as_deref())?;
        verify_recovery_passphrase(&vault_root, &options.owner, &passphrase, Instant::now())?;
        println!(
            "Keep recovery passphrase verified for owner {}.",
            options.owner
        );
    }
    Ok(())
}

fn drop_privileges(target: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let Some(target) = target else {
        return Ok(());
    };
    let euid = geteuid();
    if euid.as_raw() == 0 {
        let user = User::from_name(target)?
            .ok_or_else(|| format!("--drop-to user {target} does not exist"))?;
        let c_name = CString::new(target)?;
        initgroups(&c_name, user.gid)?;
        setgid(user.gid)?;
        setuid(user.uid)?;
        if geteuid().as_raw() == 0 {
            return Err("refusing to continue: privilege drop did not take effect".into());
        }
        Ok(())
    } else {
        let current =
            User::from_uid(euid)?.ok_or("could not resolve the current user for --drop-to")?;
        if current.name != target {
            return Err(
                format!("--drop-to {target} requires running as root or as {target}").into(),
            );
        }
        Ok(())
    }
}

const RECOVERY_USAGE: &str = "usage: atlas-keepd recovery setup --owner NAME [--state-dir DIR] [--credential-dir DIR] [--drop-to USER]\n       atlas-keepd recovery verify --owner NAME [--state-dir DIR] [--drop-to USER]";

const USAGE: &str = "usage: atlas-keepd serve --state-dir DIR --runtime-dir DIR --owner NAME [--idle-lock-secs N] [--credential-dir DIR] [--allowed-agent-uid UID] [--initialize]\n       atlas-keepd recovery setup|verify --owner NAME [--state-dir DIR] [--credential-dir DIR] [--drop-to USER]";
