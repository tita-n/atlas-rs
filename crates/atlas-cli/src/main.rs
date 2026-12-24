use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use atlas_cli::{Client, ClientError};
use atlas_core::config::{Config, ProviderConfig, ProviderKind};
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_core::protocol::StatusInfo;
use atlas_guard::autonomy::AutonomyLevel;
use atlas_guard::autonomy_store::{AutonomyChange, AutonomyStore, EvidenceState};
use atlas_guard::sudo_password::{SudoPassword, SudoPasswordStore};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "atlas",
    version,
    about = "Command-line client for the Atlas personal agent daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check that the Atlas daemon is reachable
    Ping,
    /// Show the Atlas daemon status
    Status,
    /// Configure the model provider API key
    Setup {
        /// Provider preset; inferred from the API key prefix when omitted
        #[arg(long, value_enum)]
        provider: Option<ProviderChoice>,
        /// Custom provider base URL
        #[arg(long)]
        base_url: Option<String>,
    },
    /// View or change how often Atlas asks for approval
    Autonomy {
        #[command(subcommand)]
        command: AutonomyCommand,
    },
    /// Store, inspect, or clear the sudo password in the system keyring
    SudoPassword {
        #[command(subcommand)]
        command: SudoPasswordCommand,
    },
    /// Manage the Atlas daemon
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
}

#[derive(Debug, Subcommand)]
enum SudoPasswordCommand {
    /// Enter the sudo password once and store it in the system keyring
    Set,
    /// Check whether a sudo password is stored (never prints it)
    Status,
    /// Remove the stored sudo password from the system keyring
    Clear,
}

#[derive(Debug, Subcommand)]
enum AutonomyCommand {
    /// Show the current autonomy level and verification state
    Status,
    /// Change the autonomy level; lowering requires a typed confirmation
    Set {
        /// Target autonomy level
        #[arg(value_enum)]
        level: AutonomyLevelChoice,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum AutonomyLevelChoice {
    #[value(name = "confirm-all")]
    ConfirmAll,
    #[value(name = "scoped")]
    Scoped,
    #[value(name = "unattended")]
    Unattended,
}

impl From<AutonomyLevelChoice> for AutonomyLevel {
    fn from(choice: AutonomyLevelChoice) -> Self {
        match choice {
            AutonomyLevelChoice::ConfirmAll => AutonomyLevel::ConfirmAll,
            AutonomyLevelChoice::Scoped => AutonomyLevel::Scoped,
            AutonomyLevelChoice::Unattended => AutonomyLevel::Unattended,
        }
    }
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ProviderChoice {
    Openai,
    Anthropic,
}

impl From<ProviderChoice> for ProviderKind {
    fn from(choice: ProviderChoice) -> Self {
        match choice {
            ProviderChoice::Openai => ProviderKind::Openai,
            ProviderChoice::Anthropic => ProviderKind::Anthropic,
        }
    }
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    /// Show the Atlas daemon status
    Status,
    /// Ask the Atlas daemon to shut down cleanly
    Stop,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("atlas: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let paths = AtlasPaths::resolve(&XdgEnv::from_env())?;
    match cli.command {
        Command::Setup { provider, base_url } => {
            run_setup(&paths, provider, base_url)?;
        }
        Command::Autonomy { command } => {
            run_autonomy(&paths, command)?;
        }
        Command::SudoPassword { command } => {
            run_sudo_password(command)?;
        }
        command => {
            let config = Config::load(&paths.config_file())?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(run_command(command, &paths, &config))?;
        }
    }
    Ok(())
}

fn run_setup(
    paths: &AtlasPaths,
    provider: Option<ProviderChoice>,
    base_url: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    paths.ensure_private_dirs()?;
    let mut config = Config::load(&paths.config_file())?;
    let api_key = read_api_key()?.trim().to_owned();
    if api_key.is_empty() {
        return Err("API key is required".into());
    }
    let kind = provider
        .map(ProviderKind::from)
        .unwrap_or_else(|| infer_provider(&api_key));
    config.provider = Some(ProviderConfig {
        kind,
        api_key,
        base_url: base_url.map(|url| url.trim().to_owned()),
    });
    config.save(&paths.config_file())?;
    println!("provider: {}", kind.as_str());
    println!("config: {}", paths.config_file().display());
    Ok(())
}

fn infer_provider(api_key: &str) -> ProviderKind {
    if api_key.starts_with("sk-ant-") {
        ProviderKind::Anthropic
    } else {
        ProviderKind::Openai
    }
}

fn read_api_key() -> io::Result<String> {
    if io::stdin().is_terminal() {
        return rpassword::prompt_password("API key: ");
    }
    eprint!("API key: ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line)
}

fn run_autonomy(
    paths: &AtlasPaths,
    command: AutonomyCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    paths.ensure_private_dirs()?;
    let store = AutonomyStore::new(paths);
    match command {
        AutonomyCommand::Status => {
            let status = store.status();
            if let EvidenceState::Tampered { reason } = status.evidence() {
                eprintln!(
                    "\x1b[31mRED WARNING: stored autonomy setting failed verification: {reason}. Using confirm-all.\x1b[0m"
                );
            }
            println!("autonomy: {}", status.level().as_str());
        }
        AutonomyCommand::Set { level } => {
            let requested = AutonomyLevel::from(level);
            let settings = match store.set_level(requested, None)? {
                AutonomyChange::Applied(settings) => settings,
                AutonomyChange::ConfirmationRequired { warning, phrase } => {
                    eprintln!("{warning}");
                    eprint!("Type exactly \"{phrase}\" to confirm: ");
                    io::stderr().flush()?;
                    let mut line = String::new();
                    if io::stdin().read_line(&mut line)? == 0 {
                        return Err("a typed confirmation is required; nothing was changed".into());
                    }
                    let typed = line.trim_end_matches(['\r', '\n']);
                    match store.set_level(requested, Some(typed))? {
                        AutonomyChange::Applied(settings) => settings,
                        AutonomyChange::ConfirmationRequired { .. } => {
                            return Err(
                                "confirmation is still required; nothing was changed".into()
                            );
                        }
                    }
                }
            };
            println!("autonomy: {}", settings.level.as_str());
        }
    }
    Ok(())
}

fn read_sudo_password() -> io::Result<String> {
    if io::stdin().is_terminal() {
        return rpassword::prompt_password("Sudo password: ");
    }
    eprint!("Sudo password: ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn run_sudo_password(command: SudoPasswordCommand) -> Result<(), Box<dyn std::error::Error>> {
    let store = SudoPasswordStore::new();
    match command {
        SudoPasswordCommand::Set => {
            let typed = read_sudo_password()?;
            let password = SudoPassword::new(typed)?;
            store.store(&password)?;
            println!("sudo password: stored");
        }
        SudoPasswordCommand::Status => {
            if store.is_stored()? {
                println!("sudo password: stored");
            } else {
                println!("sudo password: not set");
            }
        }
        SudoPasswordCommand::Clear => {
            store.clear()?;
            println!("sudo password: cleared");
        }
    }
    Ok(())
}

async fn run_command(
    command: Command,
    paths: &AtlasPaths,
    config: &Config,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::Setup { provider, base_url } => {
            run_setup(paths, provider, base_url)?;
            return Ok(());
        }
        Command::Autonomy { .. } | Command::SudoPassword { .. } => {
            // Handled locally before the daemon runtime starts.
            return Ok(());
        }
        Command::Ping => {
            let mut client = connect(paths, config).await?;
            client.ping().await?;
            println!("pong");
        }
        Command::Status
        | Command::Daemon {
            command: DaemonCommand::Status,
        } => {
            let mut client = connect(paths, config).await?;
            let status = client.status().await?;
            print_status(&status);
        }
        Command::Daemon {
            command: DaemonCommand::Stop,
        } => {
            let mut client = connect(paths, config).await?;
            client.shutdown().await?;
            println!("shutdown requested");
        }
    }
    Ok(())
}

async fn connect(paths: &AtlasPaths, config: &Config) -> Result<Client, ClientError> {
    let socket = paths.socket_file();
    Client::connect(&socket, config.protocol.max_message_bytes).await
}

fn print_status(status: &StatusInfo) {
    println!("daemon_version: {}", status.daemon_version);
    println!("protocol_version: {}", status.protocol_version);
    println!("pid: {}", status.pid);
    println!("state: {}", status.state.as_str());
    println!("schema_version: {}", status.schema_version);
    println!("started_at: {}", status.started_at);
    println!("uptime_seconds: {}", status.uptime_seconds);
}
