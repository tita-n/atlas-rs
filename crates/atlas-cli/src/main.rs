use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use atlas_cli::{Client, ClientError};
use atlas_core::config::{Config, ProviderConfig, ProviderKind};
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_core::protocol::StatusInfo;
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
    /// Manage the Atlas daemon
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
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
