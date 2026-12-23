use std::process::ExitCode;

use atlas_cli::{Client, ClientError};
use atlas_core::config::Config;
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
    /// Manage the Atlas daemon
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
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
    let config = Config::load(&paths.config_file())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(run_command(cli.command, &paths, &config))?;
    Ok(())
}

async fn run_command(
    command: Command,
    paths: &AtlasPaths,
    config: &Config,
) -> Result<(), ClientError> {
    let socket = paths.socket_file();
    let mut client = Client::connect(&socket, config.protocol.max_message_bytes).await?;
    match command {
        Command::Ping => {
            client.ping().await?;
            println!("pong");
        }
        Command::Status
        | Command::Daemon {
            command: DaemonCommand::Status,
        } => {
            let status = client.status().await?;
            print_status(&status);
        }
        Command::Daemon {
            command: DaemonCommand::Stop,
        } => {
            client.shutdown().await?;
            println!("shutdown requested");
        }
    }
    Ok(())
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
