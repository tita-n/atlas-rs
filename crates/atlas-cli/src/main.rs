use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use atlas_cli::{Client, ClientError};
use atlas_core::config::{Config, FallbackProviderConfig, ProviderConfig, ProviderKind};
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_core::protocol::{MemoryRequest, MemoryResult, StatusInfo};
use atlas_guard::autonomy::AutonomyLevel;
use atlas_guard::autonomy_store::{AutonomyChange, AutonomyStore, EvidenceState};
use atlas_guard::sudo_password::{SudoPassword, SudoPasswordStore};
use atlas_memory::load_or_create_personality;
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
    /// Send one turn to the Atlas daemon and print its answer
    Ask {
        /// User message for this turn
        message: String,
        /// Categories approved once for this ask when autonomy is scoped
        #[arg(long, value_delimiter = ',')]
        task_scope: Vec<String>,
    },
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
        /// Model identifier (also used for models.dev context lookup)
        #[arg(long)]
        model: Option<String>,
        /// Optional fallback provider preset
        #[arg(long, value_enum)]
        fallback_provider: Option<ProviderChoice>,
        /// Optional fallback provider API key
        #[arg(long)]
        fallback_api_key: Option<String>,
        /// Optional fallback provider base URL
        #[arg(long)]
        fallback_base_url: Option<String>,
        /// Optional fallback model identifier
        #[arg(long)]
        fallback_model: Option<String>,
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
    /// View, edit, or delete remembered facts/corrections, or import old Atlas memory
    Memory {
        #[command(subcommand)]
        command: MemoryCommand,
    },
    /// Show or locate the editable personality file
    Personality {
        #[command(subcommand)]
        command: PersonalityCommand,
    },
    /// Manage the Atlas daemon
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
}

#[derive(Debug, Subcommand)]
enum PersonalityCommand {
    /// Create the personality file if needed and print its path
    Path,
    /// Print the current personality text
    Show,
}

#[derive(Debug, Subcommand)]
enum MemoryCommand {
    /// List remembered facts and corrections
    List,
    /// Edit a fact's key and value
    EditFact {
        /// Fact id shown by `atlas memory list`
        id: i64,
        /// Replacement category/key
        #[arg(long)]
        key: String,
        /// Replacement fact text
        #[arg(long)]
        value: String,
    },
    /// Delete a fact
    DeleteFact {
        /// Fact id shown by `atlas memory list`
        id: i64,
    },
    /// Edit a standing correction
    EditCorrection {
        /// Correction id shown by `atlas memory list`
        id: i64,
        /// Replacement instruction
        #[arg(long)]
        correction: String,
    },
    /// Delete a standing correction
    DeleteCorrection {
        /// Correction id shown by `atlas memory list`
        id: i64,
    },
    /// Import facts, corrections, and messages from an old Atlas SQLite database
    Import {
        /// Path to the old Atlas database file
        path: std::path::PathBuf,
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
        Command::Setup {
            provider,
            base_url,
            model,
            fallback_provider,
            fallback_api_key,
            fallback_base_url,
            fallback_model,
        } => {
            run_setup(
                &paths,
                provider,
                base_url,
                model,
                FallbackSetupOptions {
                    provider: fallback_provider,
                    api_key: fallback_api_key,
                    base_url: fallback_base_url,
                    model: fallback_model,
                },
            )?;
        }
        Command::Autonomy { command } => {
            run_autonomy(&paths, command)?;
        }
        Command::SudoPassword { command } => {
            run_sudo_password(command)?;
        }
        Command::Personality { command } => {
            run_personality(&paths, command)?;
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
    model: Option<String>,
    fallback_options: FallbackSetupOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    let FallbackSetupOptions {
        provider: fallback_provider,
        api_key: fallback_api_key,
        base_url: fallback_base_url,
        model: fallback_model,
    } = fallback_options;
    paths.ensure_private_dirs()?;
    let mut config = Config::load(&paths.config_file())?;
    let api_key = read_api_key()?.trim().to_owned();
    if api_key.is_empty() {
        return Err("API key is required".into());
    }
    let kind = provider
        .map(ProviderKind::from)
        .unwrap_or_else(|| infer_provider(&api_key));
    let fallback = if fallback_provider.is_some()
        || fallback_api_key.is_some()
        || fallback_base_url.is_some()
        || fallback_model.is_some()
    {
        let key = fallback_api_key
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or("--fallback-api-key is required when configuring a fallback")?;
        let fallback_kind = fallback_provider
            .map(ProviderKind::from)
            .unwrap_or_else(|| infer_provider(&key));
        Some(FallbackProviderConfig {
            kind: fallback_kind,
            api_key: key,
            base_url: fallback_base_url
                .map(|url| url.trim().to_owned())
                .filter(|url| !url.is_empty()),
            model: fallback_model
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
        })
    } else {
        None
    };
    config.provider = Some(ProviderConfig {
        kind,
        api_key,
        base_url: base_url
            .map(|url| url.trim().to_owned())
            .filter(|url| !url.is_empty()),
        model: model
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        fallback,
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

struct FallbackSetupOptions {
    provider: Option<ProviderChoice>,
    api_key: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
}

async fn run_command(
    command: Command,
    paths: &AtlasPaths,
    config: &Config,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::Setup {
            provider,
            base_url,
            model,
            fallback_provider,
            fallback_api_key,
            fallback_base_url,
            fallback_model,
        } => {
            run_setup(
                paths,
                provider,
                base_url,
                model,
                FallbackSetupOptions {
                    provider: fallback_provider,
                    api_key: fallback_api_key,
                    base_url: fallback_base_url,
                    model: fallback_model,
                },
            )?;
            return Ok(());
        }
        Command::Autonomy { .. } | Command::SudoPassword { .. } | Command::Personality { .. } => {
            // Handled locally before the daemon runtime starts.
            return Ok(());
        }
        Command::Ping => {
            let mut client = connect(paths, config).await?;
            client.ping().await?;
            println!("pong");
        }
        Command::Ask {
            message,
            task_scope,
        } => {
            let mut client = connect(paths, config).await?;
            let scope = if task_scope.is_empty() {
                None
            } else {
                Some(task_scope)
            };
            let result = client.ask_with_scope(&message, scope).await?;
            println!("{}", result.answer);
            println!(
                "stored: facts={} corrections={}",
                result.facts_stored, result.corrections_stored
            );
        }
        Command::Memory { command } => {
            let request = memory_request(command);
            let mut client = connect(paths, config).await?;
            let result = client.memory(request).await?;
            print_memory_result(result);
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

fn memory_request(command: MemoryCommand) -> MemoryRequest {
    match command {
        MemoryCommand::List => MemoryRequest::List,
        MemoryCommand::EditFact { id, key, value } => MemoryRequest::EditFact { id, key, value },
        MemoryCommand::DeleteFact { id } => MemoryRequest::DeleteFact { id },
        MemoryCommand::EditCorrection { id, correction } => {
            MemoryRequest::EditCorrection { id, correction }
        }
        MemoryCommand::DeleteCorrection { id } => MemoryRequest::DeleteCorrection { id },
        MemoryCommand::Import { path } => MemoryRequest::Import {
            path: path.to_string_lossy().into_owned(),
        },
    }
}

fn print_memory_result(result: MemoryResult) {
    match result {
        MemoryResult::List { facts, corrections } => {
            println!("facts: {}", facts.len());
            for fact in facts {
                println!("fact #{} [{}]: {}", fact.id, fact.key, fact.value);
            }
            println!("corrections: {}", corrections.len());
            for correction in corrections {
                println!("correction #{}: {}", correction.id, correction.correction);
            }
        }
        MemoryResult::FactUpdated(fact) => {
            println!("fact #{} [{}]: {}", fact.id, fact.key, fact.value);
        }
        MemoryResult::FactDeleted { id } => println!("fact #{id} deleted"),
        MemoryResult::CorrectionUpdated(correction) => {
            println!("correction #{}: {}", correction.id, correction.correction);
        }
        MemoryResult::CorrectionDeleted { id } => println!("correction #{id} deleted"),
        MemoryResult::Imported {
            messages,
            facts,
            corrections,
            skipped,
        } => println!(
            "imported messages={messages} facts={facts} corrections={corrections} skipped={skipped}"
        ),
    }
}

fn run_personality(
    paths: &AtlasPaths,
    command: PersonalityCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    paths.ensure_private_dirs()?;
    let path = paths.personality_file();
    let personality = load_or_create_personality(&path)?;
    match command {
        PersonalityCommand::Path => println!("{}", path.display()),
        PersonalityCommand::Show => println!("{personality}"),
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
