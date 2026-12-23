use std::process::ExitCode;

use atlas_core::config::Config;
use atlas_core::logging::init_logging;
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_daemon::Daemon;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("atlas-daemon: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let paths = AtlasPaths::resolve(&XdgEnv::from_env())?;
    let config = Config::load(&paths.config_file())?;
    paths.ensure_private_dirs()?;
    init_logging(config.logging.level)?;

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        pid = std::process::id(),
        "starting atlas daemon"
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let daemon = Daemon::bind(&paths, config)?;
        tracing::info!(socket = %paths.socket_file().display(), "daemon listening");
        daemon.serve().await
    })?;
    Ok(())
}
