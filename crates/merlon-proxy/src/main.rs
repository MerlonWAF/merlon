// SPDX-License-Identifier: Apache-2.0

//! The `merlon` binary.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use clap::{Parser, Subcommand, ValueEnum};
use merlon_config::ConfigStore;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, Parser)]
#[command(
    name = "merlon",
    version,
    about = "Merlon: a self-hosted, explainable web application firewall"
)]
struct Cli {
    /// Path to the main config file.
    #[arg(
        long,
        short,
        env = "MERLON_CONFIG",
        default_value = "config/merlon.toml",
        global = true
    )]
    config: PathBuf,

    /// Log output format. Logs go to stderr; stdout is reserved for decision events.
    #[arg(long, env = "MERLON_LOG_FORMAT", value_enum, default_value_t = LogFormat::Text, global = true)]
    log_format: LogFormat,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the proxy (the default).
    Run,
    /// Load and validate the config, then exit.
    CheckConfig,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.log_format);

    let store = match ConfigStore::load(&cli.config) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!(path = %cli.config.display(), error = %e, "config rejected");
            return ExitCode::FAILURE;
        }
    };

    match cli.command.unwrap_or(Command::Run) {
        Command::CheckConfig => {
            let cfg = store.current();
            println!(
                "config OK: {} upstream(s), {} route(s), mode {:?}",
                cfg.upstreams.len(),
                cfg.routes.len(),
                cfg.mode
            );
            ExitCode::SUCCESS
        }
        Command::Run => run(store),
    }
}

fn run(store: Arc<ConfigStore>) -> ExitCode {
    let cfg = store.current();
    let built = match merlon_proxy::build_server(Arc::clone(&store)) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(error = %e, "failed to start");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        listen = %cfg.server.listen,
        admin = %cfg.server.admin_listen,
        mode = ?cfg.mode,
        "merlon starting"
    );
    built.ready.store(true, Ordering::Release);
    built.server.run_forever()
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_env("MERLON_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    // `try_init` also routes Pingora's `log` records into tracing.
    let res = match format {
        LogFormat::Text => builder.finish().try_init(),
        LogFormat::Json => builder.json().finish().try_init(),
    };
    if let Err(e) = res {
        eprintln!("logging setup failed: {e}");
    }
}
