//! Command line: `serve` runs the server; the other commands are placeholders
//! until the certificate authority and user management land.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use crate::{BoxError, config::Config, logging, server::Server};

#[derive(Debug, Parser)]
#[command(
    name = "burrow-server",
    version,
    about = "Self-hosted photo sync server (mTLS only)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Arguments of commands that are not implemented yet; accepted so the command
/// itself can say so instead of failing on flags.
#[derive(Debug, clap::Args)]
pub struct Pending {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    args: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server.
    Serve {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Certificate authority management.
    #[command(subcommand)]
    Ca(CaCommand),
    /// User management.
    #[command(subcommand)]
    Users(UsersCommand),
    /// Device enrollment.
    #[command(subcommand)]
    Enroll(EnrollCommand),
    /// Device management.
    #[command(subcommand)]
    Devices(DevicesCommand),
}

#[derive(Debug, Subcommand)]
pub enum CaCommand {
    /// Create the certificate authority.
    Init(Pending),
}

#[derive(Debug, Subcommand)]
pub enum UsersCommand {
    /// Create a user.
    Add(Pending),
    /// List users.
    List(Pending),
    /// Disable a user and all of its devices.
    Disable(Pending),
}

#[derive(Debug, Subcommand)]
pub enum EnrollCommand {
    /// Sign a device's certificate request.
    Sign(Pending),
}

#[derive(Debug, Subcommand)]
pub enum DevicesCommand {
    /// List devices.
    List(Pending),
    /// Revoke a device.
    Revoke(Pending),
}

/// Execute a parsed command line.
///
/// # Errors
///
/// Returns the failure to report to the user; commands that do not exist yet fail with a clear message.
pub async fn run(cli: Cli) -> Result<(), BoxError> {
    match cli.command {
        Command::Serve { config } => serve(&config).await,
        Command::Ca(_) => not_implemented("ca init"),
        Command::Users(UsersCommand::Add(_)) => not_implemented("users add"),
        Command::Users(UsersCommand::List(_)) => not_implemented("users list"),
        Command::Users(UsersCommand::Disable(_)) => not_implemented("users disable"),
        Command::Enroll(_) => not_implemented("enroll sign"),
        Command::Devices(DevicesCommand::List(_)) => not_implemented("devices list"),
        Command::Devices(DevicesCommand::Revoke(_)) => not_implemented("devices revoke"),
    }
}

fn not_implemented(command: &str) -> Result<(), BoxError> {
    Err(format!("`{command}` is not implemented yet").into())
}

async fn serve(path: &Path) -> Result<(), BoxError> {
    let config = Config::load(path)?;
    logging::init(config.log_level);
    let server = Server::bind(&config).await?;
    server.run(shutdown_signal()).await;
    Ok(())
}

/// Completes on Ctrl-C or SIGTERM.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).expect("install the SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn serve_parses_its_config_path() {
        let cli = Cli::try_parse_from(["burrow-server", "serve", "--config", "/etc/burrow.toml"])
            .unwrap();
        assert!(
            matches!(cli.command, Command::Serve { config } if config == Path::new("/etc/burrow.toml"))
        );
    }

    #[tokio::test]
    async fn logging_init_is_idempotent() {
        logging::init(crate::config::LogLevel::Error);
        logging::init(crate::config::LogLevel::Debug);
    }
}
