//! Command line: `init` creates the certificates and the account, `serve` runs the UI.

use std::{future::Future, io::Write, net::SocketAddr, path::PathBuf};

use burrow_server::{BoxError, config::Config};
use clap::{Parser, Subcommand};

use crate::server::{Server, init};

#[derive(Debug, Parser)]
#[command(
    name = "burrow-admin",
    version,
    about = "Local-network administration UI for the Burrow server (HTTPS, client certificate and password login)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create the admin CA (its key is never stored), the server certificate and key, the client
    /// certificate and key for the admin machine (in `client/`) and the admin account; print the
    /// initial password and the CA fingerprint once.
    Init {
        /// Path to the TOML configuration file of the Burrow server.
        #[arg(long)]
        config: PathBuf,
        /// Directory that receives `admin-ca.pem`, `admin-cert.pem`, `admin-key.pem`,
        /// `admin-auth.json` and `client/` (`admin-client.pem`, `admin-client.key`).
        #[arg(long)]
        state_dir: PathBuf,
        /// DNS name or IP address the admin browses to (repeat for several).
        #[arg(long = "san", required = true, num_args = 1.., action = clap::ArgAction::Append)]
        san: Vec<String>,
    },
    /// Run the admin UI (`init` must have run). Only local-network peers that present a client
    /// certificate from the admin CA are served, and they still log in with the password.
    Serve {
        /// Path to the TOML configuration file of the Burrow server.
        #[arg(long)]
        config: PathBuf,
        /// Directory holding what `init` created.
        #[arg(long)]
        state_dir: PathBuf,
        /// Address to listen on, for example `192.168.1.10:8444` or `0.0.0.0:8444`.
        #[arg(long)]
        listen: SocketAddr,
        /// Directory holding `ca.pem` and `ca.key`; enables the CA and enrollment pages.
        #[arg(long)]
        ca_dir: Option<PathBuf>,
    },
}

/// Run a command, writing what the admin asked for to `out`. `serve` returns when `shutdown`
/// completes.
///
/// # Errors
///
/// Fails when the command cannot run; the message never contains a secret.
pub async fn run(
    cli: Cli,
    out: &mut dyn Write,
    shutdown: impl Future<Output = ()>,
) -> Result<(), BoxError> {
    match cli.command {
        Command::Init {
            config,
            state_dir,
            san,
        } => {
            let report = init(&config, &state_dir, &san)?;
            let closing = if let Some(password) = &report.password {
                writeln!(out, "user: admin")?;
                writeln!(out, "initial password: {password}")?;
                "This is the only time the password is shown. It must be changed at the first login."
            } else {
                "The certificates were renewed. The existing password is unchanged and no password is printed."
            };
            writeln!(out, "admin CA sha256: {}", report.ca_fingerprint)?;
            writeln!(out, "client files: {}", report.client_dir.display())?;
            writeln!(
                out,
                "Copy admin-ca.pem and the client files to the admin machine, then delete admin-client.key from this server."
            )?;
            writeln!(out, "{closing}")?;
        }
        Command::Serve {
            config,
            state_dir,
            listen,
            ca_dir,
        } => {
            let server = Server::bind(Config::load(&config)?, &state_dir, listen, ca_dir).await?;
            writeln!(out, "listening https://{}", server.local_addr())?;
            out.flush()?;
            server.run(shutdown).await;
        }
    }
    Ok(())
}
