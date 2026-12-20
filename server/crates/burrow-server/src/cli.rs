//! Command line: `serve` runs the server; every other command is an administration
//! command run by the admin on the server host. Admin commands print what the admin asked
//! for to standard output and log nothing.

use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
};

use clap::{Parser, Subcommand};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    BoxError, admin,
    config::Config,
    logging,
    registry::{DeviceRecord, UserRecord, unix_now},
    server::Server,
};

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

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server (the registry must exist: run `init` first).
    Serve {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Create the registry database and nothing else.
    Init {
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
    /// Create the certificate authority (never overwrites) and print its fingerprint.
    Init {
        /// Directory that receives `ca.pem` and the private key `ca.key`.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Issue the server's TLS certificate.
    IssueServer {
        /// Directory holding `ca.pem` and `ca.key`.
        #[arg(long)]
        ca_dir: PathBuf,
        /// DNS name or IP address clients connect to (repeat for several).
        #[arg(long = "san", required = true, num_args = 1.., action = clap::ArgAction::Append)]
        san: Vec<String>,
        /// Directory that receives `server.pem` and `server.key`.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum UsersCommand {
    /// Create a user and set up their share.
    Add {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// User name (also the default share folder name).
        #[arg(long)]
        name: String,
        /// Existing folder for the user's photos (default: `<storage_root>/<name>`).
        #[arg(long)]
        share: Option<PathBuf>,
    },
    /// List users.
    List {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Disable a user and all of their devices, at once.
    Disable {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// User name.
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum EnrollCommand {
    /// Sign a device's certificate request after confirming its key.
    Sign {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Directory holding `ca.pem` and `ca.key`.
        #[arg(long)]
        ca_dir: PathBuf,
        /// The device's PEM certificate request.
        #[arg(long)]
        csr: PathBuf,
        /// The user the device belongs to.
        #[arg(long)]
        user: String,
        /// A name for the device, used as the certificate's common name.
        #[arg(long)]
        label: String,
        /// Where to write the PEM bundle (device certificate, then CA certificate).
        #[arg(long)]
        out: PathBuf,
        /// The request key fingerprint shown on the device. Required when standard input is
        /// not a terminal; on a terminal the command asks for it instead.
        #[arg(long)]
        confirm_key_fingerprint: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DevicesCommand {
    /// List devices.
    List {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Only the devices of this user.
        #[arg(long)]
        user: Option<String>,
    },
    /// Revoke a device, at once.
    Revoke {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Device certificate fingerprint (SHA-256, hexadecimal).
        #[arg(long)]
        fingerprint: String,
    },
}

/// Execute a parsed command line.
///
/// # Errors
///
/// Returns the failure to report to the user.
pub async fn run(cli: Cli) -> Result<(), BoxError> {
    match cli.command {
        Command::Serve { config } => serve(&config).await,
        command => {
            let stdin = io::stdin();
            let interactive = stdin.is_terminal();
            execute(
                command,
                &mut io::stdout().lock(),
                &mut stdin.lock(),
                interactive,
            )
        }
    }
}

/// Run an administration command. `input` and `interactive` serve the confirmation prompt of
/// `enroll sign`; `serve` is not an administration command and is handled by [`run`].
///
/// # Errors
///
/// Returns the failure to report to the admin.
pub fn execute(
    command: Command,
    out: &mut impl Write,
    input: &mut impl BufRead,
    interactive: bool,
) -> Result<(), BoxError> {
    match command {
        Command::Serve { .. } => Err("`serve` is not an administration command".into()),
        Command::Init { config } => {
            admin::init(&Config::load(&config)?)?;
            writeln!(out, "registry created")?;
            Ok(())
        }
        Command::Ca(CaCommand::Init { dir }) => {
            let fingerprint = admin::ca_init(&dir)?;
            writeln!(out, "CA created in {}", dir.display())?;
            writeln!(out, "CA certificate fingerprint (SHA-256): {fingerprint}")?;
            writeln!(
                out,
                "Compare it with the fingerprint shown on each device before trusting it."
            )?;
            Ok(())
        }
        Command::Ca(CaCommand::IssueServer {
            ca_dir,
            san,
            out: dir,
        }) => {
            admin::issue_server(&ca_dir, &san, &dir)?;
            writeln!(
                out,
                "server certificate and key written to {}",
                dir.display()
            )?;
            Ok(())
        }
        Command::Users(command) => users(command, out),
        Command::Enroll(EnrollCommand::Sign {
            config,
            ca_dir,
            csr,
            user,
            label,
            out: bundle,
            confirm_key_fingerprint,
        }) => {
            let enrollment =
                admin::Enrollment::prepare(&Config::load(&config)?, &ca_dir, &csr, &user, &label)?;
            // The request key's fingerprint is not shown before the admin has confirmed it: a
            // confirmation that was copied from this program's own output would prove nothing.
            confirm_key(
                enrollment.key_fingerprint(),
                confirm_key_fingerprint.as_deref(),
                interactive,
                input,
                &mut io::stderr(),
            )?;
            writeln!(
                out,
                "request key fingerprint (SHA-256): {}",
                enrollment.key_fingerprint()
            )?;
            let enrolled = enrollment.sign(&bundle)?;
            writeln!(out, "bundle written to {}", bundle.display())?;
            writeln!(
                out,
                "device certificate fingerprint (SHA-256): {}",
                enrolled.device_fingerprint
            )?;
            writeln!(out, "valid until {}", format_time(enrolled.expires_at))?;
            Ok(())
        }
        Command::Devices(DevicesCommand::List { config, user }) => {
            let devices = admin::devices_list(&Config::load(&config)?, user.as_deref())?;
            print_devices(out, &devices, unix_now())?;
            Ok(())
        }
        Command::Devices(DevicesCommand::Revoke {
            config,
            fingerprint,
        }) => {
            admin::devices_revoke(&Config::load(&config)?, &fingerprint)?;
            writeln!(out, "device revoked")?;
            Ok(())
        }
    }
}

fn users(command: UsersCommand, out: &mut impl Write) -> Result<(), BoxError> {
    match command {
        UsersCommand::Add {
            config,
            name,
            share,
        } => {
            let (name, share) = admin::users_add(&Config::load(&config)?, &name, share.as_deref())?;
            writeln!(out, "user {name} added; share {}", share.display())?;
        }
        UsersCommand::List { config } => {
            print_users(out, &admin::users_list(&Config::load(&config)?)?)?
        }
        UsersCommand::Disable { config, name } => {
            let changed = admin::users_disable(&Config::load(&config)?, &name)?;
            writeln!(
                out,
                "{}",
                if changed {
                    "user disabled"
                } else {
                    "user was already disabled"
                }
            )?;
        }
    }
    Ok(())
}

fn print_users(out: &mut impl Write, users: &[UserRecord]) -> io::Result<()> {
    writeln!(out, "ID\tNAME\tSTATUS\tSHARE")?;
    for user in users {
        let status = if user.disabled_at.is_some() {
            "disabled"
        } else {
            "active"
        };
        writeln!(
            out,
            "{}\t{}\t{status}\t{}",
            user.id, user.name, user.share_path
        )?;
    }
    Ok(())
}

fn print_devices(out: &mut impl Write, devices: &[DeviceRecord], now: i64) -> io::Result<()> {
    writeln!(out, "FINGERPRINT\tUSER\tLABEL\tSTATUS\tEXPIRES")?;
    for device in devices {
        let status = if device.revoked_at.is_some() {
            "revoked"
        } else if device.expires_at <= now {
            "expired"
        } else if device.user_disabled_at.is_some() {
            // Refused at every handshake and request, so it must not read as "active".
            "user disabled"
        } else {
            "active"
        };
        writeln!(
            out,
            "{}\t{}\t{}\t{status}\t{}",
            device.fingerprint,
            device.user_name,
            device.label,
            format_time(device.expires_at)
        )?;
    }
    Ok(())
}

fn format_time(unix: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| unix.to_string())
}

/// Spaces, colons and case do not matter when comparing fingerprints typed by a person.
fn canonical_fingerprint(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_lowercase()
}

/// Make the admin confirm the request key: with the flag when there is no terminal, by typing
/// the fingerprint shown on the device when there is one. There is no way to skip it.
///
/// The prompt goes to `prompt` (standard error), never to the command's output, and the
/// computed fingerprint is revealed only when a typed confirmation did not match: showing it
/// first would let the admin copy it instead of reading it from the device.
fn confirm_key(
    computed: &str,
    flag: Option<&str>,
    interactive: bool,
    input: &mut impl BufRead,
    prompt: &mut impl Write,
) -> Result<(), BoxError> {
    let (answer, typed) = match flag {
        Some(flag) => (flag.to_owned(), false),
        None if interactive => {
            write!(
                prompt,
                "Type the fingerprint shown on the device to confirm: "
            )?;
            prompt.flush()?;
            let mut line = String::new();
            input.read_line(&mut line)?;
            (line, true)
        }
        None => {
            return Err("standard input is not a terminal: pass --confirm-key-fingerprint <hex> with the fingerprint shown on the device".into());
        }
    };
    if canonical_fingerprint(&answer) == computed {
        Ok(())
    } else if typed {
        Err(format!(
            "the typed fingerprint does not match the request key (it is {computed}); nothing was signed"
        )
        .into())
    } else {
        Err("the confirmed fingerprint does not match the request key; nothing was signed".into())
    }
}

async fn serve(path: &Path) -> Result<(), BoxError> {
    let config = Config::load(path)?;
    logging::init(config.log_level);
    let server = Server::bind(&config).await?;
    server.run(shutdown_signal()).await;
    Ok(())
}

/// Completes on Ctrl-C or SIGTERM.
pub async fn shutdown_signal() {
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

    const SHOWN: &str = "ab12";

    /// The result, and what was written to the prompt (standard error).
    fn confirm(
        flag: Option<&str>,
        interactive: bool,
        typed: &str,
    ) -> (Result<(), BoxError>, String) {
        let mut prompt = Vec::new();
        let result = confirm_key(
            SHOWN,
            flag,
            interactive,
            &mut io::Cursor::new(typed.to_owned()),
            &mut prompt,
        );
        (result, String::from_utf8(prompt).unwrap())
    }

    #[test]
    fn the_flag_must_equal_the_computed_fingerprint() {
        assert!(confirm(Some("ab12"), false, "").0.is_ok());
        assert!(
            confirm(Some("AB:12 "), false, "").0.is_ok(),
            "case, colons and spaces do not matter"
        );
        assert!(confirm(Some("ab13"), false, "").0.is_err());
        assert!(confirm(Some(""), false, "").0.is_err());
        // The flag also wins on a terminal: no prompt is shown.
        let (result, shown) = confirm(Some("ab12"), true, "");
        assert!(result.is_ok() && shown.is_empty());
    }

    #[test]
    fn without_a_flag_and_without_a_terminal_there_is_no_way_to_confirm() {
        let (result, _) = confirm(None, false, "ab12\n");
        let err = result.unwrap_err().to_string();
        assert!(err.contains("--confirm-key-fingerprint"), "{err}");
    }

    #[test]
    fn on_a_terminal_the_admin_types_the_fingerprint() {
        let (result, shown) = confirm(None, true, "ab12\n");
        assert!(result.is_ok());
        assert!(shown.contains("confirm"), "{shown}");
        assert!(
            !shown.contains(SHOWN),
            "the computed fingerprint must not be shown before it is typed: {shown}"
        );
        assert!(
            confirm(None, true, "yes\n").0.is_err(),
            "a bare yes is not a confirmation"
        );
        assert!(
            confirm(None, true, "").0.is_err(),
            "end of input is not a confirmation"
        );
    }

    #[test]
    fn the_computed_fingerprint_appears_only_after_a_typed_mismatch() {
        let (result, prompt) = confirm(None, true, "ffff\n");
        let err = result.unwrap_err().to_string();
        assert!(err.contains(SHOWN), "{err}");
        assert!(!prompt.contains(SHOWN), "{prompt}");
        // A flag that does not match, with no terminal involved, reveals nothing.
        let err = confirm(Some("ffff"), false, "").0.unwrap_err().to_string();
        assert!(!err.contains(SHOWN), "{err}");
        // A confirmation with the flag never prompts at all.
        assert!(confirm(Some(SHOWN), true, "").1.is_empty());
    }

    #[test]
    fn every_admin_command_parses() {
        for args in [
            &["init", "--config", "c"][..],
            &["ca", "init", "--dir", "d"],
            &[
                "ca",
                "issue-server",
                "--ca-dir",
                "d",
                "--san",
                "a",
                "--san",
                "b",
                "--out",
                "o",
            ],
            &[
                "ca",
                "issue-server",
                "--ca-dir",
                "d",
                "--san",
                "a",
                "b",
                "--out",
                "o",
            ],
            &[
                "users", "add", "--config", "c", "--name", "n", "--share", "s",
            ],
            &["users", "add", "--config", "c", "--name", "n"],
            &["users", "list", "--config", "c"],
            &["users", "disable", "--config", "c", "--name", "n"],
            &[
                "enroll", "sign", "--config", "c", "--ca-dir", "d", "--csr", "r", "--user", "u",
                "--label", "l", "--out", "o",
            ],
            &[
                "enroll",
                "sign",
                "--config",
                "c",
                "--ca-dir",
                "d",
                "--csr",
                "r",
                "--user",
                "u",
                "--label",
                "l",
                "--out",
                "o",
                "--confirm-key-fingerprint",
                "ab",
            ],
            &["devices", "list", "--config", "c"],
            &["devices", "list", "--config", "c", "--user", "u"],
            &["devices", "revoke", "--config", "c", "--fingerprint", "ab"],
        ] {
            let mut full = vec!["burrow-server"];
            full.extend_from_slice(args);
            Cli::try_parse_from(&full).unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
    }

    #[test]
    fn there_is_no_blanket_yes_flag() {
        let err = Cli::try_parse_from([
            "burrow-server",
            "enroll",
            "sign",
            "--config",
            "c",
            "--ca-dir",
            "d",
            "--csr",
            "r",
            "--user",
            "u",
            "--label",
            "l",
            "--out",
            "o",
            "--yes",
        ])
        .unwrap_err();
        assert!(err.to_string().contains("--yes"));
    }

    #[test]
    fn serve_is_not_an_administration_command() {
        let command = Command::Serve {
            config: PathBuf::from("c"),
        };
        let err = execute(
            command,
            &mut Vec::new(),
            &mut io::Cursor::new(Vec::new()),
            false,
        );
        assert!(err.is_err());
    }

    #[test]
    fn listings_show_status_and_expiry() {
        let users = [
            UserRecord {
                id: 1,
                name: "alice".into(),
                share_path: "/a".into(),
                disabled_at: None,
            },
            UserRecord {
                id: 2,
                name: "bob".into(),
                share_path: "/b".into(),
                disabled_at: Some(5),
            },
        ];
        let mut out = Vec::new();
        print_users(&mut out, &users).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("1\talice\tactive\t/a") && text.contains("2\tbob\tdisabled\t/b"),
            "{text}"
        );

        let device = |fp: &str, revoked: Option<i64>, expires: i64| DeviceRecord {
            fingerprint: fp.into(),
            user_name: "alice".into(),
            label: "phone".into(),
            issued_at: 0,
            expires_at: expires,
            revoked_at: revoked,
            user_disabled_at: None,
        };
        let mut out = Vec::new();
        print_devices(
            &mut out,
            &[
                device("aa", None, 100),
                device("bb", Some(1), 100),
                device("cc", None, 5),
            ],
            10,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("aa\talice\tphone\tactive\t1970-01-01T00:01:40Z"),
            "{text}"
        );
        assert!(
            text.contains("bb\t") && text.contains("\trevoked\t") && text.contains("\texpired\t"),
            "{text}"
        );
    }

    #[test]
    fn devices_of_a_disabled_user_are_not_shown_as_active() {
        let device = |revoked: Option<i64>, expires: i64| DeviceRecord {
            fingerprint: "aa".into(),
            user_name: "bob".into(),
            label: "phone".into(),
            issued_at: 0,
            expires_at: expires,
            revoked_at: revoked,
            user_disabled_at: Some(7),
        };
        let status_of = |record: DeviceRecord| {
            let mut out = Vec::new();
            print_devices(&mut out, &[record], 10).unwrap();
            let text = String::from_utf8(out).unwrap();
            text.lines()
                .nth(1)
                .unwrap()
                .split('\t')
                .nth(3)
                .unwrap()
                .to_owned()
        };
        // The user is disabled, so the device is refused although it is neither revoked nor
        // expired.
        assert_eq!(status_of(device(None, 100)), "user disabled");
        // A revoked or expired device keeps its own, more specific status.
        assert_eq!(status_of(device(Some(1), 100)), "revoked");
        assert_eq!(status_of(device(None, 5)), "expired");
    }

    #[test]
    fn an_unrepresentable_time_is_printed_as_a_number() {
        assert_eq!(format_time(i64::MAX), i64::MAX.to_string());
    }

    #[tokio::test]
    async fn logging_init_is_idempotent() {
        logging::init(crate::config::LogLevel::Error);
        logging::init(crate::config::LogLevel::Debug);
    }
}
