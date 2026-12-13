//! `rpmfl` — piekstra-family CLI for the Real Property Management (AppFolio)
//! owner portal.
//!
//! Conforms to piekstra-cli/1. Read-only today: every command observes, none
//! mutate. Writes (contributions, approvals) are deliberately out of scope.

mod account;
mod auth;
mod client;
mod commands;
mod config;
mod credentials;
mod dates;
mod diag;
mod mcp;
mod profiles;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use pk_cli_auth::password_guard::RetryArgs;
use pk_cli_auth::reset::{Reset, ResetArgs};
use pk_cli_auth::{KeyArgs, LogoutArgs, SetCredentialArgs};
use pk_cli_config::profile::command::ProfilesCommand;
use pk_cli_config::profile::ProfileArg;
use pk_cli_config::ConfigStore;
use pk_cli_core::info::{AuthInfo, CliInfo};
use pk_cli_core::{output, CliError, CommonArgs};
use pk_cli_selfupdate::{SelfUpdateArgs, Updater};

use account::{named, Account};
use auth::{PortalLoginArgs, StatusArgs};
use commands::{api, bills, documents, misc, properties, summary, transactions, Ctx};
use config::{Config, Settings};
use credentials::Store;
use dates::RangeArgs;

/// The binary, its vault and its keychain service (`piekstra.rpmfl`).
pub const BIN: &str = "rpmfl";
const REPO: &str = "property-toolbelt/rpm-fl-cli";

/// Real Property Management owner portal from the command line — properties,
/// ledger, documents, and statements. Unofficial.
///
/// Each portal login is a profile, and every command that reads an account names one
/// with `--profile <NAME>`.
#[derive(Parser, Debug)]
#[command(name = BIN, version, about, long_about = None)]
struct Cli {
    #[command(flatten)]
    common: CommonArgs,

    #[command(flatten)]
    profile: ProfileArg,

    /// Per-request timeout in seconds (default 45; `config set timeout_secs`
    /// makes a different budget stick).
    #[arg(
        long,
        global = true,
        value_name = "SECS",
        env = "RPMFL_TIMEOUT",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    timeout: Option<u64>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Portal login, session status, and credential management.
    #[command(subcommand)]
    Auth(AuthCmd),
    /// The profiles, one for each portal login: list, add, rename, remove, adopt,
    /// leftovers. `--profile` picks one for a command.
    #[command(subcommand)]
    Profiles(ProfilesCommand),
    /// Non-secret settings.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Portfolio overview for a period: cash in/out, disbursements, unpaid bills.
    Summary(RangeArgs),
    /// Owned properties: addresses, units, leases, occupancy.
    #[command(subcommand)]
    Properties(properties::Cmd),
    /// Ownership records: who owns what, and in what share.
    Ownerships,
    /// Owner ledger: cash in, cash out, disbursements.
    #[command(subcommand)]
    Transactions(transactions::Cmd),
    /// Rent charged to tenants, with outstanding balances.
    Charges(RangeArgs),
    /// Unpaid bills charged against the portfolio.
    #[command(subcommand)]
    Bills(bills::Cmd),
    /// Shared documents: 1099s, W-9s, management agreements.
    #[command(subcommand)]
    Documents(documents::Cmd),
    /// Published owner statement packets.
    Statements {
        /// Maximum packets to return.
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Estimates and other decisions awaiting your approval.
    Approvals {
        /// Page number (1-based).
        #[arg(long, default_value_t = 1)]
        page: u32,
    },
    /// Documents waiting on your signature.
    Forms,
    /// Raw portal API passthrough.
    Api(api::ApiArgs),
    /// Serve read-only tools to Claude and other MCP clients, for the login of
    /// --profile (listing the tools needs none).
    ///
    /// Over stdio for Claude Code and Claude Desktop, or with --http on
    /// 127.0.0.1 for your own Cloudflare Worker (claude.ai on the web and
    /// mobile). No tool can approve, sign, pay or change anything at the portal.
    Mcp(pk_cli_mcp::McpArgs),
    /// Update to the latest release from GitHub.
    SelfUpdate(SelfUpdateArgs),
    /// Print a shell completion script.
    Completions { shell: Shell },
    /// Machine-readable capability discovery (cli-info/v1).
    Info,
}

#[derive(Subcommand, Debug)]
enum AuthCmd {
    /// Log in to the portal, clearing two-factor if the device isn't trusted.
    Login(PortalLoginArgs),
    /// Report credential and session state (auth-status/v1).
    Status(StatusArgs),
    /// Send the stored password once more, after a try that did not sign in stopped
    /// every command from doing so (auth-retry/v1). Asks first.
    Retry(RetryArgs),
    /// Clear the cached session; --forget also removes the stored password, device
    /// token and parked login of this profile, and the `rpmfl mcp --http` bearer token.
    Logout(LogoutArgs),
    /// Store the password without sending it (rotation / headless setup).
    SetCredential(SetCredentialArgs),
    /// Read every keychain item this profile's commands can need, and say what the
    /// keychain did (auth-key/v1). Run it at the screen after an update and answer each
    /// dialog with Always Allow, so that none is left for a run nobody watches.
    Key(KeyArgs),
    /// Remove every entry of the vault and its key, of every profile, and the keychain
    /// items from before profiles (auth-reset/v1): for a key that is lost.
    Reset(ResetArgs),
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Print the resolved config file path.
    Path,
    /// Show the effective configuration.
    Show,
    /// Set a config key: timeout_secs for every profile, or base_url and username for
    /// the one of --profile.
    Set { key: String, value: String },
    /// Remove a config key.
    Unset { key: String },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(&cli) {
        std::process::exit(output::fail(&e, cli.common.json));
    }
    if let Some(code) = EXIT_CODE.get() {
        std::process::exit(*code);
    }
}

/// The exit code of a command that printed its own failure (`auth key`), set before
/// `run` returns, so it ends with every lock and guard dropped.
static EXIT_CODE: std::sync::OnceLock<i32> = std::sync::OnceLock::new();

fn run(cli: &Cli) -> Result<(), CliError> {
    // Before the config is read: listing the tools touches no file, and a bad
    // config must not stop the server from answering with a usable error.
    if let Command::Mcp(args) = &cli.command {
        return pk_cli_mcp::run(args, mcp::tools(cli.profile.profile.clone(), cli.timeout)?);
    }
    let config = ConfigStore::new(BIN);
    let common = &cli.common;
    if let (Some(_), Some(command)) = (&cli.profile.profile, profile_free(&cli.command)) {
        return Err(CliError::Usage(format!(
            "`{BIN} {command}` acts on no profile, so it takes no --profile"
        )));
    }
    let read = |command: &dyn Fn(&Ctx) -> Result<(), CliError>| as_profile(cli, &config, command);
    match &cli.command {
        Command::Auth(AuthCmd::Reset(args)) => reset(common, args, &config),
        Command::Auth(cmd) => read(&|ctx| auth_cmd(ctx, cmd)),
        Command::Profiles(cmd) => pk_cli_config::profile::command::run(
            cmd,
            &profiles::Host {
                config: &config,
                store: &Store::open()?,
            },
            common,
        ),
        Command::Config(cmd) => config_cmd(cli, cmd, &config),
        Command::Summary(range) => read(&|ctx| summary::run(ctx, range)),
        Command::Properties(cmd) => read(&|ctx| properties::run(ctx, cmd)),
        Command::Ownerships => read(&misc::ownerships),
        Command::Transactions(cmd) => read(&|ctx| transactions::run(ctx, cmd)),
        Command::Charges(range) => read(&|ctx| misc::charges(ctx, range)),
        Command::Bills(cmd) => read(&|ctx| bills::run(ctx, cmd)),
        Command::Documents(cmd) => read(&|ctx| documents::run(ctx, cmd)),
        Command::Statements { limit } => read(&|ctx| misc::statements(ctx, *limit)),
        Command::Approvals { page } => read(&|ctx| misc::approvals(ctx, *page)),
        Command::Forms => read(&misc::forms),
        Command::Api(args) => read(&|ctx| api::run(ctx, args)),
        Command::Mcp(_) => unreachable!("served before the config is read"),
        Command::SelfUpdate(args) => Updater {
            repo: REPO.into(),
            binary: BIN.into(),
            target: env!("BUILD_TARGET").into(),
            current: env!("CARGO_PKG_VERSION").into(),
        }
        .run_noting(
            args,
            common.json,
            common.quiet,
            &pk_cli_mcp::restart_note(BIN),
        ),
        Command::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), BIN, &mut std::io::stdout());
            Ok(())
        }
        Command::Info => {
            let info = CliInfo::new(
                BIN,
                env!("CARGO_PKG_VERSION"),
                &format!("https://github.com/{REPO}"),
                AuthInfo {
                    required: true,
                    method: "password".into(),
                    login_hint: Some(format!("{BIN} auth login --profile <NAME>")),
                },
                &[
                    "profiles",
                    "summary",
                    "properties",
                    "ownerships",
                    "transactions",
                    "charges",
                    "bills",
                    "documents",
                    "statements",
                    "approvals",
                    "forms",
                    "api",
                    "mcp",
                ],
            )
            .with_profiles(&[pk_cli_documents::PROFILE]);
            output::json(&serde_json::to_value(&info).unwrap());
            Ok(())
        }
    }
}

/// The command, when it acts on no profile and so refuses `--profile`. `config set|unset
/// timeout_secs` refuses it in [`change`].
fn profile_free(command: &Command) -> Option<&'static str> {
    match command {
        Command::Profiles(_) => Some("profiles"),
        Command::SelfUpdate(_) => Some("self-update"),
        Command::Completions { .. } => Some("completions"),
        Command::Info => Some("info"),
        Command::Auth(AuthCmd::Reset(_)) => Some("auth reset"),
        Command::Config(ConfigCmd::Path) => Some("config path"),
        _ => None,
    }
}

/// Run `command` for the account of `--profile`, which must be given and configured: the
/// first thing of every command that touches an account, before the keychain is read.
fn as_profile(
    cli: &Cli,
    config: &ConfigStore,
    command: &dyn Fn(&Ctx) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut cfg: Config = config.load()?;
    if let Some(secs) = cli.timeout {
        cfg.timeout_secs = Some(secs);
    }
    let name = cli.profile.require(&cfg.profiles, BIN)?;
    let stored = cfg.profiles.stored(&name)?;
    // A profile with no host is exit 2, before any key is read.
    cfg.base_url(&stored)?;
    let store = Store::open()?;
    let account = Account::new(
        &store,
        config,
        &cfg,
        stored,
        cli.common.verbose,
        cli.common.quiet,
    )?;
    command(&Ctx {
        common: &cli.common,
        account: &account,
    })
    .map_err(|e| named(e, &name))
}

fn auth_cmd(ctx: &Ctx, cmd: &AuthCmd) -> Result<(), CliError> {
    let (common, account) = (ctx.common, ctx.account);
    match cmd {
        AuthCmd::Login(args) => auth::login(common, args, account),
        AuthCmd::Status(args) => auth::status(common, args, account),
        AuthCmd::Retry(args) => auth::retry(common, args, account),
        AuthCmd::Logout(args) => auth::logout(common, args, account),
        AuthCmd::SetCredential(args) => auth::set_credential(common, args, account),
        AuthCmd::Key(args) => {
            let keys = account.store.check_keys(&account.profile, args)?;
            // The document is out; an error returned would print another. `main` exits
            // with this code once every lock and guard here is dropped.
            if let code @ 1.. = keys.emit(common.json) {
                let _ = EXIT_CODE.set(code);
            }
            Ok(())
        }
        AuthCmd::Reset(_) => unreachable!("needs no profile"),
    }
}

/// `auth reset`: for a vault whose key is lost, so no profile is asked for.
fn reset(common: &CommonArgs, args: &ResetArgs, config: &ConfigStore) -> Result<(), CliError> {
    let store = Store::open()?;
    let profiles = || Ok(config.load::<Config>()?.profiles);
    let items = || store.delete_items();
    Reset::new(BIN, "the portal", &store.vault, &store.lock)
        .profiles(&profiles)
        .also(
            "the keychain items of the sign-in from before profiles: store its password again \
             with `rpmfl auth login --overwrite --profile <NAME>`",
            &items,
        )
        .run(args, common)
}

fn config_cmd(cli: &Cli, cmd: &ConfigCmd, store: &ConfigStore) -> Result<(), CliError> {
    match cmd {
        ConfigCmd::Path => {
            println!("{}", store.path()?.display());
            Ok(())
        }
        ConfigCmd::Show => {
            let cfg: Config = store.load()?;
            let v = match &cli.profile.profile {
                None => serde_json::to_value(&cfg).unwrap_or_default(),
                Some(_) => {
                    let name = cli.profile.require(&cfg.profiles, BIN)?;
                    let stored = cfg.profiles.stored(&name)?;
                    let settings = cfg.settings_of(&stored)?;
                    serde_json::json!({
                        "profile": name.as_str(),
                        "base_url": settings.base_url,
                        "username": settings.username,
                        "timeout_secs": cfg.timeout_secs,
                    })
                }
            };
            if cli.common.json {
                output::json(&v);
            } else {
                output::render(&v);
            }
            Ok(())
        }
        ConfigCmd::Set { key, value } => change(cli, store, key, Some(value)),
        ConfigCmd::Unset { key } => change(cli, store, key, None),
    }
}

/// `config set` and `config unset`: one locked read, change and write.
fn change(
    cli: &Cli,
    store: &ConfigStore,
    key: &str,
    value: Option<&String>,
) -> Result<(), CliError> {
    let text = || value.cloned();
    match key {
        "timeout_secs" => {
            if cli.profile.profile.is_some() {
                return Err(CliError::Usage(
                    "`timeout_secs` is shared by every profile, so it takes no --profile".into(),
                ));
            }
            let secs = match value {
                Some(v) => {
                    let secs: u64 = v.parse().map_err(|_| {
                        CliError::Usage(format!(
                            "timeout_secs must be a positive integer, got {v:?}"
                        ))
                    })?;
                    if secs == 0 {
                        return Err(CliError::Usage("timeout_secs must be at least 1".into()));
                    }
                    Some(secs)
                }
                None => None,
            };
            store.update(|cfg: &mut Config| {
                cfg.timeout_secs = secs;
                Ok(())
            })
        }
        "base_url" | "username" => {
            if let (Some(url), "base_url") = (value, key) {
                pk_cli_core::transport::require_secure_url(url)?;
            }
            {
                // A sign-in from before profiles says whose it is, and which host it is
                // for, only by the name and the host that change.
                as_profile(cli, store, &|ctx| ctx.account.record_owner()).or_else(|e| {
                    // A profile with no host yet has no sign-in to record.
                    match e.exit_code() {
                        2 if e.to_string().contains("no portal host") => Ok(()),
                        _ => Err(e),
                    }
                })?;
            }
            store.update(|cfg: &mut Config| {
                let name = cli.profile.require(&cfg.profiles, BIN)?;
                let adopted = cfg.profiles.legacy_credential(&name).is_some();
                let mut settings: Settings = cfg.profiles.settings(&name)?;
                match key {
                    "base_url" => settings.base_url = text(),
                    _ => settings.username = text(),
                }
                cfg.profiles.set_settings(&name, &settings)?;
                // The release before profiles reads the same sign-in with these.
                if adopted {
                    match key {
                        "base_url" => cfg.base_url = text(),
                        _ => cfg.username = text(),
                    }
                }
                Ok(())
            })
        }
        other => Err(unknown_key(other)),
    }
}

fn unknown_key(key: &str) -> CliError {
    CliError::Usage(format!(
        "unknown config key `{key}` (known: {})",
        config::KNOWN_KEYS.join(", ")
    ))
}
