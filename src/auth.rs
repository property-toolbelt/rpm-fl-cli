//! `rpmfl auth`: signing a profile in and out, and what is known of its sign-in.

use pk_cli_auth::password_guard::{RetryArgs, RetryDone, Sender, Why};
use pk_cli_auth::{AuthMethod, AuthStatus, LoginArgs, LogoutArgs, SetCredentialArgs};
use pk_cli_core::{confirm, output, CliError, CommonArgs};

use crate::account::{Account, SignedIn, CODE_MINUTES, CODE_WAITING};
use crate::client::CodeChannel;
use crate::credentials::{Credentials, Sensitive};
use crate::BIN;

/// The read that proves a stored session.
const PROOF: &str = "/oportal/api/owner_ownerships";

/// With --non-interactive, or without a terminal, it never prompts, never has the portal
/// send a code, and never sends a stored password again after a try that did not sign in.
#[derive(clap::Args, Debug)]
pub struct PortalLoginArgs {
    #[command(flatten)]
    pub base: LoginArgs,
    /// How to receive the two-factor code.
    #[arg(long, value_enum, default_value = "sms")]
    pub channel: CodeChannel,
    /// Verification code, to resume a login that requested one.
    #[arg(long, value_name = "CODE")]
    pub code: Option<String>,
    /// Ask for another code while an earlier one can still be entered.
    #[arg(long, conflicts_with_all = ["code", "non_interactive"])]
    pub new_code: bool,
}

#[derive(clap::Args, Debug)]
pub struct StatusArgs {
    /// Prove the stored session still works by making one cheap portal read, not just
    /// that a session is stored. Exits 3 if it has expired.
    #[arg(long)]
    pub verify: bool,
}

/// `auth login`: the password, and the code where the device is not trusted.
pub fn login(
    common: &CommonArgs,
    args: &PortalLoginArgs,
    account: &Account,
) -> Result<(), CliError> {
    // The password goes to these hosts, so refuse them before asking for it.
    account.portal()?;
    // A code on the command line belongs to the login that requested it, so
    // resume that parked session rather than starting a fresh one.
    if let Some(code) = &args.code {
        return enter(common, code, args.channel, account);
    }
    let username = account.username()?;
    // Nobody to read a code: no code is requested, and none is waited for.
    let unattended = args.base.non_interactive || !common.interactive();

    // A supplied password is read first, so a bad source flag costs no keychain read.
    let source = &args.base.source;
    let mut password = match source.stdin || source.from_env.is_some() {
        true => Some(source.read(None)?),
        false => None,
    };
    account.store.before_signin(&account.profile)?;
    // Before a person types a password that would not be sent.
    let asks = |c: &Credentials| match args.new_code || args.base.no_verify {
        true => Ok(()),
        false => account.no_code_waits(c),
    };
    let stored = account.stored()?;
    asks(&stored)?;
    if password.is_none() && (args.base.overwrite || stored.password.is_none()) {
        let prompt = (!unattended).then_some("Portal password");
        password = Some(source.read(prompt)?);
    }

    let done = account.store.lock.hold(|| {
        let mut latest = account.latest()?;
        asks(&latest)?;
        match &password {
            Some(new) => {
                latest.new_password(username, Sensitive::new(new.expose()))?;
                account.stamp(&mut latest, username);
            }
            None => account.check_owner(&latest)?,
        }
        if args.base.no_verify {
            account.put(&latest)?;
            return Ok(None);
        }
        let record = latest.beside.guard.record().cloned();
        let sender = match &record {
            // Having the code sent is what this command is for, with a person to read it.
            Some(block) if block.why == Why::NeedsPerson && !unattended => Sender::Person(block),
            // The guard decides: once more after the pause of an unknown outcome, else not.
            _ => Sender::Run,
        };
        let channel = (!unattended).then_some(args.channel);
        account.send(&mut latest, sender, channel).map(Some)
    })?;
    match done {
        None => say(common, || {
            format!("password stored for {username}; no session was established (--no-verify)")
        }),
        Some(SignedIn::Session) => say(common, || session_stored(account)),
        Some(SignedIn::Code(_)) if !common.interactive() => return Err(code_sent(account)),
        Some(SignedIn::Code(to)) => {
            let to = to
                .map(|d| format!(" to the number ending in {d}"))
                .unwrap_or_default();
            eprintln!("A verification code was sent{to}.");
            let code = prompt_line("Verification code: ")?;
            return enter(common, &code, args.channel, account);
        }
    }
    Ok(())
}

fn say(common: &CommonArgs, text: impl FnOnce() -> String) {
    if !common.quiet {
        eprintln!("{}", text());
    }
}

fn session_stored(account: &Account) -> String {
    format!("signed in; session stored for profile `{}`", account.name())
}

/// The portal sent a code, and nobody is there to type it: exit 3, as a sign-in that is
/// not finished.
fn code_sent(account: &Account) -> CliError {
    CliError::Auth("a verification code was sent".into())
        .because(CODE_WAITING)
        .with_remedy(format!(
            "enter it within {CODE_MINUTES} minutes with `{BIN} auth login --code <CODE> \
             --profile {}`",
            account.name()
        ))
}

fn enter(
    common: &CommonArgs,
    code: &str,
    _channel: CodeChannel,
    account: &Account,
) -> Result<(), CliError> {
    let code = code.trim();
    if code.is_empty() {
        return Err(CliError::Usage("the verification code is empty".into()));
    }
    account.enter_code(code)?;
    say(common, || session_stored(account));
    Ok(())
}

/// Read a single line from stdin for an interactive prompt. The verification
/// code is single-use and lives for minutes — not a secret worth hiding as it
/// is typed.
fn prompt_line(prompt: &str) -> Result<String, CliError> {
    use std::io::Write;
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::Other(format!("reading input: {e}")))?;
    Ok(line.trim().to_string())
}

/// `auth retry`: a person has the stored password sent once more, after a try that
/// stops every command from doing so.
pub fn retry(common: &CommonArgs, args: &RetryArgs, account: &Account) -> Result<(), CliError> {
    let name = account.name();
    // First: with nothing on record this sends nothing, and needs no confirmation.
    let stored = account.stored()?;
    let Some(block) = stored.beside.guard.record().cloned() else {
        let done = RetryDone::nothing(stored.session.is_some(), None);
        return said(common, &done, || {
            format!("nothing to retry: no failed try holds back the password of profile `{name}`")
        });
    };
    confirm::require_confirmable(
        args.force,
        common.interactive(),
        "send the stored password once more",
    )?;
    account.no_code_waits(&stored)?;
    confirm::confirm(
        args.force,
        &format!(
            "The password was sent on {} and the portal {}. Send it once more? Failed sign-ins \
             can lock the account, and the portal may send a code by text message",
            block.at,
            block.why.said()
        ),
    )?;
    // A code goes out only to a person who can read it.
    let channel = common.interactive().then_some(CodeChannel::Sms);
    let done = account.store.lock.hold(|| {
        let mut latest = account.latest()?;
        account.check_owner(&latest)?;
        account.send(&mut latest, Sender::Person(&block), channel)
    })?;
    match done {
        SignedIn::Session => said(common, &RetryDone::new(None), || session_stored(account)),
        // The portal took the password and wants a code: as for `auth login`.
        SignedIn::Code(_) => Err(code_sent(account)),
    }
}

/// `auth-retry/v1`.
fn said(
    common: &CommonArgs,
    done: &RetryDone,
    text: impl FnOnce() -> String,
) -> Result<(), CliError> {
    if common.json {
        let v = serde_json::to_value(done)
            .map_err(|e| CliError::Other(format!("encoding the answer: {e}")))?;
        output::json(&v);
    } else if !common.quiet {
        eprintln!("{}", text());
    }
    Ok(())
}

/// `auth logout`. With `--forget` all that is kept for the profile goes, by name, so a
/// lost key is no obstacle, and the connector token of `rpmfl mcp --http`; the profile
/// stays listed, and no other profile's settings or the shared ones change.
pub fn logout(common: &CommonArgs, args: &LogoutArgs, account: &Account) -> Result<(), CliError> {
    if args.forget {
        account
            .store
            .lock
            .forget(|| account.store.delete(&account.profile))?;
        account.store.vault.clear_if_empty()?;
        let removed = account.store.delete_connector_token().map_err(|e| {
            CliError::Keychain(format!(
                "the connector token of `{BIN} mcp --http` could not be removed ({}) and would \
                 still open the connector; run `{BIN} auth logout --forget --profile {}` again",
                e.message(),
                account.name()
            ))
        })?;
        if removed && !common.quiet {
            eprintln!("{}", pk_cli_mcp::stop_note(BIN));
        }
        say(common, || {
            "session cleared; password, device token and parked login removed".into()
        });
    } else {
        account.update(|c| {
            c.session = None;
            c.spend_code();
            Ok(())
        })?;
        say(common, || {
            "session cleared (password kept; use --forget to remove it)".into()
        });
    }
    Ok(())
}

pub fn set_credential(
    common: &CommonArgs,
    args: &SetCredentialArgs,
    account: &Account,
) -> Result<(), CliError> {
    let secret = args.source.read(None)?;
    let username = account.username()?;
    account.update(|c| {
        if c.password.is_some() && !args.overwrite {
            return Err(CliError::Usage(
                "a password is already stored; pass --overwrite to replace it".into(),
            ));
        }
        c.new_password(username, Sensitive::new(secret.expose()))?;
        account.stamp(c, username);
        Ok(())
    })?;
    say(common, || {
        format!(
            "password stored for profile `{}`; nothing was sent",
            account.name()
        )
    });
    Ok(())
}

pub fn status(common: &CommonArgs, args: &StatusArgs, account: &Account) -> Result<(), CliError> {
    let stored = account.stored()?;
    let has_session = stored.session.is_some();
    let name = account.name();

    // A stored session is necessary but not sufficient — the portal expires
    // sessions server-side. Only --verify proves it against the portal.
    let mismatch = account.check_owner(&stored).err();
    let (authenticated, note) = if let Some(e) = &mismatch {
        // Another account's session is not asked about.
        (false, Some(e.to_string()))
    } else if !args.verify || !has_session {
        (has_session, None)
    } else {
        match account.client().and_then(|p| p.get(PROOF, &[]).map(drop)) {
            Ok(_) => (
                true,
                Some("session verified against the portal".to_string()),
            ),
            // Not the portal's answer: the keychain's, or another account's session.
            Err(e) if e.reason().is_some() => return Err(e),
            Err(e) if e.is_auth() => (
                false,
                Some(format!(
                    "stored session rejected — run `{BIN} auth login --profile {name}`"
                )),
            ),
            Err(e) => return Err(e), // a network failure says nothing about the credential
        }
    };

    let mut st = AuthStatus::new(true, authenticated, AuthMethod::Password);
    st.username = account.configured_username().map(str::to_string);
    st.account = Some(name.to_string());
    st.credential_in_keychain = Some(stored.password.is_some());
    let record = stored.beside.guard.record();
    if common.json {
        let mut v = st.to_json();
        if let Some(block) = record {
            v["password_block"] = serde_json::to_value(block.status())
                .map_err(|e| CliError::Other(format!("encoding the status: {e}")))?;
        }
        if let Some(e) = &mismatch {
            v["mismatch"] = e.to_json()["error"].clone();
        }
        output::json(&v);
    } else {
        st.render();
    }
    if !common.quiet {
        if let Some(block) = record {
            eprintln!("{}", account.blocked(block));
        }
        if let Some(note) = note {
            eprintln!("{note}");
        }
    }
    // The DTO already went to stdout; exit directly rather than returning an
    // error that would print a second JSON document after it.
    if args.verify && !authenticated {
        std::process::exit(CliError::Auth(String::new()).exit_code());
    }
    Ok(())
}
