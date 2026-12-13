//! One profile's portal account, as one command uses it: its stored sign-in, and the one
//! place that sends its password ([`Account::send`]).
//!
//! A read uses the stored session and never signs in: a lapsed session is exit 3 naming
//! `auth login`. Only `auth login` and `auth retry` send the password, under the refresh
//! lock and through `pk_cli_auth::password_guard`, so one the portal refused is not sent
//! again before a person decides. A sign-in that would have the portal send a code with
//! nobody there to read it sends nothing more, and is on record as needing a person.

use std::cell::RefCell;

use pk_cli_auth::password_guard::{send_password, PasswordBlock, Sender, Unsigned, Why};
use pk_cli_auth::profile::store_renewal;
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, Reason};

use crate::client::{CodeChannel, LoginOutcome, Portal};
use crate::config::Config;
use crate::credentials::{
    adopted, host_of, test_portal_only, Credentials, Need, Sensitive, Store, CODE_LIFE_SECS,
};
use crate::BIN;

/// The reason of a sign-in that sends nothing while an earlier one's code can still be
/// entered, and of one that ends with the code sent: the next step is the code.
pub const CODE_WAITING: Reason = Reason::Provider("code_waiting");

/// The read that proves a session.
const PROOF: &str = "/oportal/api/owner_ownerships";

/// The account of the profile a command was started with.
pub struct Account<'a> {
    pub store: &'a Store,
    config: &'a ConfigStore,
    cfg: &'a Config,
    pub profile: StoredProfile,
    username: Option<String>,
    /// Whose a sign-in is that does not say: the username from before profiles, for the
    /// profile that adopted it.
    earlier: Option<String>,
    /// The portal host configured for the profile now, when it has one.
    host: Option<String>,
    /// Which host a sign-in is for that does not say: the `base_url` from before
    /// profiles, for the profile that adopted it.
    earlier_host: Option<String>,
    /// The session this command reads with, and whose it is.
    session: RefCell<Option<Credentials>>,
    /// The sign-in as this command has read or written it last, under the lock: what
    /// the next write is compared with.
    written: RefCell<Credentials>,
    verbose: bool,
    quiet: bool,
}

/// What sending the password came to, once it is stored.
#[derive(Debug, PartialEq, Eq)]
pub enum SignedIn {
    Session,
    /// The portal sent a code, to the number ending in these digits when it said.
    Code(Option<String>),
}

/// Seconds since 1970.
pub fn now() -> u64 {
    // The tests' clock, to reach a code's end and the pause after an unknown outcome; in
    // a build with the feature `test-keys` alone, which no release has.
    #[cfg(feature = "test-keys")]
    if let Some(t) = std::env::var("RPMFL_TEST_NOW")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return t;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<'a> Account<'a> {
    pub fn new(
        store: &'a Store,
        config: &'a ConfigStore,
        cfg: &'a Config,
        profile: StoredProfile,
        verbose: bool,
        quiet: bool,
    ) -> Result<Self, CliError> {
        Ok(Self {
            username: cfg.username(&profile)?,
            earlier: cfg.username.clone().filter(|_| adopted(&profile)),
            host: cfg.base_url(&profile).ok().map(|b| host_of(&b)),
            earlier_host: cfg
                .base_url
                .as_deref()
                .filter(|_| adopted(&profile))
                .map(host_of),
            store,
            config,
            cfg,
            profile,
            session: RefCell::default(),
            written: RefCell::default(),
            verbose,
            quiet,
        })
    }

    pub fn name(&self) -> &ProfileName {
        self.profile.name()
    }

    pub fn configured_username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// The portal login email, for a command that signs in.
    pub fn username(&self) -> Result<&str, CliError> {
        self.username.as_deref().ok_or_else(|| {
            let name = self.name();
            let unread = match std::env::var_os("RPMFL_USERNAME") {
                Some(_) => "; $RPMFL_USERNAME is no longer read",
                None => "",
            };
            CliError::Usage(format!(
                "no portal email is configured for profile `{name}`{unread}"
            ))
            .with_remedy(format!(
                "run `{BIN} config set username <EMAIL> --profile {name}`"
            ))
        })
    }

    fn profiles(&self) -> Result<Profiles, CliError> {
        Ok(self.config.load::<Config>()?.profiles)
    }

    /// Refuse a sign-in stored for another email than the one configured now: its
    /// session is another account's, and its password would go out under the wrong name.
    pub fn check_owner(&self, stored: &Credentials) -> Result<(), CliError> {
        self.check_host(stored)?;
        let theirs = stored.beside.username.as_ref().or(self.earlier.as_ref());
        let (Some(theirs), Some(now)) = (theirs, &self.username) else {
            return Ok(());
        };
        if stored.no_secret() || theirs.eq_ignore_ascii_case(now) {
            return Ok(());
        }
        let name = self.name();
        Err(CliError::Auth(format!(
            "the sign-in stored for profile `{name}` is of another email than the one \
             configured for it now; nothing was sent"
        ))
        .because(Reason::AccountMismatch)
        .with_remedy(format!(
            "store the password of this email with `{BIN} auth login --overwrite --profile \
             {name}`, or set the earlier email again with `{BIN} config set username <EMAIL> \
             --profile {name}`"
        )))
    }

    /// Refuse a sign-in made at another host than the `base_url` configured now: its
    /// password and session would go to a portal they are not for.
    fn check_host(&self, stored: &Credentials) -> Result<(), CliError> {
        let theirs = stored.beside.host.as_ref().or(self.earlier_host.as_ref());
        let (Some(theirs), Some(now)) = (theirs, &self.host) else {
            return Ok(());
        };
        if stored.no_secret() || theirs == now {
            return Ok(());
        }
        let name = self.name();
        Err(CliError::Auth(format!(
            "the sign-in stored for profile `{name}` was made at another portal host than the \
             `base_url` configured for it now; nothing was sent"
        ))
        .because(Reason::AccountMismatch)
        .with_remedy(format!(
            "store the password for this host with `{BIN} auth login --overwrite --profile \
             {name}`, or set the earlier host again with `{BIN} config set base_url <URL> \
             --profile {name}`"
        )))
    }

    /// Mark a sign-in with this profile's email and host, as one sent or stored now is.
    /// The device trust and a parked login of another host are no use at this one, and
    /// are not sent to it.
    pub fn stamp(&self, c: &mut Credentials, username: &str) {
        c.beside.username = Some(username.to_string());
        let Some(host) = &self.host else {
            return;
        };
        let theirs = c.beside.host.as_ref().or(self.earlier_host.as_ref());
        if theirs.is_some_and(|theirs| theirs != host) {
            c.device = None;
            c.spend_code();
        }
        c.beside.host = Some(host.clone());
    }

    /// Write into an entry from before profiles whose it is and which host it is for,
    /// before `config` changes the name or the host that says so now.
    pub fn record_owner(&self) -> Result<(), CliError> {
        if self.earlier.is_none() && self.earlier_host.is_none() {
            return Ok(());
        }
        let missing = |c: &Credentials| {
            !c.no_secret()
                && ((c.beside.username.is_none() && self.earlier.is_some())
                    || (c.beside.host.is_none() && self.earlier_host.is_some()))
        };
        if !self.stored().map(|c| missing(&c))? {
            return Ok(());
        }
        self.update(|c| {
            if let Some(owner) = &self.earlier {
                c.beside.username.get_or_insert_with(|| owner.clone());
            }
            if let Some(host) = &self.earlier_host {
                c.beside.host.get_or_insert_with(|| host.clone());
            }
            Ok(())
        })
    }

    /// All that is stored, without the lock: to look at, not to write back.
    pub fn stored(&self) -> Result<Credentials, CliError> {
        self.store.get(&self.profile, Need::All)
    }

    /// All that is stored, to change. The lock is held.
    pub fn latest(&self) -> Result<Credentials, CliError> {
        let latest = self.stored()?;
        *self.written.borrow_mut() = latest.clone();
        Ok(latest)
    }

    /// Write what differs from [`latest`](Self::latest) or the last write, while the
    /// profile is still there. The lock is held.
    pub fn put(&self, creds: &Credentials) -> Result<(), CliError> {
        store_renewal(
            || self.profiles(),
            &self.profile,
            |_| self.store.put(&self.profile, &self.written.borrow(), creds),
        )?;
        *self.written.borrow_mut() = creds.clone();
        *self.session.borrow_mut() = Some(creds.clone());
        Ok(())
    }

    /// Change the sign-in as it is stored now, under the lock: what another command
    /// stored meanwhile stays.
    pub fn update<T>(
        &self,
        change: impl FnOnce(&mut Credentials) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        self.store.lock.hold(|| {
            let mut latest = self.latest()?;
            let done = change(&mut latest)?;
            self.put(&latest)?;
            Ok(done)
        })
    }

    /// The profile's portal host, before any key is read.
    pub fn base_url(&self) -> Result<String, CliError> {
        let base = self.cfg.base_url(&self.profile)?;
        test_portal_only(&base)?;
        Ok(base)
    }

    /// The portal with no session, for a sign-in.
    pub fn portal(&self) -> Result<Portal, CliError> {
        Ok(Portal::new(self.base_url()?, self.cfg.timeout())?
            .with_diagnostics(self.verbose, self.quiet))
    }

    /// The stored session, which must be this profile's email's.
    fn session(&self) -> Result<Credentials, CliError> {
        if self.session.borrow().is_none() {
            let stored = self.store.get(&self.profile, Need::Session)?;
            *self.session.borrow_mut() = Some(stored);
        }
        let held = self.session.borrow().clone().expect("read just above");
        self.check_owner(&held)?;
        Ok(held)
    }

    /// The stored session, the device token beside it, and whose: for a reader that
    /// keeps a rotated cookie in memory, as the MCP server does.
    pub fn held_session(&self) -> Result<Credentials, CliError> {
        self.session()
    }

    /// The portal with the stored session.
    pub fn client(&self) -> Result<Portal, CliError> {
        // First, so a profile with no host costs no keychain read.
        let base = self.base_url()?;
        let held = self.session()?;
        let session = held.session.as_ref().ok_or_else(|| {
            let name = self.name();
            CliError::Auth(format!("no portal session is stored for profile `{name}`"))
                .because(Reason::NoCredential)
                .with_remedy(format!("run `{BIN} auth login --profile {name}`"))
        })?;
        let device = held.device.as_ref().map(Sensitive::expose);
        Ok(
            Portal::with_session(base, self.cfg.timeout(), session.expose(), device)?
                .with_diagnostics(self.verbose, self.quiet),
        )
    }

    /// Store the session cookie the portal rotated during a read, while the one it
    /// started with is still the stored one. A read does not fail for it. Only after a
    /// read answered as a signed-in one: a cookie a redirect to the login or code page
    /// set is no session, and a run nobody watches writes no keychain item for it.
    pub fn keep_rotated(&self, portal: &Portal) {
        if !portal.read_signed_in() {
            return;
        }
        let Ok(used) = self.session().map(|c| c.session) else {
            return;
        };
        let now = portal.session_cookie().map(|s| Sensitive::new(s.expose()));
        if now.is_none() || now == used {
            return;
        }
        let _ = self.store.lock.try_hold(|| {
            let before = self.store.get(&self.profile, Need::Session)?;
            if before.session != used {
                return Ok(());
            }
            let mut after = before.clone();
            after.session = now;
            store_renewal(
                || self.profiles(),
                &self.profile,
                |_| self.store.put(&self.profile, &before, &after),
            )?;
            *self.session.borrow_mut() = Some(after);
            Ok(())
        });
    }

    /// Refuse while an earlier sign-in's code can still be entered.
    pub fn no_code_waits(&self, stored: &Credentials) -> Result<(), CliError> {
        let now = now();
        let Some(sent) = stored.code_waits_since(now) else {
            return Ok(());
        };
        let name = self.name();
        Err(CliError::Auth(format!(
            "a verification code was sent {} minutes ago and can still be entered; nothing was \
             sent now",
            now.saturating_sub(sent) / 60
        ))
        .because(CODE_WAITING)
        .with_remedy(format!(
            "enter it with `{BIN} auth login --code <CODE> --profile {name}`"
        )))
    }

    /// Send the stored password, once, and store what came of it. The lock is held and
    /// `latest` was read under it. A code is asked for only over `channel`, which is
    /// `None` without a person: then a sign-in that wants a code is on record as needing
    /// one. Every password goes through here.
    pub fn send(
        &self,
        latest: &mut Credentials,
        sender: Sender<'_>,
        channel: Option<CodeChannel>,
    ) -> Result<SignedIn, CliError> {
        let username = self.username()?;
        if latest.password.is_none() {
            let name = self.name();
            return Err(CliError::Auth("no password is stored".into())
                .because(Reason::NoCredential)
                .with_remedy(format!("run `{BIN} auth login --profile {name}`")));
        }
        let portal = self.portal()?;
        if let Some(device) = &latest.device {
            portal.seed_device_token(device.expose());
        }
        let name = self.name().clone();
        let outcome = send_password(
            latest,
            |l| &mut l.beside.guard,
            now(),
            sender,
            |l| self.put(l),
            |block| self.blocked(block),
            |l| {
                let password =
                    pk_cli_secrets::Secret::new(l.password.as_ref().map_or("", Sensitive::expose));
                match portal.login(username, &password)? {
                    LoginOutcome::TwoFactorRequired if channel.is_none() => Err(Unsigned::because(
                        Why::NeedsPerson,
                        CliError::Auth(
                            "the portal wants a verification code, and nobody is here to \
                                 read one: none was requested"
                                .into(),
                        )
                        .because(Reason::PasswordNeedsPerson)
                        .with_remedy(format!(
                            "run `{BIN} auth login --profile {name}` at a terminal"
                        )),
                    )),
                    LoginOutcome::TwoFactorRequired => Ok(LoginOutcome::TwoFactorRequired),
                    LoginOutcome::Authenticated => {
                        prove(&portal)?;
                        Ok(LoginOutcome::Authenticated)
                    }
                }
            },
        )?;
        // The portal took it: nothing that fails from here on speaks against it.
        self.stamp(latest, username);
        self.put(latest)?;
        match (outcome, channel) {
            (LoginOutcome::TwoFactorRequired, Some(channel)) => {
                let to = portal.send_code(channel)?;
                latest.pending = portal.session_cookie().map(|s| Sensitive::new(s.expose()));
                latest.beside.code_sent_at = Some(now());
                self.put(latest)?;
                Ok(SignedIn::Code(to))
            }
            _ => {
                self.signed_in(&portal, latest)?;
                Ok(SignedIn::Session)
            }
        }
    }

    /// Store the session and the device trust `portal` got. The lock is held.
    fn signed_in(&self, portal: &Portal, latest: &mut Credentials) -> Result<(), CliError> {
        let session = portal.session_cookie().ok_or_else(|| {
            CliError::Upstream("login succeeded but the portal issued no session cookie".into())
        })?;
        latest.session = Some(Sensitive::new(session.expose()));
        if let Some(device) = portal.device_token() {
            latest.device = Some(Sensitive::new(device.expose()));
        }
        latest.spend_code();
        self.put(latest)
    }

    /// Enter the code a parked sign-in waits for. The parked sign-in is spent either way.
    pub fn enter_code(&self, code: &str) -> Result<(), CliError> {
        self.store.lock.hold(|| {
            let mut latest = self.latest()?;
            // Before the code goes out: another email's session is not this one's.
            self.check_owner(&latest)?;
            let name = self.name();
            let parked = latest.pending.clone().ok_or_else(|| {
                CliError::Usage(format!(
                    "no login is waiting for a code — run `{BIN} auth login --profile {name}` \
                     first"
                ))
            })?;
            let portal = self.portal()?;
            portal.seed_session(parked.expose());
            let entered = portal.verify_code(code);
            latest.spend_code();
            match entered.and_then(|()| portal.get(PROOF, &[]).map(drop)) {
                Ok(()) => self.signed_in(&portal, &mut latest),
                Err(e) => {
                    self.put(&latest)?;
                    Err(e)
                }
            }
        })
    }

    /// The error of a command that sends nothing, since of what came of an earlier try.
    pub fn blocked(&self, block: &PasswordBlock) -> CliError {
        let name = self.name();
        CliError::Auth(format!(
            "the password stored for profile `{name}` was sent on {}, and the portal {}; it was \
             not sent again, since failed sign-ins can lock the account",
            block.at,
            block.why.said()
        ))
        .because(block.why.reason())
        .with_remedy(self.way_on(block))
    }

    /// What a person can do about `block`.
    fn way_on(&self, block: &PasswordBlock) -> String {
        let name = self.name();
        let new = format!("`{BIN} auth login --overwrite --profile {name}`");
        let retry = format!("`{BIN} auth retry --profile {name}`");
        // The release before profiles writes the password this profile reads, and knows
        // nothing of the record.
        let changed = match adopted(&self.profile) {
            true => format!(
                ". If a release before 0.4.0 stored another password since, {retry} sends that one"
            ),
            false => String::new(),
        };
        match (block.why, &block.again_at) {
            (Why::OutcomeUnknown, Some(_)) => format!(
                "`{BIN} auth login --profile {name}` after that sends it once more, and {retry} \
                 now"
            ),
            (Why::OutcomeUnknown, None) => {
                format!("{retry} sends it once more; with another password, {new}")
            }
            (Why::Refused, _) => format!("with the account's current password, {new}{changed}"),
            (Why::Locked, _) => format!(
                "unlock the account at the portal first; then {retry}, or with another password \
                 {new}"
            ),
            (Why::NeedsPerson, _) => {
                format!("at a terminal, {retry} sends it once more and has the portal send a code")
            }
        }
    }
}

/// Whether the session a sign-in got opens the portal's pages. Only a read the portal
/// sends back to sign-in says the sign-in did not work: what came of the password is then
/// unknown. Any other failure of the read says nothing of it, and the session is kept.
fn prove(portal: &Portal) -> Result<(), Unsigned> {
    match portal.get(PROOF, &[]) {
        Err(e) if e.is_auth() => {
            let why = Why::OutcomeUnknown;
            let e = CliError::Auth(format!(
                "the portal took the password, but sent its session back to sign-in: {}",
                e.message()
            ));
            Err(Unsigned::because(why, e.because(why.reason())))
        }
        _ => Ok(()),
    }
}

/// How long a login waits for its code, in minutes.
pub const CODE_MINUTES: u64 = CODE_LIFE_SECS / 60;

/// `e` with the profile's name where a message has `<NAME>`: what the client says is
/// written without knowing the profile.
pub fn named(e: CliError, profile: &ProfileName) -> CliError {
    let fill = |s: &str| s.replace("<NAME>", profile.as_str());
    let (reason, remedy) = (e.reason(), e.remedy().map(fill));
    let mut named = match e.into_base() {
        CliError::Usage(m) => CliError::Usage(fill(&m)),
        CliError::Auth(m) => CliError::Auth(fill(&m)),
        CliError::NotFound(m) => CliError::NotFound(fill(&m)),
        CliError::Upstream(m) => CliError::Upstream(fill(&m)),
        CliError::ConfirmationRequired(m) => CliError::ConfirmationRequired(fill(&m)),
        CliError::Keychain(m) => CliError::Keychain(fill(&m)),
        CliError::Other(m) => CliError::Other(fill(&m)),
        other => other,
    };
    if let Some(reason) = reason {
        named = named.because(reason);
    }
    match remedy {
        Some(remedy) => named.with_remedy(remedy),
        None => named,
    }
}
