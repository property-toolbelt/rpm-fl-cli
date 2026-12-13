//! Where each profile's sign-in is kept, and what is in it.
//!
//! - The profile that adopted the sign-in from before profiles keeps it in the four
//!   keychain items it was in ([`ITEMS`]), so the release before profiles still finds
//!   all of it, as it is now. What those have no room for (whose it is, when a code was
//!   sent, what came of the last try of the password) is in the vault ([`Beside`]).
//! - Every other profile has one entry in the vault (`pk_cli_auth::vault`).

use std::fmt;
#[cfg(any(test, feature = "test-keys"))]
use std::path::Path;
use std::sync::Arc;

use pk_cli_auth::key::{self, KeyArgs, KeyCheck};
use pk_cli_auth::password_guard::PasswordGuard;
use pk_cli_auth::profile::Slot;
use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::vault::{Held, KeyStore, Vault, KEY_UNUSABLE};
use pk_cli_config::profile::{ProfileName, StoredProfile};
use pk_cli_core::{output, CliError, Reason};
use pk_cli_secrets::{CredentialStore, QuietRead, Secret};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::BIN;

/// The portal password.
pub const PASSWORD_ITEM: &str = "password";
/// The portal's session cookie (`_oportal_session`).
pub const SESSION_ITEM: &str = "session";
/// The two-factor device-trust token (`2fa_user_token`), which spares a login the code.
pub const DEVICE_ITEM: &str = "device-token";
/// The session of a login that waits for its code.
pub const PENDING_ITEM: &str = "pending-session";

/// The keychain items of the sign-in from before profiles, the one an ordinary read
/// needs first. A profile that adopted it records [`PASSWORD_ITEM`], which stands for
/// all four.
pub const ITEMS: [&str; 4] = [SESSION_ITEM, PASSWORD_ITEM, DEVICE_ITEM, PENDING_ITEM];

/// How long a login waits for its code, from when it was sent.
pub const CODE_LIFE_SECS: u64 = 15 * 60;

/// A secret string field of the bundle: a [`Secret`] (redacted `Debug`,
/// zeroized on drop) that serialises as the plain JSON string the item
/// carries. Read it only at the point of use, with [`Sensitive::expose`].
pub struct Sensitive(Secret);

impl Sensitive {
    pub fn new(value: impl Into<String>) -> Self {
        Sensitive(Secret::new(value))
    }

    /// Borrow the underlying secret. Use at the call site only — never log it.
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl From<&str> for Sensitive {
    fn from(value: &str) -> Self {
        Sensitive::new(value)
    }
}

impl From<String> for Sensitive {
    fn from(value: String) -> Self {
        Sensitive::new(value)
    }
}

impl Clone for Sensitive {
    fn clone(&self) -> Self {
        Sensitive::new(self.expose())
    }
}

impl PartialEq for Sensitive {
    fn eq(&self, other: &Self) -> bool {
        self.expose() == other.expose()
    }
}

impl Eq for Sensitive {}

impl fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl Serialize for Sensitive {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for Sensitive {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Sensitive::new)
    }
}

/// One profile's sign-in. Every field can be absent.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Credentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Sensitive>,
    /// The portal's session cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<Sensitive>,
    /// The two-factor device-trust token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Sensitive>,
    /// The session of a login that waits for its code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Sensitive>,
    #[serde(flatten)]
    pub beside: Beside,
}

/// A portal host as a sign-in records it: the `base_url` without a trailing slash, in
/// lower case.
pub fn host_of(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// What is kept beside the secrets.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Beside {
    /// Whose password and session these are. Absent until the first sign-in with
    /// profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The portal host they are for ([`host_of`] the profile's `base_url`): a password
    /// and a session go to no other. Absent until the first sign-in with profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// When the code `pending` waits for was sent, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_sent_at: Option<u64>,
    /// What came of the last try of the password, which can stop the next one
    /// (`pk_cli_auth::password_guard`).
    #[serde(flatten)]
    pub guard: PasswordGuard,
}

impl Credentials {
    /// Nothing but what is kept beside the secrets.
    pub fn no_secret(&self) -> bool {
        self.password.is_none()
            && self.session.is_none()
            && self.device.is_none()
            && self.pending.is_none()
    }

    /// When the code was sent that can still be entered.
    pub fn code_waits_since(&self, now: u64) -> Option<u64> {
        let sent = self.beside.code_sent_at?;
        (self.pending.is_some() && now.saturating_sub(sent) <= CODE_LIFE_SECS).then_some(sent)
    }

    /// Let the parked login go.
    pub fn spend_code(&mut self) {
        self.pending = None;
        self.beside.code_sent_at = None;
    }

    /// A password the owner gave for `username`. What came of an earlier one says
    /// nothing about it, and the session and the parked login were an earlier one's.
    /// The device stays trusted.
    pub fn new_password(&mut self, username: &str, password: Sensitive) -> Result<(), CliError> {
        self.beside.guard = PasswordGuard::for_new_password()?;
        self.beside.username = Some(username.to_string());
        self.password = Some(password);
        self.session = None;
        self.spend_code();
        Ok(())
    }

    fn item(&self, account: &str) -> Option<&Sensitive> {
        match account {
            PASSWORD_ITEM => self.password.as_ref(),
            SESSION_ITEM => self.session.as_ref(),
            DEVICE_ITEM => self.device.as_ref(),
            _ => self.pending.as_ref(),
        }
    }
}

// Presence only: every field but `beside` is a secret.
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut f = f.debug_struct("Credentials");
        for account in ITEMS {
            let presence = if self.item(account).is_some() {
                "set"
            } else {
                "absent"
            };
            f.field(account, &presence);
        }
        f.finish()
    }
}

/// How much of a sign-in a command needs. It is a difference only for the one from
/// before profiles, where each part is a keychain item macOS asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// The session, and whose it is: an ordinary read.
    Session,
    /// All of it: a command that signs in, or writes.
    All,
}

/// The last part of a profile's vault entry, `<storage name>/credentials`.
const ENTRY: &str = "credentials";

/// Where the sign-ins are kept.
pub struct Store {
    items: Arc<dyn KeyStore>,
    pub vault: Vault,
    /// Held around every write of a sign-in, and around every send of a password.
    pub lock: RefreshLock,
}

impl Store {
    /// The store every command uses. It opens nothing yet.
    pub fn open() -> Result<Store, CliError> {
        #[cfg(feature = "test-keys")]
        if let Some(dir) = test_keys::dir()? {
            return Ok(Self::at(Arc::new(test_keys::Files::at(&dir)), &dir));
        }
        Ok(Store {
            items: Arc::new(CredentialStore::for_binary(BIN)),
            vault: Vault::for_binary(BIN)?,
            lock: RefreshLock::for_binary(BIN)?,
        })
    }

    /// A store over `keys` with its vault and its lock in `dir`: a test's.
    #[cfg(any(test, feature = "test-keys"))]
    pub fn at(keys: Arc<dyn KeyStore>, dir: &Path) -> Store {
        Store {
            vault: Vault::new(Arc::clone(&keys), dir.join("vault")),
            lock: RefreshLock::at(dir.join("token-refresh.lock")),
            items: keys,
        }
    }

    /// What is stored for `profile`. An error that is not of a lost entry means the
    /// keychain did not give it, and nothing is lost.
    pub fn get(&self, profile: &StoredProfile, need: Need) -> Result<Credentials, CliError> {
        let failed = |e| in_commands(e, profile.name());
        if !adopted(profile) {
            let held: Held<Credentials> = match Slot::for_profile(profile, ENTRY) {
                Slot::Vault(entry) => self.vault.held_json(entry.own()?).map_err(failed)?,
                Slot::Keychain(_) => unreachable!("not adopted"),
            };
            return Ok(held.map_lost(failed).into_result()?.unwrap_or_default());
        }
        let entry = beside_entry(profile);
        let beside: Held<Beside> = self.vault.held_json(&entry).map_err(failed)?;
        let item = |account: &str| -> Result<Option<Sensitive>, CliError> {
            let item = self.items.get(account).map_err(failed)?;
            Ok(item.map(|s| Sensitive::new(s.expose())))
        };
        let mut creds = Credentials {
            session: item(SESSION_ITEM)?,
            beside: beside.map_lost(failed).into_result()?.unwrap_or_default(),
            ..Default::default()
        };
        if need == Need::All {
            creds.password = item(PASSWORD_ITEM)?;
            creds.device = item(DEVICE_ITEM)?;
            creds.pending = item(PENDING_ITEM)?;
        }
        Ok(creds)
    }

    /// Write `new` where `before`, all of it as it was read under the lock, differs.
    ///
    /// For the adopted profile the record of the last try is in the vault and the password
    /// in the keychain, so a write cut short between them must never leave a password with
    /// a record that lets it go out when it should not:
    /// - another password: the items first, the record last. Without the items written the
    ///   old record stays, so a refused password stays stopped.
    /// - the same password with a record: the record first, so a try is on record before
    ///   anything else of it.
    /// - the same password with its record cleared: the record last.
    pub fn put(
        &self,
        profile: &StoredProfile,
        before: &Credentials,
        new: &Credentials,
    ) -> Result<(), CliError> {
        let failed = |e| in_commands(e, profile.name());
        if !adopted(profile) {
            let Slot::Vault(entry) = Slot::for_profile(profile, ENTRY) else {
                unreachable!("not adopted")
            };
            return match new.no_secret() {
                true => self.vault.delete(entry.own()?).map(drop),
                false => self.vault.put_json(entry.own()?, new),
            }
            .map_err(failed);
        }
        let record = || -> Result<(), CliError> {
            if new.beside != before.beside {
                let entry = beside_entry(profile);
                self.vault.put_json(&entry, &new.beside).map_err(failed)?;
            }
            Ok(())
        };
        let record_first = new.password == before.password && new.beside.guard.record().is_some();
        if record_first {
            record()?;
        }
        for account in ITEMS {
            match (before.item(account), new.item(account)) {
                (old, Some(now)) if old != Some(now) => {
                    self.items.set(account, &Secret::new(now.expose()))?;
                }
                (Some(_), None) => drop(self.items.delete(account)?),
                _ => {}
            }
        }
        if !record_first {
            record()?;
        }
        Ok(())
    }

    /// Remove the connector token of `rpmfl mcp --http`, an item of the same service.
    /// Whether there was one.
    pub fn delete_connector_token(&self) -> Result<bool, CliError> {
        self.items.delete(pk_cli_mcp::HTTP_TOKEN_ACCOUNT)
    }

    /// The keychain items from before profiles, removed with `auth reset`: their record is
    /// in the vault that goes, and a refused password must not outlive it. How many there
    /// were.
    pub fn delete_items(&self) -> Result<usize, CliError> {
        let mut removed = 0;
        for account in ITEMS {
            removed += usize::from(self.items.delete(account)?);
        }
        Ok(removed)
    }

    /// Whether a sign-in could be stored, asked before one starts.
    pub fn before_signin(&self, profile: &StoredProfile) -> Result<(), CliError> {
        self.vault
            .before_signin()
            .map_err(|e| in_commands(e, profile.name()))?;
        self.lock.before_signin()
    }

    /// Delete everything kept for `profile`, by name, so no key is needed. Whether
    /// there was anything.
    pub fn delete(&self, profile: &StoredProfile) -> Result<bool, CliError> {
        if !adopted(profile) {
            return match Slot::for_profile(profile, ENTRY) {
                Slot::Vault(entry) if entry.spared() => Ok(false),
                Slot::Vault(entry) => self.vault.delete(&entry),
                Slot::Keychain(_) => unreachable!("not adopted"),
            };
        }
        let mut found = false;
        for account in ITEMS {
            found |= self.items.delete(account)?;
        }
        self.vault.delete(&beside_entry(profile))?;
        Ok(found)
    }

    /// The account that stands for the sign-in from before profiles, when there is one.
    pub fn item_before_profiles(&self) -> Result<Option<String>, CliError> {
        if let Some(e) = self.items.reach().failure() {
            return Err(e);
        }
        for account in ITEMS {
            let found = match self.items.get_quiet(account)? {
                QuietRead::Found(_) => true,
                QuietRead::Absent => false,
                _ => self.items.get(account)?.is_some(),
            };
            if found {
                return Ok(Some(PASSWORD_ITEM.to_string()));
            }
        }
        Ok(None)
    }

    /// `auth key`: read every keychain item `profile`'s commands can need, so that each
    /// dialog of a new build is answered now and none is left for a run nobody watches.
    /// It stops at the first one that was not given.
    pub fn check_keys(&self, profile: &StoredProfile, args: &KeyArgs) -> Result<Keys, CliError> {
        let name = profile.name();
        let mut checks = vec![self.vault.check_key(args)?];
        if adopted(profile) {
            for account in ITEMS {
                if checks.iter().any(|c| c.failure().is_some()) {
                    break;
                }
                checks.push(key::check_item(&self.items, account, args, |_| Ok(()))?);
            }
        }
        Ok(Keys(
            checks
                .into_iter()
                .map(|check| {
                    check
                        .in_command(&format!("{BIN} auth key --profile {name}"))
                        .map_failure(|e| in_commands(e, name))
                })
                .collect(),
        ))
    }
}

/// What the keychain did with each item ([`Store::check_keys`]).
pub struct Keys(Vec<KeyCheck>);

impl Keys {
    /// `auth-key/v1` of the first item that was not given, or else of the vault's key,
    /// with `items` for all that were asked for. The exit code.
    pub fn emit(&self, json: bool) -> i32 {
        let failed = self.0.iter().find(|c| c.failure().is_some());
        let shown = failed.unwrap_or(&self.0[0]);
        if json {
            let mut v = shown.to_json();
            let items = self.0.iter().map(|c| {
                let mut item = c.to_json();
                if let Some(item) = item.as_object_mut() {
                    item.retain(|k, _| {
                        ["account", "read", "outcome", "dialog_needed", "grant"]
                            .contains(&k.as_str())
                    });
                }
                item
            });
            v["items"] = Value::Array(items.collect());
            output::json(&v);
        } else {
            for check in &self.0 {
                check.render();
            }
        }
        match failed.and_then(KeyCheck::failure) {
            Some(e) => {
                if !json {
                    eprintln!("error: {e}");
                }
                e.exit_code()
            }
            None => 0,
        }
    }
}

/// In a tests' run (`RPMFL_TEST_KEYS`, feature `test-keys`), refuse a portal off this
/// machine, so that no test can reach a real one. Every other build allows the host the
/// profile names.
pub fn test_portal_only(base_url: &str) -> Result<(), CliError> {
    #[cfg(feature = "test-keys")]
    if test_keys::dir()?.is_some() && !base_url.starts_with("http://127.0.0.1:") {
        return Err(CliError::Usage(
            "a run with RPMFL_TEST_KEYS talks to a portal on 127.0.0.1 alone".into(),
        ));
    }
    let _ = base_url;
    Ok(())
}

/// Whether `profile` adopted the sign-in from before profiles.
pub fn adopted(profile: &StoredProfile) -> bool {
    profile.legacy_credential().is_some()
}

fn beside_entry(profile: &StoredProfile) -> String {
    profile.storage().entry(ENTRY)
}

/// The error of a lost sign-in or a lost key, with rpmfl's own command as the way out.
fn in_commands(e: CliError, profile: &ProfileName) -> CliError {
    match e.reason() {
        Some(KEY_UNUSABLE) => e.with_remedy(format!(
            "`{BIN} auth reset` removes every entry of the vault and its key, for every \
             profile, and the sign-in from before profiles with them; then store the password \
             again with `{BIN} auth login --overwrite --profile <NAME>`"
        )),
        Some(Reason::CredentialUnreadable) => e.with_remedy(format!(
            "`{BIN} auth logout --forget --profile {profile}` removes it; then store the \
             password again and sign in"
        )),
        _ => e,
    }
}

/// The keychain of the black-box tests: files under their own home. Each `rpmfl` a test
/// runs is a new build, which a keychain item would make macOS ask about. In a build with
/// the feature `test-keys` alone, which no release has, so no variable moves a secret of
/// an installed `rpmfl` into a file.
#[cfg(feature = "test-keys")]
mod test_keys {
    use std::path::{Path, PathBuf};

    use pk_cli_auth::vault::KeyStore;
    use pk_cli_core::private_file::{self, Replace};
    use pk_cli_core::CliError;
    use pk_cli_secrets::{Reach, Secret};

    /// The test's `rpmfl` directory, when `$RPMFL_TEST_KEYS` is set.
    pub fn dir() -> Result<Option<PathBuf>, CliError> {
        let set = |name| std::env::var_os(name).filter(|v| !v.is_empty());
        if set("RPMFL_TEST_KEYS").is_none() {
            return Ok(None);
        }
        match set("XDG_CONFIG_HOME") {
            Some(base) => Ok(Some(PathBuf::from(base).join(crate::BIN))),
            None => Err(CliError::Usage(
                "RPMFL_TEST_KEYS goes with XDG_CONFIG_HOME, so a test's sign-ins are never the \
                 owner's"
                    .into(),
            )),
        }
    }

    /// Owner-only files in an owner-only directory, one for each item.
    pub struct Files(PathBuf);

    impl Files {
        pub fn at(dir: &Path) -> Self {
            Self(dir.join("test-keys"))
        }
    }

    fn failed(e: std::io::Error) -> CliError {
        CliError::Keychain(format!("the test's key file: {e}"))
    }

    impl KeyStore for Files {
        fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
            match std::fs::read_to_string(self.0.join(account)) {
                Ok(v) => Ok(Some(Secret::new(v))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(failed(e)),
            }
        }
        fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
            private_file::create_dir_all(&self.0).map_err(failed)?;
            let bytes = value.expose().as_bytes();
            private_file::write(&self.0.join(account), bytes, Replace::Always).map_err(failed)
        }
        fn delete(&self, account: &str) -> Result<bool, CliError> {
            match std::fs::remove_file(self.0.join(account)) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(failed(e)),
            }
        }
        fn reach(&self) -> Reach {
            Reach::Reachable
        }
    }

    #[cfg(all(test, unix))]
    #[test]
    fn the_files_are_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let keys = Files::at(dir.path());
        keys.set("password", &Secret::new("dummy")).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&keys.0), 0o700);
        assert_eq!(mode(&keys.0.join("password")), 0o600);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::vault::MemoryKeys;
    use pk_cli_config::profile::Profiles;

    fn full() -> Credentials {
        Credentials {
            password: Some("dummy-password".into()),
            session: Some("dummy-session".into()),
            device: Some("dummy-device".into()),
            pending: Some("dummy-pending".into()),
            beside: Beside {
                username: Some("someone".into()),
                host: Some("https://portal.example".into()),
                code_sent_at: Some(1_800_000_000),
                guard: PasswordGuard::default(),
            },
        }
    }

    /// `old`, which adopted the sign-in from before profiles, and `new`.
    fn profiles() -> (StoredProfile, StoredProfile) {
        let mut profiles = Profiles::default();
        let name = |n: &str| ProfileName::parse(n).unwrap();
        profiles.adopt_legacy(name("old"), PASSWORD_ITEM).unwrap();
        profiles.add(name("new"));
        let stored = |n: &str| profiles.stored(&name(n)).unwrap();
        (stored("old"), stored("new"))
    }

    fn store() -> (Arc<MemoryKeys>, Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemoryKeys::new());
        (keys.clone(), Store::at(keys, dir.path()), dir)
    }

    #[test]
    fn no_secret_is_debug_printed() {
        let dbg = format!("{:?}", full());
        assert!(
            dbg.contains("password: \"set\"") && !dbg.contains("dummy"),
            "{dbg}"
        );
    }

    /// Each change to the adopted sign-in goes to the item the release before profiles
    /// reads, and nothing else is written: not the password beside a new session.
    #[test]
    fn the_adopted_sign_in_is_written_item_by_item() {
        let (keys, store, _dir) = store();
        let (old, _) = profiles();
        assert_eq!(store.item_before_profiles().unwrap(), None);
        for (account, value) in [(PASSWORD_ITEM, "dummy-password"), (SESSION_ITEM, "ended")] {
            keys.set(account, &Secret::new(value)).unwrap();
        }
        assert_eq!(
            store.item_before_profiles().unwrap().as_deref(),
            Some("password")
        );
        let before = store.get(&old, Need::All).unwrap();
        let mut after = before.clone();
        after.session = Some("live".into());
        let written = keys.writes();
        store.put(&old, &before, &after).unwrap();
        assert_eq!(keys.writes(), written + 1);
        let item = |account: &str| keys.get(account).unwrap().map(|s| s.expose().to_string());
        assert_eq!(item(SESSION_ITEM).as_deref(), Some("live"));
        assert_eq!(item(PASSWORD_ITEM).as_deref(), Some("dummy-password"));

        store.put(&old, &after, &full()).unwrap();
        assert!(store.get(&old, Need::All).unwrap() == full());
        assert_eq!(item(PENDING_ITEM).as_deref(), Some("dummy-pending"));
        let mut spent = full();
        spent.spend_code();
        store.put(&old, &full(), &spent).unwrap();
        assert_eq!(item(PENDING_ITEM), None);
        assert!(store.delete(&old).unwrap());
        assert!(ITEMS.iter().all(|a| item(a).is_none()));
        assert!(store.get(&old, Need::All).unwrap() == Credentials::default());
    }

    /// An ordinary read of the adopted sign-in asks for no other item than the session.
    #[test]
    fn a_read_needs_the_session_item_alone() {
        let (keys, store, _dir) = store();
        let (old, _) = profiles();
        for account in ITEMS {
            keys.set(account, &Secret::new("dummy")).unwrap();
        }
        let before = keys.reads();
        let creds = store.get(&old, Need::Session).unwrap();
        assert_eq!(keys.reads(), before + 1);
        assert!(creds.session.is_some() && creds.password.is_none());
    }

    #[test]
    fn another_profile_has_one_entry_of_its_own() {
        let (keys, store, _dir) = store();
        let (old, new) = profiles();
        store.put(&new, &Credentials::default(), &full()).unwrap();
        assert!(store.get(&new, Need::Session).unwrap() == full());
        assert!(store.get(&old, Need::All).unwrap() == Credentials::default());
        assert!(ITEMS.iter().all(|a| keys.get(a).unwrap().is_none()));
        store.put(&new, &full(), &Credentials::default()).unwrap();
        assert_eq!(store.vault.entry_count().unwrap(), 0);
        assert!(!store.delete(&new).unwrap());
    }

    /// A keychain that refuses to store a password, as a person can.
    struct NoPassword(MemoryKeys);

    impl KeyStore for NoPassword {
        fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
            self.0.get(account)
        }
        fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
            match account {
                PASSWORD_ITEM => Err(CliError::Keychain("denied".into())),
                _ => self.0.set(account, value),
            }
        }
        fn delete(&self, account: &str) -> Result<bool, CliError> {
            self.0.delete(account)
        }
    }

    /// A new password whose item could not be written leaves the old one's record: a
    /// refused password stays stopped.
    #[test]
    fn a_record_outlives_a_password_that_was_not_stored() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(NoPassword(MemoryKeys::new()));
        keys.0.set(PASSWORD_ITEM, &Secret::new("refused")).unwrap();
        let store = Store::at(keys.clone(), dir.path());
        let (old, _) = profiles();
        let before = store.get(&old, Need::All).unwrap();
        let mut refused = before.clone();
        refused.beside.guard = blocked();
        store.put(&old, &before, &refused).unwrap();
        let mut new = refused.clone();
        new.new_password("someone", "fresh".into()).unwrap();
        assert!(store.put(&old, &refused, &new).is_err());
        let now = store.get(&old, Need::All).unwrap();
        assert!(now.beside.guard.record().is_some(), "the record went");
        assert_eq!(
            now.password.as_ref().map(Sensitive::expose),
            Some("refused")
        );
    }

    /// A record of a refusal, as `send_password` writes it.
    fn blocked() -> PasswordGuard {
        let mut entry = serde_json::json!({});
        let mut guard: PasswordGuard = serde_json::from_value(entry.take()).unwrap();
        let _ = pk_cli_auth::password_guard::send_password(
            &mut guard,
            |g| g,
            1_800_000_000,
            pk_cli_auth::password_guard::Sender::Run,
            |_| Ok(()),
            |_| unreachable!(),
            |_| -> Result<(), _> {
                Err(pk_cli_auth::password_guard::Unsigned::because(
                    pk_cli_auth::password_guard::Why::Refused,
                    CliError::Auth("refused".into()),
                ))
            },
        );
        guard
    }

    /// `auth key` asks for every item a later run can need, the vault's key among them.
    #[test]
    fn a_key_check_asks_for_every_item() {
        let (keys, store, _dir) = store();
        let (old, new) = profiles();
        store.put(&old, &Credentials::default(), &full()).unwrap();
        let asked = |p: &StoredProfile| -> Vec<String> {
            let keys = store.check_keys(p, &KeyArgs::default()).unwrap();
            keys.0.iter().map(|c| c.account.clone()).collect()
        };
        assert_eq!(
            asked(&old),
            [
                "vault-key",
                "session",
                "password",
                "device-token",
                "pending-session"
            ]
        );
        assert_eq!(asked(&new), ["vault-key"]);
        keys.refuse(pk_cli_auth::vault::Refusal::Denied);
        assert_eq!(asked(&old).len(), 1, "one that was not given ends it");
    }
}
