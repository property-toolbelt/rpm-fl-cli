//! Non-secret settings (`~/.config/rpmfl/config.json`).
//!
//! Each profile keeps its portal host and login email. The top-level `base_url`
//! and `username` are the ones from before profiles: the profile that adopted that
//! sign-in reads them, and writes them when they change, so the release before
//! profiles still finds them. The portal password, the session and the device
//! token are never here: see [`crate::credentials`].

use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_core::CliError;
use serde::{Deserialize, Serialize};

use crate::BIN;

/// Per-request HTTP budget when neither `--timeout` nor `timeout_secs` says
/// otherwise. Generous next to the portal's usual sub-second answers, but
/// small enough that one stalled request still fits inside the conventional
/// 60s budget of a wrapping tool.
pub const DEFAULT_TIMEOUT_SECS: u64 = 45;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// The portal host from before profiles, the adopted profile's: e.g.
    /// `https://<subdomain>.appfolio.com`.
    ///
    /// Deliberately has no default: the subdomain is issued per property-
    /// management company, so baking one in would both be wrong for everyone
    /// else and disclose which company this install belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,

    /// The login email from before profiles, the adopted profile's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,

    /// Per-request HTTP timeout in seconds (default [`DEFAULT_TIMEOUT_SECS`];
    /// the `--timeout` flag overrides for one invocation). Shared by every profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,

    /// The profiles, one for each portal login.
    #[serde(default, skip_serializing_if = "Profiles::is_empty")]
    pub profiles: Profiles,
}

/// What the config keeps for one profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// The portal host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// The login email, an identity label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

impl Config {
    /// `profile`'s own settings, with the top-level ones from before profiles where it
    /// adopted that sign-in and has none of its own.
    pub fn settings_of(&self, profile: &StoredProfile) -> Result<Settings, CliError> {
        let own: Settings = self.profiles.settings(profile.name())?;
        if profile.legacy_credential().is_none() {
            return Ok(own);
        }
        Ok(Settings {
            base_url: own.base_url.or_else(|| self.base_url.clone()),
            username: own.username.or_else(|| self.username.clone()),
        })
    }

    /// The portal host of `profile`: exit 2 with the command that sets it, when it has
    /// none. No variable supplies one: it decides where a password goes.
    pub fn base_url(&self, profile: &StoredProfile) -> Result<String, CliError> {
        self.settings_of(profile)?
            .base_url
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| no_host(profile.name()))
    }

    /// The login email `profile` signs in with.
    pub fn username(&self, profile: &StoredProfile) -> Result<Option<String>, CliError> {
        Ok(self
            .settings_of(profile)?
            .username
            .filter(|u| !u.trim().is_empty()))
    }

    /// The effective per-request HTTP budget.
    ///
    /// Clamped to at least one second *here*, not only at the `config set` /
    /// `--timeout` boundaries: a hand-edited config file can carry
    /// `timeout_secs: 0`, and trusting it would zero the connect budget and
    /// silently fail every request.
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS).max(1))
    }
}

/// The error of a profile with no portal host.
pub fn no_host(profile: &ProfileName) -> CliError {
    CliError::Usage(format!("profile `{profile}` has no portal host")).with_remedy(format!(
        "run `{BIN} config set base_url https://<subdomain>.appfolio.com --profile {profile}` \
         (your property manager's portal URL)"
    ))
}

/// Config keys settable via `rpmfl config set <key> <value>`: `timeout_secs` for every
/// profile, `base_url` and `username` for the one of `--profile`.
pub const KNOWN_KEYS: &[&str] = &["base_url", "username", "timeout_secs"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_defaults_and_overrides() {
        assert_eq!(
            Config::default().timeout(),
            std::time::Duration::from_secs(DEFAULT_TIMEOUT_SECS)
        );
        let cfg = Config {
            timeout_secs: Some(10),
            ..Config::default()
        };
        assert_eq!(cfg.timeout(), std::time::Duration::from_secs(10));
        // A hand-edited `timeout_secs: 0` must not zero the request budget.
        let cfg = Config {
            timeout_secs: Some(0),
            ..Config::default()
        };
        assert_eq!(cfg.timeout(), std::time::Duration::from_secs(1));
    }

    /// The adopted profile reads the host and the email from before profiles; another
    /// profile does not, and has no host until it is given one.
    #[test]
    fn only_the_adopted_profile_reads_the_settings_item_before_profiles() {
        let mut cfg = Config {
            base_url: Some("https://old.appfolio.com".into()),
            username: Some("owner1@example.com".into()),
            ..Config::default()
        };
        let name = |n: &str| ProfileName::parse(n).unwrap();
        cfg.profiles.adopt_legacy(name("home"), "password").unwrap();
        cfg.profiles.add(name("work"));
        let home = cfg.profiles.stored(&name("home")).unwrap();
        let work = cfg.profiles.stored(&name("work")).unwrap();
        assert_eq!(cfg.base_url(&home).unwrap(), "https://old.appfolio.com");
        assert_eq!(
            cfg.username(&home).unwrap().as_deref(),
            Some("owner1@example.com")
        );
        let e = cfg.base_url(&work).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(e.to_string().contains("--profile work"), "{e}");
        assert_eq!(cfg.username(&work).unwrap(), None);
    }
}
