//! `rpmfl profiles`: what the shared command needs to know of this CLI.

use pk_cli_auth::profile::{remove_vault_leftover, vault_leftovers};
use pk_cli_config::profile::command::{update_in, Change, DropEntry, ProfileHost};
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{DefaultHelp, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::CliError;

use crate::config::Config;
use crate::credentials::Store;
use crate::BIN;

pub struct Host<'a> {
    pub config: &'a ConfigStore,
    pub store: &'a Store,
}

impl ProfileHost for Host<'_> {
    type Help = DefaultHelp;

    fn bin(&self) -> &str {
        BIN
    }

    fn load(&self) -> Result<Profiles, CliError> {
        Ok(self.config.load::<Config>()?.profiles)
    }

    fn save(&self, profiles: &Profiles) -> Result<(), CliError> {
        self.update(&mut |now| {
            *now = profiles.clone();
            Ok(())
        })
    }

    fn update(&self, change: Change<'_>) -> Result<(), CliError> {
        update_in(self.config, |cfg: &mut Config| &mut cfg.profiles, change)
    }

    /// By name, so it needs no key. The email and the host from before profiles go with
    /// the profile that adopted that sign-in: they are that account's.
    fn remove_data(&self, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
        self.store.vault.reachable()?;
        self.store.lock.forget_then(
            || self.store.delete(gone),
            || {
                if gone.legacy_credential().is_some() {
                    self.config.update(|cfg: &mut Config| {
                        cfg.username = None;
                        cfg.base_url = None;
                        Ok(())
                    })?;
                }
                drop_entry()
            },
        )?;
        Ok(())
    }

    fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        vault_leftovers(&self.store.vault, args, &[], found)
    }

    fn remove_leftover(&self, left: &Leftover) -> Result<(), CliError> {
        self.store
            .lock
            .forget(|| remove_vault_leftover(&self.store.vault, left))?;
        Ok(())
    }

    fn legacy_credential(&self) -> Result<Option<String>, CliError> {
        self.store.item_before_profiles()
    }
}
