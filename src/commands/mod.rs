//! Domain command modules. Each read emits the provider payload (plus a
//! `schema` tag) in `--json` mode and a shaped table/kv view in text mode.

pub mod api;
pub mod bills;
pub mod documents;
pub mod misc;
pub mod properties;
pub mod summary;
pub mod transactions;

use pk_cli_core::{output, CliError, CommonArgs};
use serde_json::Value;

use crate::account::Account;
use crate::client::Portal;

// §1.4's column projection now lives in the shared crate; re-exported so the
// command modules keep their short `use super::{emit, table_view}`.
pub use pk_cli_core::output::table_view;

/// What a command that reads the account has: the family's flags, and the account of
/// `--profile`.
pub struct Ctx<'a> {
    pub common: &'a CommonArgs,
    pub account: &'a Account<'a>,
}

impl<'a> Ctx<'a> {
    /// A portal session with the profile's stored one. Expiry surfaces as a
    /// `CliError::Auth` (exit 3) on the first read, pointing at `auth login`: a read
    /// never signs in. A cookie the portal rotates is kept when the session is let go.
    pub fn client(&self) -> Result<Session<'a>, CliError> {
        // The keychain reads in here can wait on a permission dialog, so name that wait
        // instead of sitting silent.
        let portal = crate::diag::keychain(self.common.quiet, || self.account.client())?;
        Ok(Session {
            portal,
            account: self.account,
        })
    }
}

/// A portal session of one command, which keeps a rotated session cookie when it ends.
pub struct Session<'a> {
    portal: Portal,
    account: &'a Account<'a>,
}

impl std::ops::Deref for Session<'_> {
    type Target = Portal;
    fn deref(&self) -> &Portal {
        &self.portal
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.account.keep_rotated(&self.portal);
    }
}

/// Emit a DTO, taking the `--json` flag off the context.
///
/// A thin adapter over `pk_cli_core::output::emit`, which owns the contract.
pub fn emit(ctx: &Ctx, schema: &str, payload: Value, text: impl FnOnce(&Value)) {
    output::emit(ctx.common.json, schema, payload, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn table_view_selects_and_skips_missing() {
        let items = vec![json!({ "a": 1, "b": 2, "c": 3 }), json!({ "a": 4 })];
        let rows = table_view(&items, &["a", "c"]);
        assert_eq!(rows[0], json!({ "a": 1, "c": 3 }));
        // Absent columns are omitted rather than nulled (SPEC: omit-don't-null).
        assert_eq!(rows[1], json!({ "a": 4 }));
    }
}
