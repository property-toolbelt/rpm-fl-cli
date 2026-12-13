# Changelog

All notable changes to `rpmfl` are documented here. Newest first. The project follows
[SemVer](https://semver.org/); until 1.0, minors carry the breaking-change signal.

## 0.4.0 — unreleased

Each portal login is a profile, and every command that reads an account names one with
`--profile <NAME>`. There is no default profile, and no variable or setting picks one. The
stored password is not sent again after the portal refused it.

**Breaking**

- Every account command (`summary`, `properties`, `ownerships`, `transactions`, `charges`,
  `bills`, `documents`, `statements`, `approvals`, `forms`, `api`, `auth login|status|retry|
  logout|set-credential|key`, `config set|unset base_url|username`) needs `--profile <NAME>`;
  without one it is exit 2 (`profile_required`) before any keychain read. `profiles`,
  `info`, `completions`, `self-update`, `auth reset`, `config path` and `config set|unset
  timeout_secs` refuse it.
- `base_url` and `username` belong to a profile. A profile with no `base_url` is exit 2
  naming `rpmfl --profile <NAME> config set base_url`. `$RPMFL_BASE_URL` and
  `$RPMFL_USERNAME` are no longer read; `$RPMFL_TIMEOUT` still is.
- `rpmfl mcp` acts for the profile of `--profile`, also after a rename, and reads its session
  from the keychain alone: `$RPMFL_SESSION` is no longer read. Listing the tools needs no
  profile; a call without one says to set it. The Claude Desktop extension asks for the
  profile.
- `auth login` without a terminal requests no code. When the portal wants one, the sign-in
  stops (exit 3, `password_needs_person`) and is on record; 0.3.3 had a code texted and
  parked the login. `--non-interactive` likewise.
- `auth login` stores a new password only with `--overwrite` when one is stored.

**The sign-in from before profiles** becomes a profile with `rpmfl profiles adopt <NAME>`.
Its password, session, device token and parked login stay in their keychain items, and its
`base_url` and `username` at the top level of the config, where 0.3.3 reads them;
`config set base_url|username` of that profile writes both. Before `config set username`
changes that profile's email, the stored sign-in is marked as the earlier one's. A new
profile keeps its sign-in in a vault whose key is in the keychain.

**The password guard** (cli-common's `password_guard`):

- Only `auth login` and `auth retry` send the stored password, under the refresh lock; no
  read signs in. What came of each try is kept beside the password.
- The login page again with "Invalid email or password" is a refusal; with "locked", a
  lock. Neither is sent again until `auth retry` or a new password.
- No answer after the post, or a 500, leaves the outcome unknown: one more `auth login`
  after 15 minutes, then none. So does a session the portal sends straight back to its login
  page; a check that fails any other way keeps the session. 400, 403, 404, 429 and 502-504,
  or no connection, judge nothing.
- `auth status` shows `password_block`.
- A sign-in records the portal host it was made at, as it records the email. After a
  profile's `base_url` changes, its stored password and session go nowhere (exit 3,
  `account_mismatch`) until `auth login --overwrite` stores a password for the new host,
  which also drops the old host's device trust and parked login. The sign-in from before
  profiles is marked with the earlier `base_url` before `config set base_url` changes it.
- A session cookie the portal rotates is stored only after a read it answered as signed
  in, never one set on a redirect to the login or code page.

**New**

- `rpmfl profiles list|add|rename|remove|adopt|leftovers`.
- `auth retry` (`auth-retry/v1`): sends the stored password once more, after asking; with
  nothing on record it says so and asks nothing.
- `auth key` (`auth-key/v1`): reads every keychain item a later run can need, so each
  dialog can be answered at the screen.
- `auth reset` (`auth-reset/v1`): for a lost vault key, removes every sign-in of every
  profile and the keychain items from before profiles.
- `auth logout --forget` removes the profile's password, device token and parked login, and
  the `rpmfl mcp --http` token; other profiles' settings and the shared ones stay.
- cli-common v0.57.0, up from v0.27.0.

**Callers on the maintainer's machine**, none changed by this release:

| Caller | How it runs rpmfl | `--profile` |
|---|---|---|
| cli-mcp `rpmfl_cli` | any command | only when the model passes one |
| claude-plugins `rpm-fl-cli` plugin | `rpmfl mcp` | no: the server starts, each call asks for the profile |
| claude-plugins `organize-scans` skill | `rpmfl documents …`, `rpmfl auth login` | no |
| tax-cli `tax pull` | `rpmfl summary --json`, then `rpmfl auth login --non-interactive` on a lapsed session | no; an open tax PR passes the registry's profile |

### Rolling back to 0.3.3

1. With this release, run `rpmfl --profile <NAME> auth status` for the adopted profile. If
   it shows a `password_block`, store the right password first (`auth login --overwrite`):
   0.3.3 keeps no record, and sends the stored password on every `auth login`.
2. Copy `~/.config/rpmfl/config.json`. 0.3.3 reads its top-level keys, and drops the
   `profiles` section the next time its `config set|unset` writes the file.
3. Install 0.3.3 (its release tarball, or `cargo install --locked --git
   https://github.com/property-toolbelt/rpm-fl-cli --tag v0.3.3`). It reads the adopted
   profile's keychain items as they are. A profile kept in the vault does not exist for it.

**Way back to 0.4.0**: install it, and put the copied config back if 0.3.3 rewrote it.

## 0.3.3 — 2026-11-03

- `rpm_transactions`, `rpm_rent` and `rpm_documents` page by position, so a row that arrives between
  pages repeats nothing and skips nothing. Rows of the same day now run in a fixed order of their
  own. A cursor from an earlier version still works, as the count of rows it holds.
- `rpm_transactions` reads the whole period on each page, and asks for a narrower one past 90 seconds
  or 5,000 entries. A row posted during that read comes back once. One removed during it can still be
  missed, since the portal pages by offset.
- A row with no `id` is now an upstream error, since the id decides a row's position.
- `auth logout --forget` attempts every step and reports every failure, where the first failure used
  to stop the rest. When it removed a connector token, it says a running `rpmfl mcp --http` keeps
  accepting that token until it stops, whatever else failed.
  When the keychain held none, it says so and names `$RPMFL_MCP_TOKEN`.
- On Windows, a session too long for one credential is split and read back as one.
- cli-common v0.27.0, up from v0.24.0.

## 0.3.2 — 2026-11-03

- The portal host must be `https`, or `http` to this machine, before a password or a
  session goes to it. This covers `base_url`, `$RPMFL_BASE_URL`, a full URL given to
  `rpmfl api` and a document link. A tool refuses a host off `https` before it reads the
  keychain.
- A redirect that leaves `https` is an error, and the sign-in forms, which carry the
  password or a code, follow a redirect only on the portal's host. `rpmfl auth login`
  refuses a host off `https` before it reads or writes the stored password.
- A network failure names the portal's origin, not the whole URL, and says why a redirect
  was refused.
- CI: the workflow's token is read-only at the top level.
- cli-common v0.24.0, up from v0.23.0.

## 0.3.1 — 2026-11-03

- README and SECURITY.md say plainly what the memory-only session means: Claude starts a
  new server for each launch or session, and each one starts from the session last stored,
  which only `rpmfl` commands advance. `rpmfl auth status --verify` advances it without
  signing in, as long as it still works.
- `auth logout --forget` removes the `mcp --http` token through the name cli-common writes
  it under, not a copy of that name.
- Release workflow: the release action is pinned to a commit.
- cli-common v0.23.0, up from v0.21.0. A failed keychain call from a tool now reads "the OS
  keychain could not be used".

## 0.3.0 — 2026-11-03

- `rpmfl mcp`: five read-only tools for Claude: `rpm_summary`, `rpm_properties`,
  `rpm_transactions`, `rpm_rent` and `rpm_documents`. They run over stdio for Claude Code
  and Claude Desktop, and with `--http` on 127.0.0.1 behind a bearer token for Claude on
  the web and mobile through your own Cloudflare Worker and tunnel. No tool can approve
  an estimate, sign a form, make a contribution or change anything at the portal.
- `rpmfl mcp` reads `$RPMFL_SESSION` before the keychain. It never signs in, sends the
  password, asks for a two-factor code or writes the keychain, and reads the config and
  the session on each call. A changed portal answer is an error rather than a zero total
  or an empty list. Every other command is unchanged.
- Releases attach `rpmfl-<version>.mcpb`, a Claude Desktop extension, and a Windows
  x86_64 tarball.
- `self-update` says to restart a running `rpmfl mcp --http` and to install the new
  `.mcpb`.
- cli-common v0.21.0, up from v0.15.1. Rust 1.89 or later.
- Fixtures: lease and move-in dates are now dummies.
