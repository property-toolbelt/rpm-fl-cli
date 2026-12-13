# rpmfl — Real Property Management owner portal CLI

[![CI](https://github.com/property-toolbelt/rpm-fl-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/property-toolbelt/rpm-fl-cli/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/property-toolbelt/rpm-fl-cli?sort=semver)](https://github.com/property-toolbelt/rpm-fl-cli/releases)
[![license](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](#license)

Read your rental portfolio from the command line: properties and leases, the
owner ledger, rent charges, unpaid bills, 1099s and management agreements —
all from the AppFolio owner portal your property manager gives you. Fast,
keychain-secured, agent-friendly.

Every command is a **read**. Nothing in this CLI moves money, approves an
estimate, or changes a setting. `rpmfl mcp` serves the same reads to Claude.

> Unofficial and not affiliated with AppFolio or Real Property Management.
> It drives the portal's own undocumented JSON endpoints, which can change
> without notice. See [`docs/api.md`](docs/api.md).

## Install

```console
# from source (recent stable Rust; MSRV 1.89)
$ cargo install --git https://github.com/property-toolbelt/rpm-fl-cli --locked
$ make install        # cargo install --locked --path . --force
```

Prebuilt tarballs ship with each release; `rpmfl self-update` pulls the latest.

## Quick start

Each portal login is a profile, and every command that reads an account names one with
`--profile <NAME>`. There is no default profile, and no variable or setting picks one.

```console
$ rpmfl profiles add home
$ rpmfl --profile home config set base_url https://<subdomain>.appfolio.com   # your portal's URL
$ rpmfl --profile home config set username owner1@example.com
$ rpmfl --profile home auth login     # prompts for password, then the 2FA code
$ rpmfl --profile home summary
```

A command that reads an account without `--profile` is exit 2, and so is a profile with
no `base_url`; neither reads the keychain. `rpmfl profiles list` shows the names.

`auth login` stores your password in the OS keychain and caches the portal
session there too. Later commands reuse the session; no command but `auth login` and
`auth retry` ever sends the password. When the portal expires the session, any command
exits 3 and tells you to run `auth login` again.

Upgrading from 0.3: the sign-in you had becomes a profile with `rpmfl profiles adopt
<NAME>`, which keeps its keychain items and its `base_url` and `username`, so 0.3.3 can
still read them.

`rpmfl auth status` answers from local state — it reports whether a session is
*stored*, which stays "yes" after the portal has quietly expired it. Add
`--verify` to spend one cheap read and get a truthful answer (exit 3 when the
session is dead), which is what a script should gate on.

To load the password from a password manager instead of typing it:

```console
$ op read 'op://Private/<your-portal-item>/password' \
    | rpmfl --profile home auth set-credential --stdin --overwrite
```

### Two-factor

AppFolio challenges unrecognized devices. On a terminal, `rpmfl auth login`
has the portal send a code and prompts for it. A code is a text message to a
person, so without a terminal — a script, CI, an agent — no code is ever
requested: the sign-in stops (exit 3, `password_needs_person`) and is on record,
and no run without a person sends the password again until one runs `auth login`
or `auth retry` at a terminal. If a prompt for a code was left unanswered, finish
that login with:

```console
$ rpmfl --profile home auth login --code 123456
```

That run resumes the parked session rather than starting a new one, because the
portal only honors a code against the session that requested it. While that code
can still be entered (exit 3, `code_waiting`), `auth login` asks for no other;
`--new-code` does. `--channel call` switches from SMS to a voice call when texts
are slow.

After one successful login, `rpmfl` stores the portal's 30-day "remember this
device" token, so `auth login` after a lapsed session usually needs no code at
all — you should only be asked roughly once a month.

### When a sign-in does not work

What came of each try of the stored password is kept beside it. After the portal
refuses it or says the account is locked, nothing sends it again (exit 3,
`password_refused` or `account_locked`), since each failed sign-in counts toward
the account's lock. A try with no answer, or a 500, allows one more `auth login`
after 15 minutes, and after a second, none (`password_outcome_unknown`). A session
the portal sends straight back to its login page counts as no answer; a check that
fails any other way keeps the session. `auth status` shows `password_block`.

```sh
rpmfl --profile home auth retry               # send it once more, after you checked; asks first
rpmfl --profile home auth login --overwrite   # store another password and sign in
```

`auth retry` with nothing on record says so and sends nothing.

A sign-in is for the portal host it was made at. After `config set base_url` points a
profile at another host, its stored password and session are sent nowhere (exit 3,
`account_mismatch`) until `auth login --overwrite` stores a password for the new one. [`docs/api.md`](docs/api.md)
covers the device-trust behaviour and the send-code endpoint, which is an XHR
rather than the form the page appears to submit.

## Commands

```console
rpmfl summary [--since 2026-01-01] [--until 2026-08-06] # cash in/out, disbursements, unpaid bills
rpmfl properties list                                   # addresses, units, occupancy, lease end
rpmfl properties get <ID>                               # one property in detail
rpmfl ownerships                                        # who owns what, and what share
rpmfl transactions list [--type cash-in] [--limit N]    # the owner ledger
rpmfl charges [--since …] [--until …]                   # rent charged to tenants
rpmfl bills list                                        # unpaid bills
rpmfl bills balances                                    # outstanding balance per property
rpmfl documents list                                    # 1099s, W-9s, agreements, insurance
rpmfl documents get <ID> [-o FILE] [--url]              # download one
rpmfl statements [--limit N]                            # published owner packets
rpmfl approvals [--page N]                              # estimates awaiting your decision
rpmfl forms                                             # documents needing a signature
rpmfl api <PATH> [--query k=v]                          # raw portal passthrough
rpmfl mcp [--new-token | --http --port 8751]            # read-only tools for Claude
rpmfl auth login|status [--verify]|retry|logout|set-credential|key # one profile's sign-in
rpmfl auth reset                                        # a lost vault key: removes every sign-in
rpmfl profiles list|add|rename|remove|adopt|leftovers   # the profiles, one per portal login
rpmfl config path|show|set|unset                        # non-secret settings
rpmfl completions <shell> | rpmfl info | rpmfl self-update
```

Global flags: `--profile <NAME>` (required by every command above that reads an
account), `--json`, `-v/--verbose`, `-q/--quiet`, `--no-color`, `--timeout <SECS>`.
`profiles`, `info`, `completions`, `self-update`, `auth reset` and `config path` take no
`--profile`.

### When a command seems to hang

It is usually the OS keychain, not the portal. macOS scopes an "Always Allow"
grant to the binary's code signature, so an unsigned rebuild silently revokes
it and the next run parks inside `securityd` waiting for a permission dialog —
with nothing printed. `rpmfl` now names that wait on stderr after a few
seconds, and `-v` times every request:

```console
$ rpmfl -v --profile home properties list
rpmfl: waiting on the OS keychain — if macOS is showing a permission dialog, choose "Always Allow" so future runs skip it (4s elapsed)
rpmfl: GET /oportal/api/owner_properties -> HTTP 200 in 0.31s
```

Choose "Always Allow" once and it stops. Build with `make release` / `make
install` rather than bare `cargo`, so the binary keeps the stable signing
identity. `--timeout <SECS>` (default 45) bounds a stalled request;
`rpmfl config set timeout_secs 20` makes a smaller budget stick, which matters
for tool wrappers with a 60s limit.

## Use with Claude

`rpmfl mcp` serves five read-only tools to Claude over MCP: `rpm_summary`,
`rpm_properties`, `rpm_transactions`, `rpm_rent` and `rpm_documents`. Nothing can
approve an estimate, sign a form, make a contribution or change anything at the portal.
Document results name documents and carry no link and no contents.

The server acts for one profile, named when it starts, and reads that profile's
session, also after the profile is renamed. Listing the tools needs none; a call without
one says to set it.

**Claude Code.** After `rpmfl --profile home auth login`:

```sh
claude mcp add rpm -- rpmfl mcp --profile home
```

Or install the `rpm-fl-cli` plugin from
[claude-plugins](https://github.com/piekstra/claude-plugins), and give it the profile.

**Claude Desktop.** Download `rpmfl-<version>.mcpb` from the
[latest release](https://github.com/property-toolbelt/rpm-fl-cli/releases/latest) and open it.
It asks for the profile and nothing else: the bundled `rpmfl` reads the session your
installed `rpmfl` cached for it. On macOS the bundled binary is a different program to the keychain, so its
first call raises a keychain prompt for the `piekstra.rpmfl` item; choose **Always
Allow**, or every call will ask again.

Any other MCP client that launches a local server can run `rpmfl mcp`.

The tools never sign in, never send your password and never ask for a two-factor code.
When the portal's session expires, they say so, and you run `rpmfl --profile <NAME> auth
login` again.
Plan on that: the server keeps a rotated session cookie in memory only, Claude starts a
new server for each launch or session, and each new one starts from the session last
stored, which only `rpmfl` commands advance. `rpmfl auth status --verify` advances the
stored session without signing in, as long as it still works. How long the portal lets an
idle session live has not been measured.

No variable gives the tools a session: `$RPMFL_SESSION` is no longer read.

**Claude on the web and mobile.** claude.ai reaches tools through a remote connector,
and your portal session stays on your computer, so `rpmfl` serves the same tools from
your computer to a connector you deploy into your own Cloudflare account:

```console
$ rpmfl mcp --new-token            # once: a bearer token, saved in the keychain and printed for the Worker
$ rpmfl mcp --http --port 8751     # serve on 127.0.0.1 only
```

The connector, [cli-common's `connector/`](https://github.com/piekstra/cli-common/tree/main/connector#tools-from-your-computer-home-modules),
reaches that port through a Cloudflare Tunnel in your account; its README walks through
the tunnel, the VPC service, a launchd agent that keeps the server running, and the
`HOME_RPM_TOKEN` secret, with the threat model. `--http` binds 127.0.0.1 only, refuses
to start without the token, refuses any request whose `Host` is not loopback or that
carries an `Origin`, and serves the read-only tools only. Your portal password and
session never leave your computer, but tool results do: portfolio totals, property
addresses, rent and lease dates, ledger entries with tenant and vendor names, rent
charges and document names pass through Cloudflare and reach Claude
([`SECURITY.md`](SECURITY.md)). While the computer sleeps, the tools answer that it is
offline.

After `rpmfl self-update`, restart the server: a running one keeps the old code, and its
launchd agent restarts it only when it exits. Its start line names the version.

```console
$ launchctl kickstart -k gui/$(id -u)/com.piekstra.rpmfl-mcp-http
```

`self-update` does not reach a Claude Desktop extension, which runs its own copy.
Install the new release's `.mcpb` too.

## Examples

A period overview:

```console
$ rpmfl --profile home summary --since 2026-01-01
cash_in: 24000.0
cash_out: 3000.0
disbursements: 18000.0
net: 21000.0
period:
  end: 08/06/2026
  start: 01/01/2026
unpaid_bills: 0.0
```

The ledger, filtered and machine-readable:

```console
$ rpmfl --profile home transactions list --type cash-out --limit 3
POSTEDON | TYPE | AMOUNT | PARTYNAME | DESCRIPTION
2026-07-09 | cashOut | 350.0 | Sample Property Mgmt | Replace CO detectors
2026-07-09 | cashOut | 300.0 | Sample Property Mgmt | Management fees

$ rpmfl --profile home --json transactions list --type cash-out --limit 3 \
    | jq '[.transactions[] | {postedOn, amount, description}]'
```

Pull this year's 1099:

```console
$ rpmfl --profile home documents list
ID   | NAME                 | CATEGORY             | DATE       | SIZE
1001 | Owner_1099_2025.pdf  | shared               | 2026-01-18 | 34099
1002 | Management Agreement | management-agreement | 2025-04-08 |

$ rpmfl --profile home documents get 1001 -o ~/Documents/taxes/1099-2025.pdf
```

`documents` follows the family's shared **`documents/v1`** profile: `list`
emits a `document-list/v1` envelope (`.items[]` of `{id, name, category, date}`,
with rpmfl's `shared_at`/`size`/`content_type`/`folder_name` kept as provider
extras) and `get` emits `document-download/v1`. Every read takes `--json`, which emits the
portal payload plus a `schema` tag so downstream tools can version against it.

## Configuration

Non-secret settings live in `~/.config/rpmfl/config.json` (`rpmfl config
path`): each profile's `base_url` and `username` (`rpmfl --profile <NAME> config
set …`), and `timeout_secs`, which every profile shares and which takes no
`--profile`. The profile that adopted the sign-in from before profiles keeps the
top-level `base_url` and `username` too, which 0.3.3 reads. Secrets never go there:
a profile's password, session cookie, device token and parked login are in a vault
whose key is in the OS keychain under service `piekstra.rpmfl`; the adopted
sign-in keeps its keychain items. `$RPMFL_BASE_URL`, `$RPMFL_USERNAME` and
`$RPMFL_SESSION` are no longer read; `$RPMFL_TIMEOUT` still sets `--timeout`.

After an update, run `rpmfl --profile <NAME> auth key` at the screen and answer each
keychain dialog with Always Allow, so none is left for a run nobody watches. If the
vault's key is lost, `rpmfl auth reset` removes every sign-in, of every profile, and
the keychain items from before profiles.

`base_url` has no default. AppFolio issues a subdomain per property-management
company, so there is no host that would be right for everyone — and hardcoding
one would disclose whose portal a given install talks to. Set it once; it
stays in your local config, which is outside this repo.

## Exit codes

`0` ok · `2` usage · `3` auth (log in again) · `4` not found · `5` portal or
network failure · `1` anything else.

## Development

```console
$ make verify     # fmt-check + clippy -D warnings + tests + offline smoke
$ make dev        # debug build, re-signed so keychain grants survive rebuilds
```

Tests are offline: a black-box surface suite plus contract tests over captured
portal responses in `tests/fixtures/`, which are scrubbed of real names,
addresses, balances, and IDs (see
[`tests/fixtures/README.md`](tests/fixtures/README.md)).

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General Public
License, version 3 only (AGPL-3.0-only); see [LICENSE](LICENSE). Releases up to
and including v0.3.3 were published under MIT OR Apache-2.0.
