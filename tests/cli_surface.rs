//! Offline black-box tests: the command surface, the error contract, and the
//! exit codes. Nothing here touches the network or the keychain: every test has a home
//! of its own, with one profile, `home`, and the tests' key store in files.

use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;

thread_local! {
    /// A home for each test, with the profile `home` and its host, nothing signed in.
    /// Each test runs on a thread of its own, which drops it when the test ends.
    static HOME: tempfile::TempDir = {
        let dir = tempfile::tempdir().unwrap();
        for args in [
            &["profiles", "add", "home"][..],
            &["--profile", "home", "config", "set", "base_url", "https://portal.invalid"],
            &["--profile", "home", "config", "set", "username", "owner1@example.com"],
        ] {
            bare(dir.path()).args(args).assert().success();
        }
        dir
    };
}

fn bare(dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("rpmfl").expect("binary builds");
    cmd.env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("RPMFL_TEST_KEYS", "1")
        .env_remove("RPMFL_USERNAME")
        .env_remove("RPMFL_BASE_URL")
        .env_remove("RPMFL_TIMEOUT")
        .current_dir(dir);
    cmd
}

fn home() -> PathBuf {
    HOME.with(|dir| dir.path().to_path_buf())
}

fn rpmfl() -> Command {
    bare(&home())
}

/// For a command that reads an account: its profile, which has no sign-in.
fn as_home() -> Command {
    let mut cmd = rpmfl();
    cmd.args(["--profile", "home"]);
    cmd
}

/// Every top-level command, for the help-tree walk below.
const COMMANDS: &[&str] = &[
    "profiles",
    "mcp",
    "auth",
    "config",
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
    "self-update",
    "completions",
    "info",
];

#[test]
fn top_level_help_lists_the_surface() {
    let out = rpmfl().arg("--help").assert().success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    for cmd in COMMANDS {
        assert!(stdout.contains(cmd), "`{cmd}` missing from --help");
    }
}

/// Rendering a subcommand's help forces clap's debug assertions to run over
/// that subtree, which is what catches conflicting short flags (e.g. an
/// `api -q` colliding with the global `--quiet`).
#[test]
fn every_subcommand_help_renders() {
    for cmd in COMMANDS {
        rpmfl()
            .args([cmd, "--help"])
            .assert()
            .success()
            .stdout(predicate::str::is_empty().not());
    }
}

#[test]
fn nested_subcommand_help_renders() {
    for (group, sub) in [
        ("auth", "login"),
        ("auth", "status"),
        ("config", "set"),
        ("properties", "list"),
        ("transactions", "list"),
        ("bills", "list"),
        ("documents", "get"),
    ] {
        rpmfl().args([group, sub, "--help"]).assert().success();
    }
}

/// `auth status --verify` must exist and be documented, since the plain form
/// answers from local state alone.
#[test]
fn auth_status_offers_a_verify_flag() {
    rpmfl()
        .args(["auth", "status", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--verify"));
}

/// `session_valid` asserts a checked fact, so the DTO must omit it unless
/// `--verify` actually made the call (SPEC §1.4: omit, don't null).
///
/// Opt-in, because `auth status` reads two keychain items and `cargo test`
/// rebuilds an ad-hoc-signed binary each run — which macOS treats as a new
/// identity, putting up a permission dialog *per item* every single time. A
/// test suite must not touch real credentials; run it deliberately with
/// `RPMFL_TEST_KEYCHAIN=1 cargo test` when you want the coverage.
#[test]
fn auth_status_omits_session_valid_when_unverified() {
    if std::env::var("RPMFL_TEST_KEYCHAIN").as_deref() != Ok("1") {
        return;
    }
    let out = rpmfl().args(["--json", "auth", "status"]).output().unwrap();
    if !out.status.success() {
        return; // no keychain backend available to answer
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("status emits JSON");
    assert_eq!(v["schema"], "auth-status/v1");
    assert!(
        v.get("session_valid").is_none(),
        "session_valid must be absent without --verify, got {:?}",
        v.get("session_valid")
    );
}

#[test]
fn version_prints_the_crate_version() {
    rpmfl()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn info_emits_cli_info_dto() {
    let out = rpmfl().arg("info").assert().success();
    let v: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("info emits JSON");
    assert_eq!(v["schema"], "cli-info/v1");
    assert_eq!(v["spec"], "piekstra-cli/1");
    assert_eq!(v["name"], "rpmfl");
    assert_eq!(v["auth"]["required"], true);
    assert!(v["capabilities"]
        .as_array()
        .unwrap()
        .contains(&"summary".into()));
}

#[test]
fn unknown_command_is_a_usage_error() {
    rpmfl().arg("nonsense").assert().code(2);
}

#[test]
fn bad_date_is_usage_error_exit_2() {
    as_home()
        .args(["summary", "--since", "01/31/2026"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("ISO date"));
}

/// `--since`/`--until` are the family spelling; `--start`/`--end` read better
/// for a reporting period and are kept as aliases. Both must reach the same
/// validation.
#[test]
fn range_flags_accept_both_spellings() {
    for (from, to) in [("--since", "--until"), ("--start", "--end")] {
        as_home()
            .args(["summary", from, "2026-06-01", to, "2026-01-01"])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("is after"));
    }
}

#[test]
fn json_errors_use_the_family_error_dto() {
    let out = as_home()
        .args(["--json", "summary", "--since", "bogus"])
        .assert()
        .code(2);
    let v: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("errors emit JSON in --json mode");
    assert_eq!(v["error"]["code"], "usage");
    assert!(v["error"]["message"].as_str().unwrap().contains("ISO date"));
}

#[test]
fn malformed_api_query_is_a_usage_error() {
    as_home()
        .args(["api", "/oportal/api/x", "--query", "no-equals-sign"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("KEY=VALUE"));
}

#[test]
fn completions_generate_for_each_shell() {
    for shell in ["bash", "zsh", "fish"] {
        rpmfl()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("rpmfl"));
    }
}

/// Any non-empty `NO_COLOR` disables color (no-color.org); none of the
/// conventional values may turn into a usage error.
#[test]
fn no_color_in_the_environment_never_fails_a_command() {
    for v in ["1", "true", "0", ""] {
        rpmfl()
            .env("NO_COLOR", v)
            .args(["completions", "bash"])
            .assert()
            .success();
    }
}

/// A full URL replaces the portal host, so plain http is refused, before any keychain read.
#[test]
fn api_refuses_a_url_off_https() {
    as_home()
        .args(["api", "http://portal.example/oportal/api/x"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("only https"));
}

/// The host decides where the password goes, so one off https is refused when it is set.
#[test]
fn a_host_off_https_is_refused_when_it_is_set() {
    as_home()
        .args(["config", "set", "base_url", "http://portal.example"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("only https"));
}

/// Every command that reads an account names a profile; without one it is exit 2,
/// before any keychain read or request, and the error lists the profiles.
#[test]
fn an_account_command_without_a_profile_is_a_usage_error() {
    for args in [
        &["summary"][..],
        &["properties", "list"],
        &["ownerships"],
        &["transactions", "list"],
        &["documents", "list"],
        &["statements"],
        &["api", "/oportal/api/x"],
        &["auth", "login"],
        &["auth", "status"],
        &["auth", "logout"],
        &["auth", "retry", "--force"],
        &["auth", "key"],
        &["config", "set", "username", "owner1@example.com"],
    ] {
        let out = rpmfl().args(["--json"]).args(args).assert().code(2);
        let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(v["error"]["reason"], "profile_required", "{args:?}");
    }
    for args in [
        &["profiles", "list"][..],
        &["info"],
        &["config", "path"],
        &["--version"],
    ] {
        rpmfl().args(args).assert().success();
    }
}

/// A profile with no host is exit 2 naming the command that sets it, before any key.
#[test]
fn a_profile_with_no_host_names_the_command_that_sets_it() {
    rpmfl().args(["profiles", "add", "work"]).assert().success();
    let out = rpmfl()
        .args(["--profile", "work", "ownerships"])
        .assert()
        .code(2);
    let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(
        said.contains("config set base_url") && said.contains("--profile work"),
        "{said}"
    );
}
