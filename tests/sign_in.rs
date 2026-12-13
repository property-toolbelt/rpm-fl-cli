//! Signing in, through the binary, against a portal of the test's own on 127.0.0.1 that
//! counts every password and every code it is asked to send. The keychain is files in a
//! temporary home (`RPMFL_TEST_KEYS`), the clock the test's (`RPMFL_TEST_NOW`); both
//! exist only in a build with the feature `test-keys`. No test has a terminal, so every
//! run is one without a person: none may have a code sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use assert_cmd::assert::Assert;
use assert_cmd::Command;
use serde_json::Value;

/// How the portal answers the password.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    /// Taken: the two-factor page, or with a trusted device the portal itself.
    Taken,
    /// The login page again, saying the email or password is invalid.
    Wrong,
    /// The login page again, saying the account is locked.
    Locked,
    /// The post is read and the connection closed with no answer.
    Hang,
    /// 503, before the password is judged.
    Busy,
    /// 500.
    Broken,
}

/// How the portal answers the read that proves a new session.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Proof {
    Works,
    /// Back to the login page.
    Bounces,
    /// 503.
    Down,
}

#[derive(Default)]
struct Seen {
    passwords: Vec<String>,
    codes: usize,
    /// Sessions the portal still honours.
    live: Vec<String>,
}

struct Portal {
    port: u16,
    state: Arc<Mutex<(Answer, Proof, Seen)>>,
}

const DEVICE: &str = "dummy-device";
const OWNERSHIPS: &str = include_str!("fixtures/owner_ownerships.json");

impl Portal {
    fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new((answer, Proof::Works, Seen::default())));
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let state = Arc::clone(&shared);
                std::thread::spawn(move || serve(stream, &state));
            }
        });
        Portal { port, state }
    }

    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn answers(&self, answer: Answer) {
        self.state.lock().unwrap().0 = answer;
    }

    fn proves(&self, proof: Proof) {
        self.state.lock().unwrap().1 = proof;
    }

    fn sent(&self) -> usize {
        self.state.lock().unwrap().2.passwords.len()
    }

    fn codes(&self) -> usize {
        self.state.lock().unwrap().2.codes
    }

    fn end_sessions(&self) {
        self.state.lock().unwrap().2.live.clear();
    }
}

fn cookie(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter_map(|l| {
            l.strip_prefix("cookie: ")
                .or_else(|| l.strip_prefix("Cookie: "))
        })
        .flat_map(|l| l.split("; "))
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
        .map(str::to_string)
}

fn field(body: &str, name: &str) -> String {
    let key = name.replace('[', "%5B").replace(']', "%5D");
    body.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .map(|v| {
            let v = v.replace('+', " ");
            let mut out = Vec::new();
            let bytes = v.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    out.push(u8::from_str_radix(&v[i + 1..i + 3], 16).unwrap());
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).unwrap()
        })
        .unwrap_or_default()
}

const LOGIN_PAGE: &str = r#"<html><form action="/oportal/users/log_in" method="post">
<input type="hidden" name="authenticity_token" value="dummy-token">
<input name="user[email]"><input type="password" name="user[password]">
</form>"#;

const TWO_FACTOR_PAGE: &str = r#"<html><form id="two-factor-verification" action="/oportal/users/two_factor" method="post">
<input value="5550100" type="hidden" name="user[phone_number]">
<input name="user[verification_code]"><input type="submit" id="submit_verification_code">
</form></html>"#;

fn serve(stream: TcpStream, state: &Mutex<(Answer, Proof, Seen)>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let body = String::from_utf8_lossy(&body).to_string();
    let first = head.lines().next().unwrap_or_default().to_string();
    let path = first.split(' ').nth(1).unwrap_or_default();
    let path = path.split('?').next().unwrap_or_default().to_string();
    let post = first.starts_with("POST");

    let mut s = state.lock().unwrap();
    let (answer, proof) = (s.0, s.1);
    let (status, set, location, page): (&str, Option<String>, Option<&str>, String) =
        match (post, path.as_str()) {
            (false, "/oportal/users/log_in") => ("200 OK", None, None, LOGIN_PAGE.into()),
            (true, "/oportal/users/log_in") => {
                s.2.passwords.push(field(&body, "user[password]"));
                match answer {
                    Answer::Hang => return,
                    Answer::Busy => ("503 Service Unavailable", None, None, String::new()),
                    Answer::Broken => ("500 Internal Server Error", None, None, String::new()),
                    Answer::Wrong => (
                        "200 OK",
                        None,
                        None,
                        format!("{LOGIN_PAGE}<p>Invalid email or password.</p>"),
                    ),
                    Answer::Locked => (
                        "200 OK",
                        None,
                        None,
                        format!("{LOGIN_PAGE}<p>Your account is locked.</p>"),
                    ),
                    Answer::Taken if cookie(&head, "2fa_user_token").as_deref() == Some(DEVICE) => {
                        let session = format!("dummy-live-{}", s.2.passwords.len());
                        s.2.live.push(session.clone());
                        ("302 Found", Some(session), Some("/oportal/"), String::new())
                    }
                    Answer::Taken => (
                        "302 Found",
                        Some("dummy-pending".into()),
                        Some("/oportal/users/two_factor/new"),
                        String::new(),
                    ),
                }
            }
            (false, "/oportal/") => ("200 OK", None, None, "<html>home</html>".into()),
            (false, "/oportal/users/two_factor/new") => {
                ("200 OK", None, None, TWO_FACTOR_PAGE.into())
            }
            (true, "/oportal/users/two_factor/create_token") => {
                s.2.codes += 1;
                ("200 OK", None, None, r#"{"success":true}"#.into())
            }
            (false, p) if p.starts_with("/oportal/api/") => {
                let sent = cookie(&head, "_oportal_session");
                let live = sent.as_ref().is_some_and(|c| s.2.live.contains(c));
                match (proof, live) {
                    (Proof::Down, _) => ("503 Service Unavailable", None, None, String::new()),
                    // The portal rotates the session on a read it answers.
                    (Proof::Works, true) => {
                        let rotated = format!("{}-r", sent.unwrap_or_default());
                        s.2.live.push(rotated.clone());
                        ("200 OK", Some(rotated), None, OWNERSHIPS.into())
                    }
                    // And sets an anonymous one on its way to the login page.
                    _ => (
                        "302 Found",
                        Some("dummy-anonymous".into()),
                        Some("/oportal/users/log_in"),
                        String::new(),
                    ),
                }
            }
            _ => ("404 Not Found", None, None, String::new()),
        };
    drop(s);
    let mut out = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        page.len()
    );
    if let Some(session) = set {
        out.push_str(&format!(
            "Set-Cookie: _oportal_session={session}; Path=/\r\n"
        ));
    }
    if let Some(location) = location {
        out.push_str(&format!("Location: {location}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(&page);
    let mut stream = stream;
    let _ = stream.write_all(out.as_bytes());
}

/// A home with the profile `home` for this portal.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    /// A new profile, nothing stored.
    fn new(portal: &Portal) -> Self {
        let home = Home {
            dir: tempfile::tempdir().unwrap(),
        };
        home.ok(&["profiles", "add", "home"]);
        home.ok(&[
            "--profile",
            "home",
            "config",
            "set",
            "base_url",
            &portal.base(),
        ]);
        home.ok(&[
            "--profile",
            "home",
            "config",
            "set",
            "username",
            "owner1@example.com",
        ]);
        home
    }

    /// The sign-in from before profiles, adopted: its password and a trusted device.
    fn adopted(portal: &Portal) -> Self {
        let home = Home {
            dir: tempfile::tempdir().unwrap(),
        };
        let app = home.app();
        std::fs::create_dir_all(app.join("test-keys")).unwrap();
        std::fs::write(app.join("test-keys/password"), "dummy-one").unwrap();
        std::fs::write(app.join("test-keys/device-token"), DEVICE).unwrap();
        let config =
            serde_json::json!({"base_url": portal.base(), "username": "owner1@example.com"});
        std::fs::write(app.join("config.json"), config.to_string()).unwrap();
        home.ok(&["profiles", "adopt", "home"]);
        home
    }

    fn app(&self) -> PathBuf {
        self.dir.path().join(".config/rpmfl")
    }

    fn command(&self, now: Option<u64>) -> Command {
        let dir: &Path = self.dir.path();
        let mut cmd = Command::cargo_bin("rpmfl").unwrap();
        cmd.env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("RPMFL_TEST_KEYS", "1")
            .env_remove("RPMFL_TEST_NOW")
            .env_remove("RPMFL_BASE_URL")
            .env_remove("RPMFL_USERNAME")
            .current_dir(dir);
        if let Some(now) = now {
            cmd.env("RPMFL_TEST_NOW", now.to_string());
        }
        cmd
    }

    fn ok(&self, args: &[&str]) {
        self.command(None).args(args).assert().success();
    }

    fn run(&self, now: Option<u64>, args: &[&str], stdin: &str) -> Assert {
        self.command(now)
            .args(["--profile", "home", "--json"])
            .args(args)
            .write_stdin(stdin)
            .assert()
    }

    /// `auth login` at `now`: the exit code and the error's reason.
    fn login_at(&self, now: Option<u64>) -> (i32, String) {
        outcome(&self.run(now, &["auth", "login"], ""))
    }

    fn login(&self) -> (i32, String) {
        self.login_at(None)
    }

    fn read(&self) -> (i32, String) {
        outcome(&self.run(None, &["ownerships"], ""))
    }

    fn status(&self) -> Value {
        let out = self.run(None, &["auth", "status"], "").success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    }
}

fn outcome(assert: &Assert) -> (i32, String) {
    let out = assert.get_output();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let reason = v["error"]["reason"].as_str().unwrap_or("").to_string();
    (out.status.code().unwrap(), reason)
}

const SIGNED_IN: (i32, &str) = (0, "");

#[track_caller]
fn is(got: (i32, String), want: (i32, &str)) {
    assert_eq!((got.0, got.1.as_str()), want);
}

/// Without a person, a sign-in the portal wants a code for has none sent: it is on record
/// as needing a person, and no later run without one sends the password again.
#[test]
fn a_login_without_a_person_requests_no_code() {
    let portal = Portal::start(Answer::Taken);
    let home = Home::new(&portal);
    let out = home.run(None, &["auth", "login", "--stdin"], "dummy-one\n");
    is(outcome(&out), (3, "password_needs_person"));
    assert_eq!((portal.sent(), portal.codes()), (1, 0));
    for _ in 0..2 {
        is(home.login(), (3, "password_needs_person"));
    }
    // A read never signs in.
    is(home.read(), (3, "no_credential"));
    assert_eq!((portal.sent(), portal.codes()), (1, 0));
    assert_eq!(
        home.status()["password_block"]["reason"],
        "password_needs_person"
    );
    // The way on names a person.
    let out = home.run(None, &["auth", "login"], "").code(3);
    let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(said.contains("auth retry --profile home"), "{said}");
}

/// A trusted device signs in with the password alone; a read then uses the session, and
/// never signs in when it lapsed.
#[test]
fn a_trusted_device_signs_in_without_a_code() {
    let portal = Portal::start(Answer::Taken);
    let home = Home::adopted(&portal);
    is(home.login(), SIGNED_IN);
    is(home.read(), SIGNED_IN);
    assert_eq!((portal.sent(), portal.codes()), (1, 0));
    assert_eq!(portal.state.lock().unwrap().2.passwords, ["dummy-one"]);
    // The session the read rotated is kept.
    let stored = || std::fs::read_to_string(home.app().join("test-keys/session")).unwrap();
    let kept = stored();
    assert!(kept.starts_with("dummy-live-1-r"), "{kept}");
    portal.end_sessions();
    let (code, _) = home.read();
    assert_eq!(code, 3);
    assert_eq!(portal.sent(), 1);
    // The cookie the portal set on its way to the login page is not.
    assert_eq!(stored(), kept);
}

/// Each answer to the password, the reason a later run stops with, and how often the
/// password goes out in three runs.
#[test]
fn a_password_that_did_not_sign_in_is_not_sent_again() {
    for (answer, reason, codes, sent) in [
        (Answer::Wrong, "password_refused", [3, 3, 3], 1),
        (Answer::Locked, "account_locked", [3, 3, 3], 1),
        (Answer::Hang, "password_outcome_unknown", [5, 3, 3], 1),
        (Answer::Broken, "password_outcome_unknown", [5, 3, 3], 1),
        // Not judged: the next run tries again.
        (Answer::Busy, "", [5, 5, 5], 3),
    ] {
        let portal = Portal::start(answer);
        let home = Home::adopted(&portal);
        let seen: Vec<(i32, String)> = (0..3).map(|_| home.login()).collect();
        let expected: Vec<(i32, String)> = codes.iter().map(|c| (*c, reason.to_string())).collect();
        assert_eq!(seen, expected, "{answer:?}");
        assert_eq!((portal.sent(), portal.codes()), (sent, 0), "{answer:?}");
        let v = home.status();
        match answer {
            Answer::Busy => assert!(v["password_block"].is_null(), "{v}"),
            _ => assert_eq!(v["password_block"]["reason"], reason, "{answer:?}"),
        }
    }
}

/// An unknown outcome allows one more try after 15 minutes, and after a second, none.
#[test]
fn an_unknown_outcome_is_tried_once_more_after_the_pause_and_then_never() {
    let portal = Portal::start(Answer::Hang);
    let home = Home::adopted(&portal);
    let t = 1_900_000_000;
    is(home.login_at(Some(t)), (5, "password_outcome_unknown"));
    is(
        home.login_at(Some(t + 14 * 60)),
        (3, "password_outcome_unknown"),
    );
    assert_eq!(portal.sent(), 1);
    is(
        home.login_at(Some(t + 16 * 60)),
        (5, "password_outcome_unknown"),
    );
    assert_eq!(portal.sent(), 2);
    for later in [t + 32 * 60, t + 400 * 86_400] {
        is(home.login_at(Some(later)), (3, "password_outcome_unknown"));
    }
    assert_eq!(portal.sent(), 2);
}

/// A session the portal sends back to sign-in at once: what came of the password is
/// unknown. A proof read that fails otherwise says nothing of it: the session is kept.
#[test]
fn only_a_bounce_after_the_post_leaves_the_outcome_unknown() {
    let portal = Portal::start(Answer::Taken);
    portal.proves(Proof::Bounces);
    let home = Home::adopted(&portal);
    is(home.login(), (3, "password_outcome_unknown"));
    assert_eq!(
        home.status()["password_block"]["reason"],
        "password_outcome_unknown"
    );

    let portal = Portal::start(Answer::Taken);
    portal.proves(Proof::Down);
    let home = Home::adopted(&portal);
    is(home.login(), SIGNED_IN);
    let v = home.status();
    assert!(v["password_block"].is_null(), "{v}");
    assert_eq!(v["authenticated"], true, "{v}");
    portal.proves(Proof::Works);
    is(home.read(), SIGNED_IN);
    assert_eq!(portal.sent(), 1);
}

/// A refused password waits for a person: `auth retry` needs one, or `--force`; one given
/// again needs `--overwrite`.
#[test]
fn a_refused_password_needs_a_retry_or_a_new_one() {
    let portal = Portal::start(Answer::Wrong);
    let home = Home::adopted(&portal);
    is(home.login(), (3, "password_refused"));
    is(outcome(&home.run(None, &["auth", "retry"], "")), (6, ""));
    assert_eq!(portal.sent(), 1);

    portal.answers(Answer::Taken);
    let out = home.run(None, &["auth", "retry", "--force"], "").success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["sent"], true, "{v}");
    assert_eq!(portal.sent(), 2);
    assert!(home.status()["password_block"].is_null());

    // Storing a password over the one stored needs --overwrite, and sends nothing.
    let out = home.run(None, &["auth", "set-credential", "--stdin"], "dummy-two\n");
    assert_eq!(out.get_output().status.code(), Some(2));
    home.run(
        None,
        &["auth", "set-credential", "--stdin", "--overwrite"],
        "dummy-two\n",
    )
    .success();
    assert_eq!(portal.sent(), 2);
}

/// With nothing on record `auth retry` sends nothing and asks nothing.
#[test]
fn a_retry_with_nothing_on_record_needs_no_confirmation() {
    let portal = Portal::start(Answer::Taken);
    let home = Home::adopted(&portal);
    let out = home.run(None, &["auth", "retry"], "").success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["sent"], false, "{v}");
    assert_eq!(portal.sent(), 0);
}

/// A run with the tests' keychain talks to a portal on this machine and no other.
#[test]
fn a_test_run_reaches_no_portal_off_this_machine() {
    let portal = Portal::start(Answer::Taken);
    let home = Home::adopted(&portal);
    home.ok(&[
        "--profile",
        "home",
        "config",
        "set",
        "base_url",
        "https://portal.invalid",
    ]);
    for args in [
        &["auth", "login"][..],
        &["ownerships"],
        &["properties", "list"],
    ] {
        let (code, _) = outcome(&home.run(None, args, ""));
        assert_eq!(code, 2, "{args:?}");
    }
    assert_eq!(portal.sent(), 0);
}

/// A sign-in is for the host it was made at. After `base_url` changes, the stored password
/// and session go to no other host until a person stores a password for it: also for the
/// sign-in from before profiles, which says nothing of its host.
#[test]
fn a_changed_host_gets_no_stored_password_or_session() {
    for signed_in in [false, true] {
        let first = Portal::start(Answer::Taken);
        let home = Home::adopted(&first);
        if signed_in {
            is(home.login(), SIGNED_IN);
        }
        let other = Portal::start(Answer::Taken);
        home.ok(&[
            "--profile",
            "home",
            "config",
            "set",
            "base_url",
            &other.base(),
        ]);
        for args in [
            &["auth", "login"][..],
            &["ownerships"],
            &["auth", "retry", "--force"],
        ] {
            let (code, reason) = outcome(&home.run(None, args, ""));
            match (args, signed_in) {
                // Nothing on record: retry has nothing to send either way.
                (["auth", "retry", ..], _) => assert_eq!(code, 0, "{args:?}"),
                // Never signed in: no session to send.
                (["ownerships"], false) => assert_eq!(code, 3, "{args:?}"),
                _ => assert_eq!((code, reason.as_str()), (3, "account_mismatch"), "{args:?}"),
            }
        }
        assert_eq!(other.sent(), 0, "signed in first: {signed_in}");
        let reached = other.state.lock().unwrap().2.live.len();
        assert_eq!(reached, 0);

        // A password stored for this host goes to it.
        home.run(
            None,
            &["auth", "login", "--overwrite", "--stdin"],
            "dummy-two\n",
        )
        .code(3);
        assert_eq!(other.sent(), 1, "signed in first: {signed_in}");
        assert_eq!(first.sent(), usize::from(signed_in));
    }
}
