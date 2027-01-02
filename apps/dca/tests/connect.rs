//! Enabling hosts against a real `sshd` (#17). Start it with `sudo bash scripts/tests/sshd.sh`
//! (`sshd-macos.sh` on macOS), then `cargo test -p sshable-dca --test connect -- --ignored`. The SSHable binary itself is
//! the askpass and known hosts helper, as in the app.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sshable_native::{
    App, Board, Body, ConnectError, Connections, ControlPath, Cost, FidoError, Hid, Host, HostForm,
    Key, KeyKind, Login, Paths, Repeat, SecretChange, SecretForm, SecurityKeys, Seen, Settings,
    SoftwareKey, SoftwareKeys, State, Store, Target, Totp, scan,
};
use zeroize::Zeroizing;

const ADDRESS: &str = "127.0.0.1";
const PORT: u16 = 2222;
const PASSWORD: &str = "sshable test password";
const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const KEY: &str = include_str!("../../../packages/native/tests/fixtures/ed25519-passphrase");
const KEY_PASSPHRASE: &str = "open sesame";

/// A private folder for one test, short enough for socket paths.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(format!("/tmp/sshable-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("run")).expect("scratch");
        Self(path)
    }

    /// Connections that read `hosts` and `keys`, as the app reads the unlocked store.
    fn connections(&self, hosts: &[&Host], keys: &[Key]) -> Connections {
        self.lockable(hosts, keys, Arc::new(AtomicBool::new(false)))
    }

    /// Like [`Scratch::connections`], with a store that is locked while `locked` is set.
    fn lockable(&self, hosts: &[&Host], keys: &[Key], locked: Arc<AtomicBool>) -> Connections {
        self.touchable(hosts, keys, locked, SoftwareKeys::default())
    }

    /// Like [`Scratch::lockable`], with `plugged` as the connected security keys.
    fn touchable(
        &self,
        hosts: &[&Host],
        keys: &[Key],
        locked: Arc<AtomicBool>,
        plugged: SoftwareKeys,
    ) -> Connections {
        let hosts: Vec<Host> = hosts.iter().map(|host| (*host).clone()).collect();
        let keys = keys.to_vec();
        Connections::new(
            &self.0.join("run"),
            PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
            Arc::new(SecurityKeys::new(Box::new(plugged))),
            move |id: &str| {
                if locked.load(Ordering::Acquire) {
                    return Err(ConnectError::Locked);
                }
                let host = hosts.iter().find(|host| host.id == id).expect("known host");
                Login::new(host, &keys)
            },
        )
        .expect("broker starts")
    }

    fn control(&self) -> ControlPath {
        ControlPath::new(format!("{}/sockets/%C", self.0.display())).expect("pattern")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A host with a password, and a TOTP code where the test `sshd` can ask for one: macOS loads no
/// PAM module that checks codes.
fn guarded() -> Host {
    Host {
        password: Some(PASSWORD.to_owned()),
        totp: cfg!(target_os = "linux").then(|| Totp::parse(TOTP_SECRET).expect("totp")),
        ..host(if cfg!(target_os = "linux") {
            "sshable-totp"
        } else {
            "sshable-pw"
        })
    }
}

fn host(user: &str) -> Host {
    Host {
        id: user.to_owned(),
        name: user.to_owned(),
        address: ADDRESS.to_owned(),
        port: PORT,
        user: user.to_owned(),
        password: None,
        totp: None,
        key: None,
        security_key: None,
        secrets: Vec::new(),
        host_keys: host_keys().to_vec(),
    }
}

/// The server's keys, scanned once: parallel scans can hit sshd's `MaxStartups`.
fn host_keys() -> &'static [String] {
    static KEYS: OnceLock<Vec<String>> = OnceLock::new();
    KEYS.get_or_init(|| {
        scan(ADDRESS, PORT)
            .expect("sshd answers")
            .into_iter()
            .map(|key| key.key)
            .collect()
    })
}

fn key() -> Key {
    Key {
        id: "key".to_owned(),
        name: "Test key".to_owned(),
        kind: KeyKind::Openssh {
            private: KEY.to_owned(),
            passphrase: Some(KEY_PASSPHRASE.to_owned()),
        },
    }
}

/// A terminal `ssh` with only the `ControlPath` line: no keys, no agent, no prompts allowed.
/// Returns the user the command ran as, or `None` when it could not sign in.
fn terminal(control: &ControlPath, user: &str) -> Option<String> {
    let output = Command::new("ssh")
        .args([
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentityFile=none",
        ])
        .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"])
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
        ])
        .arg("-o")
        .arg(format!("ControlPath={}", control.pattern()))
        .args(["-p", &PORT.to_string(), "-l", user, ADDRESS, "id", "-un"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("ssh runs");
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn socket(control: &ControlPath, user: &str) -> PathBuf {
    control
        .socket(&Target {
            host: ADDRESS.to_owned(),
            port: PORT,
            user: user.to_owned(),
        })
        .expect("ssh -G")
}

/// Enables `host`, runs a terminal command through the socket, disables it and checks that the
/// socket is gone and the terminal can no longer sign in.
fn enable_and_disable(name: &str, host: &Host, keys: &[Key]) {
    let scratch = Scratch::new(name);
    let connections = scratch.connections(&[host], keys);
    let control = scratch.control();
    assert_eq!(terminal(&control, &host.user), None, "no socket yet");

    connections.enable(&host.id, &control).expect("signed in");
    assert_eq!(connections.state(&host.id), Some(State::Connected));
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some(host.user.as_str())
    );
    assert_no_secret_files(&scratch.0);
    assert_no_secret_in_processes(&scratch.0);

    connections.disable(&host.id);
    assert_eq!(connections.state(&host.id), None);
    assert!(!socket(&control, &host.user).exists());
    assert_eq!(terminal(&control, &host.user), None, "socket closed");
}

/// The master's arguments and environment carry the broker's path and no secret.
#[cfg(target_os = "linux")]
fn assert_no_secret_in_processes(root: &Path) {
    let marker = root.join("run").display().to_string();
    let mut masters = 0;
    for entry in fs::read_dir("/proc").expect("proc").flatten() {
        let (Ok(environ), Ok(cmdline)) = (
            fs::read(entry.path().join("environ")),
            fs::read(entry.path().join("cmdline")),
        ) else {
            continue;
        };
        let environ = String::from_utf8_lossy(&environ);
        if !environ.contains(&marker) {
            continue;
        }
        masters += 1;
        let cmdline = String::from_utf8_lossy(&cmdline);
        for secret in [PASSWORD, TOTP_SECRET, KEY_PASSPHRASE, PIN, "PRIVATE KEY"] {
            assert!(!environ.contains(secret) && !cmdline.contains(secret));
        }
    }
    assert_eq!(masters, 1, "one master runs");
}

/// The master's arguments, and its environment where macOS shows it, carry no secret.
#[cfg(target_os = "macos")]
fn assert_no_secret_in_processes(root: &Path) {
    let output = Command::new("/bin/ps")
        .args(["-axwwE", "-o", "command="])
        .output()
        .expect("ps runs");
    let text = String::from_utf8_lossy(&output.stdout);
    let marker = root.display().to_string();
    let masters: Vec<&str> = text.lines().filter(|line| line.contains(&marker)).collect();
    assert_eq!(masters.len(), 1, "one master runs");
    for secret in [PASSWORD, TOTP_SECRET, KEY_PASSPHRASE, PIN, "PRIVATE KEY"] {
        assert!(!masters[0].contains(secret));
    }
}

/// Runtime files consist of sockets and the private master journal.
fn assert_no_secret_files(root: &Path) {
    for folder in ["run", "sockets"] {
        for entry in fs::read_dir(root.join(folder)).expect("folder") {
            let entry = entry.expect("entry");
            if entry.file_type().expect("type").is_file() {
                #[cfg(target_os = "linux")]
                if folder == "run" {
                    use std::os::unix::fs::PermissionsExt;

                    let name = entry.file_name();
                    let bytes = fs::read(entry.path()).expect("journal contents");
                    assert_eq!(
                        entry
                            .metadata()
                            .expect("journal metadata")
                            .permissions()
                            .mode()
                            & 0o777,
                        0o600
                    );
                    if name == "masters.lock" {
                        assert!(bytes.is_empty());
                        continue;
                    }
                    assert!(name.to_string_lossy().starts_with("master-"));
                    let journal: serde_json::Value =
                        serde_json::from_slice(&bytes).expect("journal JSON");
                    let object = journal.as_object().expect("journal object");
                    assert_eq!(object.len(), 2);
                    let socket = journal["socket"].as_str().expect("socket path");
                    assert!(Path::new(socket).starts_with(root));
                    assert!(journal["pid"].as_u64().is_some());
                    continue;
                }
                panic!("unexpected regular file in {folder}");
            }
        }
    }
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn password_host() {
    let host = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    enable_and_disable("password", &host, &[]);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn a_short_control_path_reuses_only_its_own_host() {
    let scratch = Scratch::new("short-path");
    let control = ControlPath::new(format!("{}/%h.socket", scratch.0.display())).expect("pattern");
    let first = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let second = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-retry")
    };
    let connections = scratch.connections(&[&first, &second], &[]);

    connections
        .enable(&first.id, &control)
        .expect("first connection");
    let error = connections
        .enable(&second.id, &control)
        .expect_err("conflicting socket");
    assert!(error.to_string().contains("same control socket"), "{error}");
    assert_eq!(
        terminal(&control, &first.user).as_deref(),
        Some(first.user.as_str())
    );
    assert_eq!(connections.state(&first.id), Some(State::Connected));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn password_and_totp_host() {
    let host = Host {
        password: Some(PASSWORD.to_owned()),
        totp: Some(Totp::parse(TOTP_SECRET).expect("totp")),
        ..host("sshable-totp")
    };
    enable_and_disable("totp", &host, &[]);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn key_with_passphrase_host() {
    let host = Host {
        key: Some("key".to_owned()),
        security_key: None,
        ..host("sshable-key")
    };
    enable_and_disable("key", &host, &[key()]);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn quitting_closes_every_connection() {
    let scratch = Scratch::new("quit");
    let control = scratch.control();
    let password = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let keyed = Host {
        key: Some("key".to_owned()),
        security_key: None,
        ..host("sshable-key")
    };
    let connections = scratch.connections(&[&password, &keyed], &[key()]);
    for host in [&password, &keyed] {
        connections.enable(&host.id, &control).expect("signed in");
    }
    drop(connections);
    for host in [&password, &keyed] {
        assert!(!socket(&control, &host.user).exists());
    }
    assert!(!scratch.0.join("run/broker.sock").exists());
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn test_connection_signs_in_and_leaves_nothing() {
    let scratch = Scratch::new("test");
    let connections = scratch.connections(&[], &[]);
    let host = guarded();
    connections
        .test(Login::new(&host, &[]).expect("login"))
        .expect("signed in");
    let mut left: Vec<_> = fs::read_dir(scratch.0.join("run"))
        .expect("runtime")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    left.sort();
    #[cfg(target_os = "linux")]
    assert_eq!(left, ["broker.sock", "masters.lock"]);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(left, ["broker.sock"]);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn failures_say_why_and_leave_the_host_off() {
    let scratch = Scratch::new("fail");
    let control = scratch.control();
    // Each host is enabled once; a failure leaves it off.
    let enable = |host: &Host| {
        let connections = scratch.connections(&[host], &[]);
        let result = connections.enable(&host.id, &control);
        assert_eq!(connections.state(&host.id), None);
        result
    };

    let wrong = Host {
        id: "wrong".to_owned(),
        password: Some("not the password".to_owned()),
        ..host("sshable-pw")
    };
    let error = enable(&wrong).expect_err("refused");
    assert!(
        matches!(
            error,
            ConnectError::WrongPassword | ConnectError::EndedAfterSecret
        ),
        "{error:?}"
    );

    // A changed host key stops before any secret is offered.
    let changed = Host {
        id: "changed".to_owned(),
        password: Some(PASSWORD.to_owned()),
        host_keys: vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICY97hskNLsrWumY0W4NZjWIgUMCqgsBSYDzZO413CPG"
                .to_owned(),
        ],
        ..host("sshable-pw")
    };
    let error = enable(&changed).expect_err("refused");
    assert!(
        matches!(error, ConnectError::HostKeyChanged { offered: Some(_) }),
        "{error:?}"
    );

    // No TOTP secret stored: the code prompt is refused. The macOS sshd has no such user.
    #[cfg(target_os = "linux")]
    {
        let missing = Host {
            id: "missing".to_owned(),
            password: Some(PASSWORD.to_owned()),
            ..host("sshable-totp")
        };
        let error = enable(&missing).expect_err("refused");
        assert!(
            matches!(error, ConnectError::Prompt { sent_secret: true }),
            "{error:?}"
        );
    }

    let unpinned = Host {
        id: "unpinned".to_owned(),
        host_keys: Vec::new(),
        ..host("sshable-pw")
    };
    let error = enable(&unpinned).expect_err("refused");
    assert!(matches!(error, ConnectError::NoHostKey), "{error:?}");

    let closed = Host {
        id: "closed".to_owned(),
        port: 1,
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let error = enable(&closed).expect_err("refused");
    assert!(matches!(error, ConnectError::SignInFailed), "{error:?}");
    for user in ["sshable-pw", "sshable-totp"] {
        assert!(!socket(&control, user).exists());
    }
}

#[cfg(target_os = "linux")]
const SOFTHSM: &str = "/usr/lib/softhsm/libsofthsm2.so";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const SOFTHSM: &str = "/opt/homebrew/lib/softhsm/libsofthsm2.so";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const SOFTHSM: &str = "/usr/local/lib/softhsm/libsofthsm2.so";
const TOKEN_PUBLIC: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBbLVS4cArK1+KPjs7PQmkYiymwFoFHr8PXroWR3oHvIpsJtt3EIr7DcOlqMc/yLC0R9PTOHvoexx1Em85zA2Xo=";

fn token(pin: Option<&str>) -> Key {
    Key {
        id: "token".to_owned(),
        name: "Test token".to_owned(),
        kind: KeyKind::Pkcs11 {
            provider: SOFTHSM.to_owned(),
            public: TOKEN_PUBLIC.to_owned(),
            pin: pin.map(str::to_owned),
        },
    }
}

/// `ssh` signs through SoftHSM (`PKCS11Provider`) and SSHable answers its PIN prompt.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn a_login_banner_does_not_supply_the_failure_message() {
    let scratch = Scratch::new("banner");
    let host = host("sshable-banner");
    let connections = scratch.connections(&[&host], &[]);
    let error = connections
        .enable(&host.id, &scratch.control())
        .expect_err("host has no saved password");
    assert!(matches!(error, ConnectError::Prompt { sent_secret: false }));
    assert!(
        !error
            .to_string()
            .contains("SSHable integration test environment")
    );
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn pkcs11_token_host() {
    let host = Host {
        key: Some("token".to_owned()),
        security_key: None,
        ..host("sshable-token")
    };
    enable_and_disable("token", &host, &[token(Some("1234"))]);

    let scratch = Scratch::new("token-pin");
    let connections = scratch.connections(&[], &[]);
    let error = connections
        .test(Login::new(&host, &[token(None)]).expect("login"))
        .expect_err("no PIN");
    assert!(
        matches!(error, ConnectError::Prompt { sent_secret: false }),
        "{error:?}"
    );
}

/// Waits up to `limit` for `done`, checking every 200 milliseconds.
fn until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    done()
}

/// The process id of the master on `control`'s socket for `user`, from `ssh -O check`.
fn master(control: &ControlPath, user: &str, address: &str) -> Option<u32> {
    let output = Command::new("ssh")
        .args(["-F", "/dev/null", "-O", "check", "-o"])
        .arg(format!("ControlPath={}", control.pattern()))
        .args(["-p", &PORT.to_string(), "-l", user, address])
        .stdin(Stdio::null())
        .output()
        .expect("ssh runs");
    let text = String::from_utf8_lossy(&output.stderr);
    let start = text.find("pid=")? + 4;
    text[start..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn kill(pid: u32) {
    let status = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success());
}

/// A separate process owns the connection so the test can simulate a crash before Drop.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "child of closes_a_master_on_restart_after_a_crash"]
fn orphaned_master_fixture() {
    let Some(root) = std::env::var_os("SSHABLE_TEST_ORPHAN_ROOT") else {
        return;
    };
    let scratch = Scratch(PathBuf::from(root));
    let termination = std::env::var_os("SSHABLE_TEST_GRACEFUL")
        .is_some_and(|value| value == "1")
        .then(|| sshable_native::termination_signal().expect("termination listener"));
    let mut host = host("sshable-pw");
    host.password = Some(PASSWORD.to_owned());
    let connections = scratch.connections(&[&host], &[]);
    connections
        .enable(&host.id, &scratch.control())
        .expect("signed in");
    if let Some(termination) = termination {
        assert!(tauri::async_runtime::block_on(termination));
        connections.close();
        std::process::exit(0);
    }
    loop {
        std::thread::park();
    }
}

#[cfg(target_os = "linux")]
fn launch_master_fixture(scratch: &Scratch, graceful: bool) -> std::process::Child {
    Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "orphaned_master_fixture", "--ignored"])
        .env("SSHABLE_TEST_ORPHAN_ROOT", &scratch.0)
        .env("SSHABLE_TEST_GRACEFUL", if graceful { "1" } else { "0" })
        .spawn()
        .expect("start fixture")
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn closes_a_master_on_restart_after_a_crash() {
    let scratch = Scratch::new("orphan");
    let control = scratch.control();
    let user = "sshable-pw";
    let mut child = launch_master_fixture(&scratch, false);
    let started = until(Duration::from_secs(15), || {
        master(&control, user, ADDRESS).is_some()
    });
    let old_pid = master(&control, user, ADDRESS);
    child.kill().expect("kill fixture");
    child.wait().expect("reap fixture");
    assert!(started, "fixture never signed in");
    assert_eq!(master(&control, user, ADDRESS), old_pid);

    let _restarted = scratch.connections(&[], &[]);
    assert_eq!(master(&control, user, ADDRESS), None);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn sigterm_closes_the_live_master_before_exit() {
    let scratch = Scratch::new("live-sigterm");
    let control = scratch.control();
    let user = "sshable-pw";
    let mut child = launch_master_fixture(&scratch, true);
    let started = until(Duration::from_secs(15), || {
        master(&control, user, ADDRESS).is_some()
    });
    if !started {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(started, "fixture never signed in");
    let master_pid = master(&control, user, ADDRESS).expect("live OpenSSH PID");
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("kill runs")
            .success()
    );

    let mut exit = None;
    let stopped = until(Duration::from_secs(15), || {
        exit = child.try_wait().expect("fixture status");
        exit.is_some()
    });
    if !stopped {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(exit.is_some_and(|status| status.success()), "{exit:?}");
    assert_eq!(master(&control, user, ADDRESS), None);
    assert!(
        !Path::new(&format!("/proc/{master_pid}")).exists(),
        "master is still running"
    );
    assert!(!scratch.0.join("run/broker.sock").exists());
}

#[test]
fn replacement_waits_until_the_previous_sign_in_exits() {
    use std::sync::atomic::AtomicUsize;

    let scratch = Scratch::new("retiring");
    let control = scratch.control();
    let entered = Arc::new(Barrier::new(2));
    let finish = Arc::new(Barrier::new(2));
    let calls = Arc::new(AtomicUsize::new(0));
    let first = Arc::clone(&entered);
    let proceed = Arc::clone(&finish);
    let reading = Arc::clone(&calls);
    let connections = Connections::new(
        &scratch.0.join("run"),
        PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        Arc::new(SecurityKeys::new(Box::new(SoftwareKeys::default()))),
        move |_| {
            if reading.fetch_add(1, Ordering::AcqRel) == 0 {
                first.wait();
                proceed.wait();
            }
            Err(ConnectError::NoHostKey)
        },
    )
    .expect("connection engine");

    std::thread::scope(|scope| {
        let enabling = scope.spawn(|| connections.enable("host", &control));
        entered.wait();
        connections.replace_host("host");
        connections.check();
        let started_early = until(Duration::from_millis(1300), || {
            calls.load(Ordering::Acquire) > 1
        });
        finish.wait();
        assert!(
            !started_early,
            "replacement started while the old generation still ran"
        );
        assert!(matches!(
            enabling.join().expect("no panic"),
            Err(ConnectError::Cancelled)
        ));
    });
    assert!(until(Duration::from_secs(3), || calls
        .load(Ordering::Acquire)
        == 2));
}

/// Changing a target ends the old master and signs in with the new user's details.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn replacing_the_target_closes_the_old_socket() {
    let scratch = Scratch::new("changed-target");
    let control = scratch.control();
    let mut initial = host("sshable-pw");
    initial.password = Some(PASSWORD.to_owned());
    let settings = Arc::new(Mutex::new(initial));
    let reading = Arc::clone(&settings);
    let connections = Connections::new(
        &scratch.0.join("run"),
        PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        Arc::new(SecurityKeys::new(Box::new(SoftwareKeys::default()))),
        move |_| Login::new(&reading.lock().expect("login details"), &[]),
    )
    .expect("connection engine");
    connections
        .enable("sshable-pw", &control)
        .expect("connected");
    let prior = socket(&control, "sshable-pw");
    assert!(prior.exists());

    {
        let mut changed = settings.lock().expect("login details");
        changed.user = "sshable-retry".to_owned();
        changed.address = "127.0.0.3".to_owned();
    }
    connections.replace_host("sshable-pw");
    assert!(until(Duration::from_secs(15), || {
        master(&control, "sshable-retry", "127.0.0.3").is_some()
    }));
    assert!(!prior.exists());
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn reconnects_after_the_control_socket_is_removed() {
    let scratch = Scratch::new("removed-socket");
    let control = scratch.control();
    let mut host = host("sshable-pw");
    host.password = Some(PASSWORD.to_owned());
    let connections = scratch.connections(&[&host], &[]);
    connections.enable(&host.id, &control).expect("connected");
    let before = master(&control, &host.user, ADDRESS).expect("master");
    let path = socket(&control, &host.user);
    fs::remove_file(&path).expect("removed socket");
    connections.check();

    assert!(until(Duration::from_secs(20), || {
        master(&control, &host.user, ADDRESS).is_some_and(|after| after != before)
    }));
    assert!(path.exists());
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some("sshable-pw")
    );
}

/// The master is killed (as a crash or the OOM killer would), so its socket is left behind:
/// SSHable signs in again, waiting for the next TOTP period, at the same path.
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn reconnects_after_the_master_dies() {
    let scratch = Scratch::new("killed");
    let control = scratch.control();
    let host = guarded();
    let connections = scratch.connections(&[&host], &[]);
    connections.enable(&host.id, &control).expect("signed in");
    let path = socket(&control, &host.user);
    let first = master(&control, &host.user, ADDRESS).expect("master runs");

    kill(first);
    assert!(
        until(Duration::from_secs(10), || {
            connections.state(&host.id) != Some(State::Connected)
        }),
        "the drop is noticed"
    );
    assert!(
        until(Duration::from_secs(60), || {
            connections.state(&host.id) == Some(State::Connected)
        }),
        "{:?}",
        connections.state(&host.id)
    );
    let second = master(&control, &host.user, ADDRESS).expect("master runs again");
    assert_ne!(first, second);
    assert_eq!(socket(&control, &host.user), path);
    assert!(path.exists());
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some(host.user.as_str())
    );
}

/// Drops every packet to 127.0.0.2:2222 until dropped.
#[cfg(target_os = "linux")]
struct Firewall;

#[cfg(target_os = "linux")]
const RULE: [&str; 13] = [
    "INPUT",
    "-p",
    "tcp",
    "-d",
    "127.0.0.2",
    "--dport",
    "2222",
    "-m",
    "comment",
    "--comment",
    "sshable-test",
    "-j",
    "DROP",
];

#[cfg(target_os = "linux")]
impl Firewall {
    fn block() -> Self {
        iptables("-I");
        Self
    }
}

#[cfg(target_os = "linux")]
impl Drop for Firewall {
    fn drop(&mut self) {
        iptables("-D");
    }
}

#[cfg(target_os = "linux")]
fn iptables(action: &str) {
    let status = Command::new("sudo")
        .args(["-n", "iptables", action])
        .args(RULE)
        .status()
        .expect("sudo runs");
    assert!(status.success(), "sudo -n iptables {action} failed");
}

/// The link goes silent, as when the Wi-Fi drops or the laptop wakes on another network. A check
/// (which the watcher also runs after a sleep or a route change) finds the master unanswered,
/// SSHable retries with backoff while the host is unreachable, and the socket comes back at the
/// same path once the network does.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn reconnects_after_the_network_returns() {
    let scratch = Scratch::new("network");
    let control = scratch.control();
    let host = Host {
        address: "127.0.0.2".to_owned(),
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let target = Target {
        host: host.address.clone(),
        port: PORT,
        user: host.user.clone(),
    };
    let connections = scratch.connections(&[&host], &[]);
    connections.enable(&host.id, &control).expect("signed in");
    let path = control.socket(&target).expect("ssh -G");
    let first = master(&control, &host.user, &host.address).expect("master runs");

    let firewall = Firewall::block();
    connections.check();
    assert!(
        until(Duration::from_secs(45), || matches!(
            connections.state(&host.id),
            Some(State::Reconnecting { reason: Some(_) })
        )),
        "{:?}",
        connections.state(&host.id)
    );
    drop(firewall);
    connections.check();
    assert!(
        until(Duration::from_secs(60), || {
            connections.state(&host.id) == Some(State::Connected)
        }),
        "{:?}",
        connections.state(&host.id)
    );
    let second = master(&control, &host.user, &host.address).expect("master runs again");
    assert_ne!(first, second);
    assert_eq!(control.socket(&target).expect("ssh -G"), path);
    assert!(path.exists());
}

/// A drop while the store is locked waits for the unlock (#14's default, `keepOpen`), then
/// reconnects.
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn waits_for_the_unlock_after_a_drop() {
    let scratch = Scratch::new("locked");
    let control = scratch.control();
    let host = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let locked = Arc::new(AtomicBool::new(false));
    let connections = scratch.lockable(&[&host], &[], Arc::clone(&locked));
    connections.enable(&host.id, &control).expect("signed in");

    locked.store(true, Ordering::Release);
    kill(master(&control, &host.user, ADDRESS).expect("master runs"));
    assert!(
        until(Duration::from_secs(10), || {
            connections.state(&host.id) == Some(State::Locked)
        }),
        "{:?}",
        connections.state(&host.id)
    );
    assert!(!socket(&control, &host.user).exists());

    locked.store(false, Ordering::Release);
    connections.check();
    assert!(
        until(Duration::from_secs(30), || {
            connections.state(&host.id) == Some(State::Connected)
        }),
        "{:?}",
        connections.state(&host.id)
    );
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some("sshable-pw")
    );
}

/// An initial attempt cancelled by a lock must leave the host enabled for the next unlock.
#[test]
fn suspend_discards_an_error_from_a_cancelled_sign_in() {
    let scratch = Scratch::new("suspend-error");
    let control = scratch.control();
    let sign_in = Arc::new(Barrier::new(2));
    let finish = Arc::new(Barrier::new(2));
    let entered = Arc::clone(&sign_in);
    let proceed = Arc::clone(&finish);
    let connections = Connections::new(
        &scratch.0.join("run"),
        PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        Arc::new(SecurityKeys::new(Box::new(SoftwareKeys::default()))),
        move |_| {
            entered.wait();
            proceed.wait();
            Err(ConnectError::WrongPassword)
        },
    )
    .expect("broker starts");
    std::thread::scope(|scope| {
        let enabling = scope.spawn(|| connections.enable("host", &control));
        sign_in.wait();
        connections.suspend("host");
        finish.wait();
        assert!(matches!(
            enabling.join().expect("no panic"),
            Err(ConnectError::Cancelled)
        ));
    });
    assert_eq!(connections.state("host"), Some(State::Locked));
}

/// A failed automatic sign-in cannot resend a stale secret indefinitely.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn bounds_automatic_retries_after_sending_a_password() {
    use std::sync::atomic::AtomicUsize;

    let scratch = Scratch::new("retry-budget");
    let control = scratch.control();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let edited = host("sshable-retry");
    let mut sibling = host("sshable-pw");
    sibling.password = Some(PASSWORD.to_owned());
    let connections = Connections::new(
        &scratch.0.join("run"),
        PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        Arc::new(SecurityKeys::new(Box::new(SoftwareKeys::default()))),
        move |id| {
            if id == sibling.id {
                return Login::new(&sibling, &[]);
            }
            let mut host = edited.clone();
            let password = if count.fetch_add(1, Ordering::AcqRel) == 0 {
                PASSWORD
            } else {
                "an outdated test password"
            };
            host.password = Some(password.to_owned());
            Login::new(&host, &[])
        },
    )
    .expect("broker starts");
    connections
        .enable("sshable-retry", &control)
        .expect("signed in");
    connections
        .enable("sshable-pw", &control)
        .expect("sibling signed in");
    kill(master(&control, "sshable-retry", ADDRESS).expect("master runs"));

    assert!(
        until(Duration::from_secs(30), || matches!(
            connections.state("sshable-retry"),
            Some(State::Failed {
                retrying: false,
                ..
            })
        )),
        "{:?}",
        connections.state("sshable-retry")
    );
    assert!((2..=3).contains(&attempts.load(Ordering::Acquire)));

    let stopped_at = attempts.load(Ordering::Acquire);
    connections.suspend("sshable-retry");
    connections.check();
    connections.check_host("sshable-pw");
    connections.check();
    assert!(!until(Duration::from_secs(3), || attempts
        .load(Ordering::Acquire)
        > stopped_at));
    assert!(matches!(
        connections.state("sshable-retry"),
        Some(State::Failed {
            retrying: false,
            ..
        })
    ));
}

/// A store made on one machine and exported opens on another (its own data, state and runtime
/// folders) with the same password, and its host connects there with the host key pinned on
/// the first machine, asking nothing (#20).
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn an_exported_store_connects_on_another_machine() {
    const STORE_PASSWORD: &str = "correct horse battery staple";
    let cheap = Cost::fixed(19 * 1024, 2);
    let first = Scratch::new("export-first");
    let host = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let mut store = Store::create(
        &first.0.join("data/store.sshable"),
        Seen::new(first.0.join("state/seen.json")),
        cheap,
        STORE_PASSWORD,
    )
    .expect("created");
    let mut body = Body::default();
    body.hosts.push(host.clone());
    store.save(body).expect("saved");
    let copy = first.0.join("store-copy.sshable");
    store.export(&copy).expect("exported");
    drop(store);

    let second = Scratch::new("export-second");
    let moved = second.0.join("data/store.sshable");
    fs::create_dir_all(second.0.join("data")).expect("folder");
    fs::copy(&copy, &moved).expect("carried over");
    let mut store =
        Store::open(&moved, Seen::new(second.0.join("state/seen.json")), cheap).expect("opened");
    store.unlock(STORE_PASSWORD).expect("same password");
    let store = Arc::new(Mutex::new(store));
    let reading = Arc::clone(&store);
    let connections = Connections::new(
        &second.0.join("run"),
        PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        Arc::new(SecurityKeys::new(Box::new(Hid::default()))),
        move |id: &str| {
            let store = reading.lock().expect("store");
            let body = store.body().map_err(|_| ConnectError::Locked)?;
            let host = body
                .hosts
                .iter()
                .find(|host| host.id == id)
                .expect("known host");
            Login::new(host, &body.keys)
        },
    )
    .expect("broker starts");
    let control = second.control();
    connections.enable(&host.id, &control).expect("signed in");
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some("sshable-pw")
    );
}

const PIN: &str = "test key PIN";

/// Puts an SSH key `scripts/tests/sshd.sh` accepts on `device` and returns its handle file. The
/// server takes the `verify` key only with its PIN.
fn handle(device: &SoftwareKey, verify: bool) -> ssh_key::PrivateKey {
    let handle = if verify {
        device.ssh_key("ssh:verify", false, true, 6)
    } else {
        device.ssh_key("ssh:", true, false, 5)
    };
    handle.expect("key")
}

/// A connected security key with an SSH key, and the host that uses it.
fn security_key(verify: bool) -> (SoftwareKey, SoftwareKeys, Host, Key) {
    let device = SoftwareKey::new(Some(PIN));
    let plugged = SoftwareKeys::default();
    plugged.plug(&device);
    let private = handle(&device, verify).to_openssh(ssh_key::LineEnding::LF);
    let key = Key {
        id: "sk".to_owned(),
        name: "Security key".to_owned(),
        kind: KeyKind::Openssh {
            private: private.expect("handle file").to_string(),
            passphrase: None,
        },
    };
    let host = Host {
        key: Some("sk".to_owned()),
        security_key: None,
        ..host("sshable-sk")
    };
    (device, plugged, host, key)
}

/// Waits until `connections` asks for the PIN (`pin`) or a touch.
fn asked(connections: &Connections, pin: bool) -> sshable_native::Ask {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(ask) = connections.ask()
            && ask.pin.is_some() == pin
        {
            return ask;
        }
        assert!(Instant::now() < deadline, "nothing was asked");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A FIDO2 key signs in with a touch, asked once and not again for the terminal (#35).
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn security_key_host() {
    let scratch = Scratch::new("sk");
    let (device, plugged, host, key) = security_key(false);
    let connections = scratch.touchable(&[&host], &[key], Arc::default(), plugged);
    let control = scratch.control();
    connections.enable(&host.id, &control).expect("signed in");
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some("sshable-sk")
    );
    assert_eq!(device.touches(), 1);
    assert_eq!(connections.ask(), None);
    assert_no_secret_files(&scratch.0);
    assert_no_secret_in_processes(&scratch.0);
}

/// A server that asks for a security key on top of `first` takes both, with one touch.
fn signs_in_with_both(name: &str, mut host: Host, mut keys: Vec<Key>) {
    let scratch = Scratch::new(name);
    let (device, plugged, _, passkey) = security_key(false);
    host.security_key = Some(passkey.id.clone());
    keys.push(passkey);
    let connections = scratch.touchable(&[&host], &keys, Arc::new(AtomicBool::new(false)), plugged);
    let control = scratch.control();

    connections.enable(&host.id, &control).expect("signed in");
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some(host.user.as_str())
    );
    assert_eq!(device.touches(), 1);
    assert_no_secret_files(&scratch.0);
    connections.disable(&host.id);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn key_and_passkey_host() {
    let host = Host {
        key: Some("key".to_owned()),
        security_key: None,
        ..host("sshable-key-sk")
    };
    signs_in_with_both("key-sk", host, vec![key()]);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn password_and_passkey_host() {
    let host = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw-sk")
    };
    signs_in_with_both("pw-sk", host, Vec::new());
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn security_key_host_with_a_pin() {
    let scratch = Scratch::new("sk-pin");
    let (_, plugged, host, key) = security_key(true);
    let connections = scratch.touchable(&[&host], &[key], Arc::default(), plugged);
    let control = scratch.control();
    std::thread::scope(|scope| {
        let enabling = scope.spawn(|| connections.enable(&host.id, &control));
        let first = asked(&connections, true);
        assert_eq!(
            (first.host, first.name),
            (host.id.clone(), host.name.clone())
        );
        connections.answer(Zeroizing::new("1111".to_owned()));
        let deadline = Instant::now() + Duration::from_secs(20);
        while asked(&connections, true).pin == first.pin {
            assert!(Instant::now() < deadline, "the wrong PIN is not told");
        }
        connections.answer(Zeroizing::new(PIN.to_owned()));
        enabling.join().expect("no panic").expect("signed in");
    });
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some("sshable-sk")
    );
    assert_no_secret_files(&scratch.0);
    assert_no_secret_in_processes(&scratch.0);
}

/// Cancel, turning the host off and a missing key end the sign-in at once, with the reason.
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn a_security_key_no_one_touches() {
    let scratch = Scratch::new("sk-away");
    let (device, plugged, host, key) = security_key(false);
    device.attend(false);
    let connections = scratch.touchable(&[&host], &[key], Arc::default(), plugged.clone());
    let control = scratch.control();
    let during = |act: &dyn Fn()| {
        std::thread::scope(|scope| {
            let enabling = scope.spawn(|| connections.enable(&host.id, &control));
            asked(&connections, false);
            act();
            enabling
                .join()
                .expect("no panic")
                .expect_err("not signed in")
        })
    };
    assert!(matches!(
        during(&|| connections.refuse()),
        ConnectError::SecurityKey(FidoError::Cancelled)
    ));
    assert!(matches!(
        during(&|| connections.disable(&host.id)),
        ConnectError::Cancelled
    ));
    plugged.unplug_all();
    assert!(matches!(
        connections.enable(&host.id, &control),
        Err(ConnectError::SecurityKey(FidoError::Missing))
    ));
    assert_eq!(connections.ask(), None);
}

/// Lock cancels a touch request in both sign-in paths and allows a fresh attempt on unlock.
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn locking_cancels_a_pending_security_key_sign_in_and_test() {
    let scratch = Scratch::new("sk-lock");
    let (device, plugged, host, key) = security_key(false);
    device.attend(false);
    let connections = scratch.touchable(
        &[&host],
        std::slice::from_ref(&key),
        Arc::default(),
        plugged,
    );
    let control = scratch.control();
    std::thread::scope(|scope| {
        let testing = scope.spawn(|| {
            connections.test(Login::new(&host, std::slice::from_ref(&key)).expect("login"))
        });
        asked(&connections, false);
        connections.pause();
        connections.wait_for_sign_ins();
        assert!(testing.join().expect("no panic").is_err());
        assert_eq!(connections.ask(), None);
    });
    assert!(matches!(
        connections.test(Login::new(&host, std::slice::from_ref(&key)).expect("login")),
        Err(ConnectError::Locked)
    ));
    connections.resume(&control);
    std::thread::scope(|scope| {
        let enabling = scope.spawn(|| connections.enable(&host.id, &control));
        asked(&connections, false);
        connections.pause();
        connections.wait_for_sign_ins();
        assert!(matches!(
            enabling.join().expect("no panic"),
            Err(ConnectError::Cancelled)
        ));
        assert_eq!(connections.ask(), None);
    });
    assert_eq!(connections.state(&host.id), Some(State::Locked));

    device.attend(true);
    connections.resume(&control);
    assert!(until(Duration::from_secs(15), || {
        connections.state(&host.id) == Some(State::Connected)
    }));
    connections.pause();
    connections.wait_for_sign_ins();
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some("sshable-sk")
    );
}

/// Writes the fixture `scripts/tests/sshd.sh` installs, when the software key changes.
#[test]
fn the_security_key_fixture_is_current() {
    let public = |verify| {
        let key = handle(&SoftwareKey::new(None), verify);
        key.public_key().to_openssh().expect("public key")
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/native/tests/fixtures/security-keys.pub");
    let current = format!("{}\nverify-required {}\n", public(false), public(true));
    if std::env::var_os("SSHABLE_WRITE_FIXTURES").is_some() {
        fs::write(&path, &current).expect("written");
    }
    assert_eq!(fs::read_to_string(&path).expect("fixture"), current);
}

/// A clipboard in memory, shared with the test.
#[derive(Clone, Default)]
struct Clip(Arc<Mutex<Option<String>>>);

impl Clip {
    fn text(&self) -> Option<String> {
        self.0.lock().expect("clip").clone()
    }
}

impl Board for Clip {
    fn copy(&mut self, text: &str) -> Result<(), String> {
        *self.0.lock().expect("clip") = Some(text.to_owned());
        Ok(())
    }

    fn read(&mut self) -> Option<Zeroizing<String>> {
        self.text().map(Zeroizing::new)
    }

    fn clear(&mut self) {
        *self.0.lock().expect("clip") = None;
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn locking_cancels_a_password_sign_in_while_the_server_waits() {
    const DELAYED_USER: &str = "sshable-delay";
    const STORE_PASSWORD: &str = "local fixture store password";
    let scratch = Scratch::new("delayed-sign-in");
    let control = scratch.control();
    let settings = scratch.0.join("settings.json");
    Settings {
        control_path: control.clone(),
        store: Some(scratch.0.join("store.sshable")),
        ..Settings::default()
    }
    .save(&settings)
    .expect("settings");
    let app = App::new(
        Paths {
            settings,
            seen: scratch.0.join("seen.json"),
            runtime: scratch.0.join("run"),
            helper: PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        },
        Cost::fixed(19 * 1024, 2),
        Box::new(Clip::default()),
        Box::new(Hid::default()),
    )
    .expect("app");
    app.create(STORE_PASSWORD).expect("created");
    let id = app
        .add_host(HostForm {
            name: "Delayed fixture".to_owned(),
            address: ADDRESS.to_owned(),
            port: PORT,
            user: DELAYED_USER.to_owned(),
            password: SecretChange::Set(PASSWORD.to_owned()),
            totp: SecretChange::Keep,
            key: None,
            security_key: None,
            secrets: Vec::new(),
            host_keys: host_keys().to_vec(),
        })
        .expect("added");

    let marker = "/run/sshable-test-delay.started";
    let before_marker = fs::read(marker).unwrap_or_default();
    std::thread::scope(|scope| {
        let enabling = scope.spawn(|| app.enable(&id));
        let waiting = until(Duration::from_secs(15), || {
            fs::read(marker).is_ok_and(|value| !value.is_empty() && value != before_marker)
        });
        app.lock();
        assert!(waiting, "server did not reach the delay");
        enabling
            .join()
            .expect("no panic")
            .expect("enabled host stays on");
    });
    assert_eq!(master(&control, DELAYED_USER, ADDRESS), None);
    app.unlock(STORE_PASSWORD, false).expect("unlocked");
    assert!(until(Duration::from_secs(15), || {
        master(&control, DELAYED_USER, ADDRESS).is_some()
    }));
}

/// Quick secrets through the whole app (#26): the picker lists the connected host's secrets, a
/// pick copies one, repeat copies it again, and turning the host off or locking ends that.
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn quick_secrets_of_a_connected_host() {
    let scratch = Scratch::new("quick");
    let settings = scratch.0.join("settings.json");
    Settings {
        control_path: scratch.control(),
        store: Some(scratch.0.join("store.sshable")),
        ..Settings::default()
    }
    .save(&settings)
    .expect("settings");
    let clip = Clip::default();
    let app = App::new(
        Paths {
            settings,
            seen: scratch.0.join("seen.json"),
            runtime: scratch.0.join("run"),
            helper: PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
        },
        Cost::fixed(19 * 1024, 2),
        Box::new(clip.clone()),
        Box::new(Hid::default()),
    )
    .expect("app");
    app.create("store password").expect("created");
    let id = app
        .add_host(HostForm {
            name: "pw".to_owned(),
            address: ADDRESS.to_owned(),
            port: PORT,
            user: "sshable-pw".to_owned(),
            password: SecretChange::Set(PASSWORD.to_owned()),
            totp: SecretChange::Keep,
            key: None,
            security_key: None,
            secrets: vec![SecretForm {
                id: None,
                name: "Root Password".to_owned(),
                value: Some("quick root secret".to_owned()),
            }],
            host_keys: host_keys().to_vec(),
        })
        .expect("added");

    app.enable(&id).expect("signed in");
    let picker = app.picker();
    assert_eq!(picker.hosts.len(), 1);
    let secret = picker.hosts[0].secrets[0].id.clone();
    assert_eq!(picker.hosts[0].secrets[0].name, "Root Password");

    app.copy(&id, &secret).expect("copied");
    assert_eq!(clip.text().as_deref(), Some("quick root secret"));
    *clip.0.lock().expect("clip") = Some("the person's own copy".to_owned());
    assert_eq!(app.repeat(), Repeat::Copied);
    assert_eq!(clip.text().as_deref(), Some("quick root secret"));

    app.disable(&id).expect("disabled");
    assert_eq!(app.repeat(), Repeat::Nothing, "repeat ends with the host");
    assert!(app.picker().hosts.is_empty());

    app.enable(&id).expect("signed in again");
    app.copy(&id, &secret).expect("copied");
    app.lock();
    assert_eq!(clip.text(), None, "locking clears the copy");
    app.unlock("store password", false).expect("unlocked");
    assert_eq!(app.repeat(), Repeat::Nothing, "locking forgets the pick");
    app.close();
}
