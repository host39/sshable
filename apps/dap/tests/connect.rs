//! Enabling hosts against a real `sshd` (#17). Start it with `sudo bash scripts/tests/sshd.sh`,
//! then `cargo test -p sshable-dap --test connect -- --ignored`. The SSHable binary itself is
//! the askpass and known hosts helper, as in the app.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use sshable_native::{
    ConnectError, Connections, ControlPath, Host, Key, KeyKind, Login, Target, Totp, scan,
};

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

    fn connections(&self) -> Connections {
        Connections::new(
            &self.0.join("run"),
            PathBuf::from(env!("CARGO_BIN_EXE_sshable")),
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
    let connections = scratch.connections();
    let control = scratch.control();
    assert_eq!(terminal(&control, &host.user), None, "no socket yet");

    let login = Login::new(host, keys).expect("login");
    connections
        .enable(&host.id, login, &control)
        .expect("signed in");
    assert!(connections.connected(&host.id));
    assert_eq!(
        terminal(&control, &host.user).as_deref(),
        Some(host.user.as_str())
    );
    assert_no_secret_files(&scratch.0);
    assert_no_secret_in_processes(&scratch.0);

    connections.disable(&host.id);
    assert!(!connections.connected(&host.id));
    assert!(!socket(&control, &host.user).exists());
    assert_eq!(terminal(&control, &host.user), None, "socket closed");
}

/// The master's arguments and environment carry the broker's path and no secret.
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
        for secret in [PASSWORD, TOTP_SECRET, KEY_PASSPHRASE, "PRIVATE KEY"] {
            assert!(!environ.contains(secret) && !cmdline.contains(secret));
        }
    }
    assert_eq!(masters, 1, "one master runs");
}

/// Only sockets are left in the runtime and socket folders: no key or answer file.
fn assert_no_secret_files(root: &Path) {
    for folder in ["run", "sockets"] {
        for entry in fs::read_dir(root.join(folder)).expect("folder") {
            let kind = entry.expect("entry").file_type().expect("type");
            assert!(!kind.is_file(), "a file in {folder}");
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
        ..host("sshable-key")
    };
    let connections = scratch.connections();
    for host in [&password, &keyed] {
        let login = Login::new(host, &[key()]).expect("login");
        connections
            .enable(&host.id, login, &control)
            .expect("signed in");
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
    let connections = scratch.connections();
    let host = Host {
        password: Some(PASSWORD.to_owned()),
        totp: Some(Totp::parse(TOTP_SECRET).expect("totp")),
        ..host("sshable-totp")
    };
    connections
        .test(Login::new(&host, &[]).expect("login"))
        .expect("signed in");
    let left: Vec<_> = fs::read_dir(scratch.0.join("run"))
        .expect("runtime")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left, ["broker.sock"]);
}

#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn failures_say_why_and_leave_the_host_off() {
    let scratch = Scratch::new("fail");
    let connections = scratch.connections();
    let control = scratch.control();

    let wrong = Host {
        password: Some("not the password".to_owned()),
        ..host("sshable-pw")
    };
    let error = connections
        .enable(&wrong.id, Login::new(&wrong, &[]).expect("login"), &control)
        .expect_err("refused");
    assert!(
        matches!(error, ConnectError::WrongPassword | ConnectError::Denied),
        "{error:?}"
    );
    assert!(!connections.connected(&wrong.id));

    // A changed host key stops before any secret is offered.
    let changed = Host {
        password: Some(PASSWORD.to_owned()),
        host_keys: vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICY97hskNLsrWumY0W4NZjWIgUMCqgsBSYDzZO413CPG"
                .to_owned(),
        ],
        ..host("sshable-pw")
    };
    let error = connections
        .enable(
            &changed.id,
            Login::new(&changed, &[]).expect("login"),
            &control,
        )
        .expect_err("refused");
    assert!(
        matches!(error, ConnectError::HostKeyChanged { offered: Some(_) }),
        "{error:?}"
    );

    // No TOTP secret stored: the code prompt is refused and named.
    let missing = Host {
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-totp")
    };
    let error = connections
        .enable(
            &missing.id,
            Login::new(&missing, &[]).expect("login"),
            &control,
        )
        .expect_err("refused");
    assert!(
        matches!(error, ConnectError::Prompt(ref prompt) if prompt.contains("Verification code")),
        "{error:?}"
    );

    let unpinned = Host {
        host_keys: Vec::new(),
        ..host("sshable-pw")
    };
    let error = connections
        .enable(
            &unpinned.id,
            Login::new(&unpinned, &[]).expect("login"),
            &control,
        )
        .expect_err("refused");
    assert!(matches!(error, ConnectError::NoHostKey), "{error:?}");

    let closed = Host {
        port: 1,
        password: Some(PASSWORD.to_owned()),
        ..host("sshable-pw")
    };
    let error = connections
        .enable(
            &closed.id,
            Login::new(&closed, &[]).expect("login"),
            &control,
        )
        .expect_err("refused");
    assert!(matches!(error, ConnectError::Unreachable(_)), "{error:?}");
    for user in ["sshable-pw", "sshable-totp"] {
        assert!(!socket(&control, user).exists());
    }
}

const SOFTHSM: &str = "/usr/lib/softhsm/libsofthsm2.so";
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
#[test]
#[ignore = "needs scripts/tests/sshd.sh"]
fn pkcs11_token_host() {
    let host = Host {
        key: Some("token".to_owned()),
        ..host("sshable-token")
    };
    enable_and_disable("token", &host, &[token(Some("1234"))]);

    let scratch = Scratch::new("token-pin");
    let connections = scratch.connections();
    let error = connections
        .test(Login::new(&host, &[token(None)]).expect("login"))
        .expect_err("no PIN");
    assert!(
        matches!(error, ConnectError::Prompt(ref prompt) if prompt.starts_with("Enter PIN for")),
        "{error:?}"
    );
}
