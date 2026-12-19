use super::*;

use crate::app::views::SecretChange;

const CHEAP: Cost = Cost::fixed(19 * 1024, 1);
const PASSWORD: &str = "correct horse battery staple";

/// A throwaway home: settings, seen epochs, runtime folder and store under one folder.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sshable-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch folder");
        Self(root)
    }

    /// An app whose store lives in the scratch folder.
    fn app(&self) -> App {
        let settings = self.0.join("config/settings.json");
        let store = self.0.join("data/store.sshable");
        Settings {
            store: Some(store),
            ..Settings::default()
        }
        .save(&settings)
        .expect("settings saved");
        App::new(
            Paths {
                settings,
                seen: self.0.join("state/seen.json"),
                runtime: self.0.join("run"),
                helper: PathBuf::from("/bin/false"),
            },
            CHEAP,
        )
        .expect("app")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn form(name: &str) -> HostForm {
    HostForm {
        name: name.to_owned(),
        address: "192.0.2.40".to_owned(),
        port: 22,
        user: "admin".to_owned(),
        password: SecretChange::Set("hunter2-in-store".to_owned()),
        totp: SecretChange::Keep,
        key: None,
        secrets: Vec::new(),
        host_keys: Vec::new(),
    }
}

#[test]
fn starts_without_a_store_and_creates_one() {
    let scratch = Scratch::new("create");
    let app = scratch.app();
    assert_eq!(app.status().store, StoreState::Missing);
    app.create(PASSWORD).expect("created");
    let status = app.status();
    assert_eq!(status.store, StoreState::Unlocked);
    assert!(status.hosts.is_empty());
    assert!(app.create(PASSWORD).is_err(), "a second store is refused");
}

#[test]
fn lists_hosts_without_secrets_and_hides_them_while_locked() {
    let scratch = Scratch::new("list");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let id = app.add_host(form("router")).expect("added");

    let status = app.status();
    let host = &status.hosts[0];
    assert_eq!(host.id, id);
    assert!(host.password);
    assert!(!host.enabled);
    assert_eq!(host.row, Row::Off { failure: None });
    let json = serde_json::to_string(&status).expect("serialized");
    assert!(!json.contains("hunter2"), "no secret reaches the window");

    app.lock();
    let locked = app.status();
    assert_eq!(locked.store, StoreState::Locked);
    assert!(locked.hosts.is_empty(), "names stay encrypted while locked");
    assert!(app.tray().locked);
    assert!(app.add_host(form("nas")).is_err());

    assert!(app.unlock("wrong", false).is_err());
    app.unlock(PASSWORD, false).expect("unlocked");
    assert_eq!(app.status().hosts.len(), 1);
}

#[test]
fn reopens_the_store_locked_after_a_restart() {
    let scratch = Scratch::new("restart");
    {
        let app = scratch.app();
        app.create(PASSWORD).expect("created");
        app.add_host(form("router")).expect("added");
        app.close();
    }
    let app = scratch.app();
    assert_eq!(app.status().store, StoreState::Locked);
    app.unlock(PASSWORD, false).expect("unlocked");
    assert_eq!(app.status().hosts[0].name, "router");
}

#[test]
fn a_failed_enable_leaves_the_host_off_with_the_reason() {
    let scratch = Scratch::new("enable");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let id = app.add_host(form("router")).expect("added");

    // No host key is pinned, so the sign-in stops before `ssh` starts.
    let failure = app.enable(&id).expect_err("no host key");
    assert!(failure.message.contains("host key"), "{}", failure.message);
    let host = &app.status().hosts[0];
    assert!(!host.enabled);
    assert!(matches!(&host.row, Row::Off { failure: Some(_) }));
    assert!(app.settings().enabled.is_empty());

    app.disable(&id).expect("disabled");
    assert_eq!(app.status().hosts[0].row, Row::Off { failure: None });
}

#[test]
fn edits_keep_untouched_secrets_and_removes_hosts() {
    let scratch = Scratch::new("edit");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let id = app.add_host(form("router")).expect("added");
    app.edit_host(
        &id,
        HostForm {
            password: SecretChange::Keep,
            ..form("gateway")
        },
    )
    .expect("edited");
    let host = &app.status().hosts[0];
    assert_eq!(host.name, "gateway");
    assert!(host.password, "an untouched password is kept");
    app.remove_host(&id).expect("removed");
    assert!(app.status().hosts.is_empty());
}

#[test]
fn generated_keys_come_back_with_their_public_key() {
    let scratch = Scratch::new("keys");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let key = app
        .add_key(KeyForm::Generate {
            name: "laptop".to_owned(),
        })
        .expect("generated");
    assert!(key.public.starts_with("ssh-ed25519 "));
    assert_eq!(key.kind, "file");
    assert_eq!(app.status().keys, vec![key.clone()]);
    app.remove_key(&key.id).expect("removed");
    assert!(app.status().keys.is_empty());
}

#[test]
fn saves_settings_and_refuses_a_bad_control_path() {
    let scratch = Scratch::new("settings");
    let app = scratch.app();
    let mut settings = app.settings_form();
    settings.idle_lock_minutes = 0;
    settings.while_locked = WhileLocked::CloseAll;
    app.save_settings(settings.clone()).expect("saved");
    assert_eq!(app.settings_form(), settings);
    assert_eq!(app.idle_lock(), None);
    assert!(
        app.save_settings(SettingsForm {
            control_path: "relative/%C".to_owned(),
            ..settings
        })
        .is_err()
    );
}

#[test]
fn opens_and_exports_another_store() {
    let scratch = Scratch::new("move");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    app.add_host(form("router")).expect("added");
    let copy = scratch.0.join("usb/copy.sshable");
    std::fs::create_dir_all(copy.parent().expect("parent")).expect("usb folder");
    app.export(&copy).expect("exported");

    app.open(&copy).expect("opened");
    assert_eq!(app.status().store, StoreState::Locked);
    assert_eq!(app.status().path.as_deref(), Some(copy.as_path()));
    app.unlock(PASSWORD, false).expect("unlocked");
    assert_eq!(app.status().hosts[0].name, "router");
}

#[test]
fn the_glance_puts_failures_first() {
    let failed = State::Failed {
        reason: "down".to_owned(),
        retrying: true,
    };
    assert_eq!(Glance::new(&[]), Glance::Idle);
    assert_eq!(Glance::new(&[None]), Glance::Idle);
    assert_eq!(
        Glance::new(&[Some(State::Connected), None]),
        Glance::Connected
    );
    assert_eq!(
        Glance::new(&[Some(State::Connected), Some(failed)]),
        Glance::Failed
    );
}

#[test]
fn imports_a_key_file_checked_with_its_passphrase() {
    let scratch = Scratch::new("import");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let file = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ed25519-passphrase"
    ));
    let wrong = Some(Zeroizing::new("wrong".to_owned()));
    assert!(app.import_key("work".to_owned(), &file, wrong).is_err());
    let right = Some(Zeroizing::new("open sesame".to_owned()));
    let key = app
        .import_key("work".to_owned(), &file, right)
        .expect("imported");
    assert_eq!(key.name, "work");
    assert!(key.fingerprint.starts_with("SHA256:"));
    let large = scratch.0.join("large");
    std::fs::write(&large, vec![b'a'; 70 * 1024]).expect("written");
    assert!(app.import_key("large".to_owned(), &large, None).is_err());
}
