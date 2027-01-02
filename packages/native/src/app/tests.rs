use super::*;

use crate::app::views::SecretChange;
use crate::clipboard::tests::FakeBoard;
use crate::fido::{SoftwareKey, SoftwareKeys};

const CHEAP: Cost = Cost::fixed(19 * 1024, 2);
const PASSWORD: &str = "correct horse battery staple";

/// A throwaway home: settings, seen epochs, runtime folder and store under one folder, a
/// clipboard in memory and the software security keys plugged in.
struct Scratch(PathBuf, FakeBoard, SoftwareKeys);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sshable-app-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch folder");
        Self(root, FakeBoard::default(), SoftwareKeys::default())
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
        self.app_from(settings)
    }

    fn app_from(&self, settings: PathBuf) -> App {
        App::new(
            Paths {
                settings,
                seen: self.0.join("state/seen.json"),
                runtime: self.0.join("run"),
                helper: PathBuf::from("/bin/false"),
            },
            CHEAP,
            Box::new(self.1.clone()),
            Box::new(self.2.clone()),
        )
        .expect("app")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn starts_and_reports_settings_salvage() {
    let scratch = Scratch::new("settings-salvage");
    for (name, input, expected_idle) in [
        ("empty", "", 15),
        ("unknown", r#"{"future":true,"idleLockMinutes":30}"#, 30),
        (
            "misspelled",
            r#"{"whileLocked":"closeAl","idleLockMinutes":45}"#,
            45,
        ),
    ] {
        let settings = scratch.0.join(format!("{name}.json"));
        std::fs::write(&settings, input).expect("damaged settings");
        let app = scratch.app_from(settings);
        assert_eq!(app.status().store, StoreState::Missing);
        assert!(app.status().settings_problem.is_some());
        assert_eq!(app.settings_form().idle_lock_minutes, expected_idle);
        assert_eq!(app.settings_form().while_locked, WhileLocked::CloseAll);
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
        security_key: None,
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
fn a_locked_store_leaves_an_enabled_host_enabled() {
    let scratch = Scratch::new("enable-locked");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let id = app.add_host(form("router")).expect("added");
    app.update(|settings| settings.enabled.push(id.clone()))
        .expect("saved");
    app.lock();
    // The store locked between the unlock and the sign-in that follows it.
    app.reconnect(&id);
    assert_eq!(app.waiting(), [id], "it comes back after the next unlock");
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
fn changing_trust_in_a_passwordless_store_requires_new_login_input() {
    const HOST_KEY: &str = include_str!("../../tests/fixtures/security-keys.pub");
    let scratch = Scratch::new("passwordless-trust");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let first = SoftwareKey::new(Some(PIN));
    let second = SoftwareKey::new(Some(PIN));
    for (device, name) in [(&first, "Desk"), (&second, "Spare")] {
        scratch.2.unplug_all();
        scratch.2.plug(device);
        app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
            .expect("enrolled");
    }
    app.remove_password(PASSWORD).expect("passwordless store");
    let id = app.add_host(form("router")).expect("added");
    let draft = || HostForm {
        host_keys: vec![HOST_KEY.lines().next().expect("fixture key").to_owned()],
        password: SecretChange::Keep,
        ..form("router")
    };

    for error in [
        app.test(Some(&id), draft())
            .expect_err("test refuses retained credentials"),
        app.edit_host(&id, draft())
            .expect_err("save refuses retained credentials"),
    ] {
        assert!(
            error.message.contains("re-enter the host password"),
            "{error}"
        );
    }
    app.edit_host(
        &id,
        HostForm {
            password: SecretChange::Set("re-entered host password".to_owned()),
            ..draft()
        },
    )
    .expect("fresh input permits the pin change");
}

#[test]
fn an_enrolled_key_approves_only_one_host_and_host_key_set() {
    const HOST_KEY: &str = include_str!("../../tests/fixtures/security-keys.pub");
    for passwordless in [false, true] {
        let scratch = Scratch::new("hardware-host-trust");
        let app = scratch.app();
        app.create(PASSWORD).expect("created");
        for name in ["Desk", "Spare"] {
            scratch.2.unplug_all();
            let device = SoftwareKey::new(Some(PIN));
            scratch.2.plug(&device);
            app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
                .expect("enrolled");
        }
        if passwordless {
            app.remove_password(PASSWORD).expect("passwordless store");
        }
        let id = app.add_host(form("router")).expect("saved router");
        let other = app.add_host(form("other")).expect("saved other host");
        let draft = || HostForm {
            host_keys: vec![HOST_KEY.lines().next().expect("fixture key").to_owned()],
            password: SecretChange::Keep,
            ..form("router")
        };

        assert!(app.edit_host(&id, draft()).is_err());
        let confirm = || {
            let change = CredentialChange::TrustHostKeys(
                crate::app::authorization::HostKeyScope::new(&id, &draft()),
            );
            app.authorize_store_change(change, Some(PIN), None)
                .expect("existing security key confirmed");
        };
        confirm();
        let wrong_host = HostForm {
            name: "other".to_owned(),
            ..draft()
        };
        assert!(
            app.edit_host(&other, wrong_host)
                .expect_err("wrong host")
                .message
                .contains("security key")
        );
        let second = HOST_KEY
            .lines()
            .nth(1)
            .expect("second fixture key")
            .trim_start_matches("verify-required ");
        let mut wrong_keys = draft();
        wrong_keys.host_keys.push(second.to_owned());
        assert!(
            app.edit_host(&id, wrong_keys)
                .expect_err("different keys")
                .message
                .contains("security key")
        );
        assert!(
            app.edit_host(
                &id,
                HostForm {
                    port: 2222,
                    ..draft()
                }
            )
            .is_err()
        );

        app.lock();
        app.unlock_with_key(Some(PIN), false, None)
            .expect("unlocked");
        assert!(
            app.edit_host(&id, draft()).is_err(),
            "lock revoked the approval"
        );

        confirm();
        {
            let store = app.unlocked().expect("open store");
            let form = draft();
            let proof = app
                .host_key_proof(&store, Some(&id), &form, None)
                .expect("test proof");
            store
                .draft_host(Some(&id), &form.input(), proof)
                .expect("test may use saved credentials");
        }
        assert!(
            app.edit_host(&id, draft()).is_err(),
            "testing used the approval"
        );
        confirm();
        app.edit_host(&id, draft()).expect("confirmed save");
        let status = app.status();
        let host = status
            .hosts
            .iter()
            .find(|host| host.id == id)
            .expect("router");
        assert_eq!(host.host_keys.len(), 1);
    }
}

#[test]
fn generated_keys_come_back_with_their_public_key() {
    let scratch = Scratch::new("keys");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let key = app
        .add_key(
            KeyForm::Generate {
                name: "laptop".to_owned(),
            },
            None,
        )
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

#[test]
fn quick_secrets_wait_for_a_connected_host_and_never_leave_in_views() {
    let scratch = Scratch::new("quick");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let id = app
        .add_host(HostForm {
            secrets: vec![SecretForm {
                id: None,
                name: "Root Password".to_owned(),
                value: Some("root-secret-value".to_owned()),
            }],
            ..form("router")
        })
        .expect("added");
    let secret = app.status().hosts[0].secrets[0].id.clone();

    let json = serde_json::to_string(&app.status()).expect("serialized");
    assert!(json.contains("Root Password"), "names are listed");
    assert!(!json.contains("root-secret-value"), "values never are");
    let store = std::fs::read(scratch.0.join("data/store.sshable")).expect("store file");
    for text in ["Root Password", "root-secret-value"] {
        assert!(
            !store
                .windows(text.len())
                .any(|window| window == text.as_bytes()),
            "the store file holds no {text}"
        );
    }

    // Nothing is connected: the picker lists nothing and nothing reaches the clipboard.
    assert_eq!(
        app.picker(),
        PickerView {
            locked: false,
            hosts: Vec::new()
        }
    );
    let failure = app.copy(&id, &secret).expect_err("not connected");
    assert_eq!(failure.message, "That host is not connected.");
    assert_eq!(scratch.1.text(), None);
    assert_eq!(app.repeat(), Repeat::Nothing);

    app.lock();
    assert!(app.picker().locked);
    assert_eq!(app.repeat(), Repeat::Locked);
}

#[test]
fn saves_quick_secret_settings_and_sets_up_the_shortcuts() {
    let scratch = Scratch::new("quick-settings");
    let app = scratch.app();
    let bound = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&bound);
    app.keys(Box::new(move |shortcuts: &Shortcuts| {
        seen.lock().expect("bound").push(shortcuts.pick.clone());
        Err("Bind the commands in the desktop.".to_owned())
    }));
    assert_eq!(*bound.lock().expect("bound"), ["Ctrl+Alt+K"]);
    let settings = app.settings_form();
    assert_eq!(settings.clipboard_seconds, 30);
    assert_eq!(
        settings.shortcut_note.as_deref(),
        Some("Bind the commands in the desktop.")
    );

    let changed = SettingsForm {
        shortcuts: Shortcuts {
            pick: " Super+P ".to_owned(),
            repeat: "Super+R".to_owned(),
        },
        clipboard_seconds: 90,
        ..settings.clone()
    };
    app.save_settings(changed).expect("saved");
    assert_eq!(*bound.lock().expect("bound"), ["Ctrl+Alt+K", "Super+P"]);
    assert_eq!(app.settings_form().clipboard_seconds, 90);
    // Saving the same shortcuts again leaves them set up.
    app.save_settings(app.settings_form()).expect("saved");
    assert_eq!(bound.lock().expect("bound").len(), 2);

    for bad in [
        SettingsForm {
            clipboard_seconds: 4,
            ..settings.clone()
        },
        SettingsForm {
            shortcuts: Shortcuts {
                pick: "Ctrl+Alt+K".to_owned(),
                repeat: "ctrl+alt+k".to_owned(),
            },
            ..settings.clone()
        },
        SettingsForm {
            shortcuts: Shortcuts {
                pick: " ".to_owned(),
                repeat: "Ctrl+Alt+J".to_owned(),
            },
            ..settings
        },
    ] {
        assert!(app.save_settings(bad).is_err());
    }
}

const PIN: &str = "2468";

#[test]
fn unlocks_with_the_password_and_each_security_key() {
    let scratch = Scratch::new("security-keys");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    app.add_host(form("router")).expect("host");
    let (one, two) = (SoftwareKey::new(Some(PIN)), SoftwareKey::new(Some("1357")));
    for (key, name, pin) in [(&one, "Desk", PIN), (&two, "Safe", "1357")] {
        scratch.2.unplug_all();
        scratch.2.plug(key);
        let asked = app
            .add_security_key(name, Some(PASSWORD), None, None)
            .expect_err("needs the PIN");
        assert_eq!(asked.kind, "pin");
        app.add_security_key(name, Some(PASSWORD), Some(pin), None)
            .expect("added");
        assert_eq!(key.touches(), 3);
        assert!(
            app.add_security_key("Again", Some(PASSWORD), Some(pin), None)
                .is_err()
        );
    }
    let names: Vec<_> = app
        .status()
        .security_keys
        .into_iter()
        .map(|key| key.name)
        .collect();
    assert_eq!(names, [Some("Desk".to_owned()), Some("Safe".to_owned())]);

    for (key, pin) in [(&one, PIN), (&two, "1357")] {
        app.lock();
        let status = app.status();
        assert!(status.password && status.hosts.is_empty());
        assert_eq!(status.security_keys.len(), 2);
        assert!(status.security_keys.iter().all(|key| key.name.is_none()));
        scratch.2.unplug_all();
        assert!(app.unlock_with_key(Some(pin), false, None).is_err());
        scratch.2.plug(key);
        assert_eq!(
            app.unlock_with_key(Some("0000"), false, None)
                .expect_err("wrong PIN")
                .kind,
            "pin"
        );
        app.unlock_with_key(Some(pin), false, None)
            .expect("unlocked");
        assert_eq!(app.status().hosts.len(), 1);
    }
    app.lock();
    app.unlock(PASSWORD, false)
        .expect("the password still works");
}

#[test]
fn enrolling_with_several_keys_uses_only_the_chosen_device() {
    let scratch = Scratch::new("choose-device");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let other = SoftwareKey::new(Some("1357"));
    let chosen = SoftwareKey::new(Some(PIN));
    scratch.2.plug(&other);
    scratch.2.plug(&chosen);

    assert_eq!(
        app.add_security_key("Desk", Some(PASSWORD), None, None)
            .expect_err("choose a device")
            .kind,
        "choose-key"
    );
    let choices = app.security_key_choices().expect("connected choices");
    assert_eq!(choices.len(), 2);
    let id = Some(choices[1].id.as_str());
    assert_eq!(
        app.add_security_key("Desk", Some(PASSWORD), None, id)
            .expect_err("chosen key needs a PIN")
            .kind,
        "pin"
    );
    app.add_security_key("Desk", Some(PASSWORD), Some(PIN), id)
        .expect("enrolled the chosen key");
    assert_eq!(other.retries(), 8);
    assert_eq!(other.touches(), 0);
    assert_eq!(chosen.touches(), 3);

    scratch.2.unplug_all();
    scratch.2.plug(&other);
    assert_eq!(
        app.add_security_key("Disconnected", Some(PASSWORD), Some(PIN), id)
            .expect_err("the selected USB handle disconnected")
            .kind,
        "choose-key"
    );
    assert_eq!(other.retries(), 8, "a replacement never receives the PIN");

    app.lock();
    app.unlock(PASSWORD, false).expect("unlocked");
    assert_eq!(
        app.add_security_key("Stale", Some(PASSWORD), Some(PIN), id)
            .expect_err("a choice from before locking expired")
            .kind,
        "choose-key"
    );
}

#[test]
fn an_automatic_enrollment_pin_prompt_cannot_move_to_a_replacement_device() {
    let scratch = Scratch::new("automatic-key-choice");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let first = SoftwareKey::new(Some(PIN));
    scratch.2.plug(&first);
    let prompt = app
        .add_security_key("Desk", Some(PASSWORD), None, None)
        .expect_err("automatic PIN prompt");
    assert_eq!(prompt.kind, "pin");

    scratch.2.unplug_all();
    let replacement = SoftwareKey::new(Some("1357"));
    scratch.2.plug(&replacement);
    assert_eq!(
        app.add_security_key("Desk", Some(PASSWORD), Some(PIN), prompt.device.as_deref())
            .expect_err("the automatically selected key disconnected")
            .kind,
        "choose-key"
    );
    assert_eq!(replacement.retries(), 8);
}

#[test]
fn never_removes_the_last_way_in() {
    let scratch = Scratch::new("last-way");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let keys = [SoftwareKey::new(Some(PIN)), SoftwareKey::new(Some(PIN))];
    for (key, name) in keys.iter().zip(["One", "Two"]) {
        assert!(app.remove_password(PASSWORD).is_err(), "needs two keys");
        scratch.2.unplug_all();
        scratch.2.plug(key);
        app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
            .expect("added");
    }
    assert!(app.set_password("another long password").is_err());
    assert!(app.remove_password("wrong password here").is_err());
    app.remove_password(PASSWORD).expect("removed");
    assert!(!app.status().password);
    app.lock();
    assert!(app.unlock(PASSWORD, false).is_err());
    app.unlock_with_key(Some(PIN), false, None)
        .expect("unlocked");

    let ids: Vec<_> = app
        .status()
        .security_keys
        .into_iter()
        .map(|key| key.id)
        .collect();
    app.remove_security_key(&ids[0]).expect("one remains");
    assert!(app.remove_security_key(&ids[1]).is_err(), "the last way in");
    assert!(
        app.new_recovery_key(None)
            .expect_err("existing key must approve")
            .message
            .contains("Confirm this change")
    );
    assert!(
        app.add_security_key("New Key", None, Some(PIN), None)
            .expect_err("existing key must approve")
            .message
            .contains("Confirm this change")
    );
    assert!(
        app.set_password("another long password").is_err(),
        "existing key must approve"
    );
    app.authorize_store_change(CredentialChange::AddPassword, Some(PIN), None)
        .expect("existing key authorized a new password");
    assert!(
        app.new_recovery_key(None).is_err(),
        "approval cannot be used for another action"
    );
    app.set_password("another long password").expect("set");
    app.remove_security_key(&ids[1])
        .expect("the password remains");
    app.lock();
    assert!(app.unlock_with_key(Some(PIN), false, None).is_err());
    app.unlock("another long password", false)
        .expect("unlocked");
}

#[test]
fn passwordless_enrollment_proof_survives_a_new_key_pin_prompt_and_can_only_be_used_once() {
    let scratch = Scratch::new("authorize-enrollment");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    for name in ["First", "Second"] {
        scratch.2.unplug_all();
        let key = SoftwareKey::new(Some(PIN));
        scratch.2.plug(&key);
        app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
            .expect("enrolled");
    }
    app.remove_password(PASSWORD).expect("hardware-only store");
    app.authorize_store_change(CredentialChange::EnrollKey, Some(PIN), None)
        .expect("existing key confirmed");

    scratch.2.unplug_all();
    let replacement = SoftwareKey::new(Some(PIN));
    scratch.2.plug(&replacement);
    assert_eq!(
        app.add_security_key("Third", None, None, None)
            .expect_err("new key asks for a PIN")
            .kind,
        "pin"
    );
    app.add_security_key("Third", None, Some(PIN), None)
        .expect("enrolled after PIN");
    assert!(
        app.add_security_key("Fourth", None, Some(PIN), None)
            .expect_err("confirmation was consumed")
            .message
            .contains("Confirm this change")
    );
}

#[test]
fn registering_a_pkcs11_provider_requires_a_store_credential() {
    let scratch = Scratch::new("authorize-provider");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let public = app
        .add_key(
            KeyForm::Generate {
                name: "Fixture".to_owned(),
            },
            None,
        )
        .expect("fixture key")
        .public;
    let token = |name: &str| KeyForm::Pkcs11 {
        name: name.to_owned(),
        provider: "/usr/lib/sshable-test-placeholder.so".to_owned(),
        public: public.clone(),
        pin: None,
    };
    assert!(app.add_key(token("Missing password"), None).is_err());
    assert!(app.add_key(token("Wrong password"), Some("wrong")).is_err());
    assert_eq!(app.status().keys.len(), 1);
    app.add_key(token("With password"), Some(PASSWORD))
        .expect("password authorized provider");

    for name in ["First", "Second"] {
        scratch.2.unplug_all();
        let key = SoftwareKey::new(Some(PIN));
        scratch.2.plug(&key);
        app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
            .expect("enrolled");
    }
    app.remove_password(PASSWORD).expect("hardware-only store");
    app.authorize_store_change(CredentialChange::AddPassword, Some(PIN), None)
        .expect("authorized a different action");
    assert!(app.add_key(token("Unconfirmed"), None).is_err());
    app.authorize_store_change(CredentialChange::RegisterProvider, Some(PIN), None)
        .expect("existing key confirmed");
    app.add_key(token("With security key"), None)
        .expect("security key authorized provider");
    assert!(app.add_key(token("Reused confirmation"), None).is_err());
    assert_eq!(app.status().keys.len(), 3);
}

#[test]
fn locking_stops_a_waiting_security_key() {
    let scratch = Scratch::new("waiting");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let key = SoftwareKey::new(Some(PIN));
    key.attend(false);
    scratch.2.plug(&key);
    std::thread::scope(|scope| {
        let adding = scope.spawn(|| app.add_security_key("Desk", Some(PASSWORD), Some(PIN), None));
        std::thread::sleep(std::time::Duration::from_millis(300));
        // The window keeps working while the key blinks.
        assert_eq!(app.status().store, StoreState::Unlocked);
        app.lock();
        assert!(adding.join().expect("thread").is_err());
    });
    app.unlock(PASSWORD, false).expect("unlocked");
    assert!(app.status().security_keys.is_empty());
}

#[test]
fn stores_an_ssh_key_found_on_a_security_key() {
    let scratch = Scratch::new("found-keys");
    let app = scratch.app();
    let device = SoftwareKey::new(Some(PIN));
    device.ssh_key("ssh:", true, false, 1);
    device.ssh_key("ssh:work", false, true, 2);
    scratch.2.plug(&device);
    app.create(PASSWORD).expect("created");
    assert_eq!(
        app.find_keys(None, None).expect_err("needs the PIN").kind,
        "pin"
    );
    let found = app.find_keys(Some(PIN), None).expect("found");
    let applications: Vec<_> = found.iter().map(|key| key.application.as_str()).collect();
    assert_eq!(applications, ["ssh:", "ssh:work"]);
    let key = app
        .add_found_key("Work".to_owned(), &found[1].fingerprint)
        .expect("added");
    assert_eq!(
        (key.kind, &key.fingerprint),
        ("securityKey", &found[1].fingerprint)
    );
    app.lock();
    assert!(app.find_keys(Some(PIN), None).is_err());
    app.unlock(PASSWORD, false).expect("unlocked");
    assert!(
        app.add_found_key("Late".to_owned(), &found[0].fingerprint)
            .is_err(),
        "locking forgets what was found"
    );
}

#[test]
fn the_recovery_key_opens_the_store_and_sets_a_new_password() {
    const NEW: &str = "a brand new password";
    let scratch = Scratch::new("recovery");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let id = app.add_host(form("router")).expect("host");
    assert!(!app.status().recovery_key, "none unless asked for");
    let first = app.new_recovery_key(Some(PASSWORD)).expect("made");
    let second = app.new_recovery_key(Some(PASSWORD)).expect("made again");
    app.lock();
    assert!(app.status().recovery_key);
    assert!(app.recover(&first, NEW, false).is_err(), "replaced");
    assert!(
        app.recover("ABCDE", NEW, false).is_err(),
        "a typing mistake"
    );
    assert!(app.recover(&second, "short", false).is_err());
    assert_eq!(app.status().store, StoreState::Locked);
    app.recover(&second.to_lowercase(), NEW, false)
        .expect("recovered");
    assert_eq!(app.status().hosts.len(), 1);
    let failure = app
        .test(Some(&id), form("router"))
        .expect_err("no host key in the draft");
    assert!(
        failure.message.contains("No host key is pinned"),
        "{failure}"
    );
    app.lock();
    assert!(app.unlock(PASSWORD, false).is_err());
    app.unlock(NEW, false).expect("the new password");
    app.remove_recovery_key().expect("removed");
    app.lock();
    assert!(app.recover(&second, NEW, false).is_err());
}

#[test]
fn unreadable_history_can_be_accepted_with_a_security_key_or_recovery_key() {
    for with_key in [false, true] {
        let scratch = Scratch::new(if with_key {
            "seen-key"
        } else {
            "seen-recovery"
        });
        let app = scratch.app();
        app.create(PASSWORD).expect("created");
        let device = SoftwareKey::new(Some(PIN));
        scratch.2.plug(&device);
        app.add_security_key("Desk", Some(PASSWORD), Some(PIN), None)
            .expect("enrolled");
        let recovery = app.new_recovery_key(Some(PASSWORD)).expect("recovery key");
        drop(app);
        let history = scratch.0.join("state/seen.json");
        std::fs::write(&history, b"{").expect("damaged rollback history");
        let app = scratch.app();

        let unlock = |anyway| {
            if with_key {
                app.unlock_with_key(Some(PIN), anyway, None)
            } else {
                app.recover(&recovery, PASSWORD, anyway)
            }
        };
        assert_eq!(
            unlock(false).expect_err("needs acknowledgment").kind,
            "rollback"
        );
        assert_eq!(app.status().store, StoreState::Locked);
        unlock(true).expect("credential accepted");
        assert_eq!(app.status().store, StoreState::Unlocked);
        assert!(
            app.status()
                .seen_warning
                .expect("history notice")
                .contains("seen.json")
        );
    }
}

#[test]
fn a_new_way_in_needs_the_password() {
    let scratch = Scratch::new("confirm");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let key = SoftwareKey::new(Some(PIN));
    scratch.2.plug(&key);
    for password in [None, Some("wrong password here")] {
        assert!(app.new_recovery_key(password).is_err());
        assert!(
            app.add_security_key("Desk", password, Some(PIN), None)
                .is_err()
        );
    }
    let status = app.status();
    assert!(!status.recovery_key && status.security_keys.is_empty());
    assert_eq!(key.touches(), 0, "refused before the key blinks");
}

#[test]
fn a_recovery_key_is_not_a_way_in_for_every_day() {
    let scratch = Scratch::new("recovery-last");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    app.new_recovery_key(Some(PASSWORD)).expect("made");
    let keys = [SoftwareKey::new(Some(PIN)), SoftwareKey::new(Some(PIN))];
    for (key, name) in keys.iter().zip(["One", "Two"]) {
        assert!(app.remove_password(PASSWORD).is_err());
        scratch.2.unplug_all();
        scratch.2.plug(key);
        app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
            .expect("added");
    }
    app.remove_password(PASSWORD).expect("two keys");
    let ids: Vec<_> = app.status().security_keys;
    app.remove_security_key(&ids[0].id).expect("one is left");
    assert!(app.remove_security_key(&ids[1].id).is_err());
}

#[test]
fn rotation_keeps_every_way_in_and_shuts_out_old_copies() {
    let scratch = Scratch::new("rotate");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    app.add_host(form("router")).expect("host");
    let keys = [SoftwareKey::new(Some(PIN)), SoftwareKey::new(Some(PIN))];
    for (key, name) in keys.iter().zip(["Desk", "Safe"]) {
        scratch.2.unplug_all();
        scratch.2.plug(key);
        app.add_security_key(name, Some(PASSWORD), Some(PIN), None)
            .expect("added");
    }
    let old = app.new_recovery_key(Some(PASSWORD)).expect("made");

    assert!(app.rotate(Some("wrong password here")).is_err());
    assert!(app.rotate(None).is_err());
    assert!(app.rotate_key(Some(PIN), None).is_err(), "not started");
    let mut started = app.rotate(Some(PASSWORD)).expect("started");
    // Slots are ordered by their random ids.
    started.left.sort();
    assert_eq!(started.left, ["Desk", "Safe"]);
    let touches = keys[1].touches();
    let next = app.rotate_key(Some(PIN), None).expect("Safe is plugged in");
    assert_eq!(next.left, ["Desk"]);
    assert!(next.recovery_key.is_none());
    assert_eq!(keys[1].touches(), touches + 1);
    assert!(
        app.rotate_key(Some(PIN), None).is_err(),
        "Safe is done already"
    );
    // Saving a host meanwhile is fine: it is encrypted with the rest at the end.
    app.add_host(form("switch")).expect("host");
    scratch.2.unplug_all();
    scratch.2.plug(&keys[0]);
    let done = app.rotate_key(Some(PIN), None).expect("done");
    assert!(done.left.is_empty());
    let recovery = done.recovery_key.expect("a new one");

    for key in &keys {
        app.lock();
        scratch.2.unplug_all();
        scratch.2.plug(key);
        app.unlock_with_key(Some(PIN), false, None)
            .expect("unlocked");
        assert_eq!(app.status().hosts.len(), 2);
    }
    app.lock();
    app.unlock(PASSWORD, false).expect("the same password");
    let names: Vec<_> = app.status().security_keys;
    assert!(names.iter().all(|key| key.name.is_some()));
    app.lock();
    assert!(app.recover(&old, PASSWORD, false).is_err());
    app.recover(&recovery, PASSWORD, false).expect("recovered");
}

#[test]
fn a_changed_way_in_or_a_lock_stops_a_rotation() {
    let scratch = Scratch::new("rotate-stop");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    let key = SoftwareKey::new(Some(PIN));
    scratch.2.plug(&key);
    app.add_security_key("Desk", Some(PASSWORD), Some(PIN), None)
        .expect("added");
    app.rotate(Some(PASSWORD)).expect("started");
    app.lock();
    app.unlock(PASSWORD, false).expect("unlocked");
    assert!(app.rotate_key(Some(PIN), None).is_err(), "locking wiped it");

    app.rotate(Some(PASSWORD)).expect("started");
    app.change_password(PASSWORD, "another long password")
        .expect("changed");
    assert!(
        app.rotate_key(Some(PIN), None).is_err(),
        "it has the old password"
    );
    app.lock();
    app.unlock("another long password", false).expect("kept");
}

#[test]
fn an_unreadable_store_offers_the_previous_copy_and_preserves_the_original() {
    let scratch = Scratch::new("previous-copy");
    let app = scratch.app();
    app.create(PASSWORD).expect("created");
    app.add_host(form("first")).expect("saved");
    app.add_host(HostForm {
        address: "192.0.2.41".to_owned(),
        ..form("second")
    })
    .expect("saved again");
    drop(app);
    let path = scratch.0.join("data/store.sshable");
    std::fs::write(&path, b"{").expect("store damaged");

    let app = scratch.app();
    let status = app.status();
    assert!(status.problem.is_some());
    assert!(status.previous_copy.is_some());
    app.open_previous_store().expect("select previous");
    assert!(app.status().using_previous_copy);
    assert!(app.unlock("wrong password here", false).is_err());
    assert_eq!(std::fs::read(&path).expect("untouched damage"), b"{");

    app.unlock(PASSWORD, false).expect("restore selected copy");
    let status = app.status();
    assert_eq!(status.store, StoreState::Unlocked);
    assert_eq!(status.hosts.len(), 1);
    assert_eq!(status.hosts[0].name, "first");
    assert!(
        status
            .recovered_copy_notice
            .expect("preservation notice")
            .contains(".damaged-")
    );
}
