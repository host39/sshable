use super::*;

use std::os::unix::fs::PermissionsExt;

use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse battery staple";
const OTHER: &str = "tr0ub4dor and three more words";

/// The cheapest cost RSAuth accepts, so tests stay fast.
const CHEAP: Cost = Cost::fixed(19 * 1024, 2);

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("sshable-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Self(root)
    }

    fn store(&self) -> PathBuf {
        self.0.join("data/store.sshable")
    }

    fn seen(&self) -> Seen {
        Seen::new(self.0.join("state/seen.json"))
    }

    fn create(&self) -> Store {
        Store::create(&self.store(), self.seen(), CHEAP, PASSWORD).expect("created")
    }

    fn open(&self) -> Store {
        Store::open(&self.store(), self.seen(), CHEAP).expect("opened")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn homelab() -> Body {
    Body {
        hosts: vec![Host {
            id: "host-1".to_owned(),
            name: "nas-garage".to_owned(),
            address: "198.51.100.23".to_owned(),
            port: 22,
            user: "alice-ops".to_owned(),
            password: Some("garage door 451".to_owned()),
            totp: None,
            key: None,
            security_key: None,
            secrets: vec![QuickSecret {
                id: "secret-1".to_owned(),
                name: "root password".to_owned(),
                value: "s3cret-root".to_owned(),
            }],
            host_keys: Vec::new(),
        }],
        keys: Vec::new(),
        security_keys: Vec::new(),
    }
}

#[test]
fn creates_then_unlocks_with_the_password() {
    let scratch = Scratch::new("create");
    let mut store = scratch.create();
    assert!(!store.is_locked());
    assert_eq!(store.body().expect("open"), &Body::default());
    store.save(homelab()).expect("saved");
    drop(store);

    let mut store = scratch.open();
    assert!(store.is_locked());
    assert!(matches!(store.body(), Err(StoreError::Locked)));
    store.unlock(PASSWORD).expect("unlocked");
    assert_eq!(store.body().expect("open"), &homelab());
    let mode = fs::metadata(scratch.store())
        .expect("file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_wrong_password_says_so_and_stays_locked() {
    let scratch = Scratch::new("wrong");
    drop(scratch.create());
    let mut store = scratch.open();
    let error = store.unlock("not the password at all").expect_err("wrong");
    assert!(matches!(error, StoreError::WrongPassword));
    assert_eq!(
        error.to_string(),
        "That password does not unlock the store."
    );
    assert!(store.is_locked());
    store.unlock(PASSWORD).expect("then right");
}

#[test]
fn a_short_password_creates_nothing() {
    let scratch = Scratch::new("weak");
    let error = Store::create(&scratch.store(), scratch.seen(), CHEAP, "short").err();
    assert!(matches!(error, Some(StoreError::WeakPassword(12))));
    assert!(!scratch.store().exists());
}

#[test]
fn an_existing_store_is_never_replaced() {
    let scratch = Scratch::new("exists");
    drop(scratch.create());
    let error = Store::create(&scratch.store(), scratch.seen(), CHEAP, OTHER).err();
    assert!(matches!(error, Some(StoreError::Exists(_))));
}

#[test]
fn changing_the_password_keeps_the_hosts_and_the_key() {
    let scratch = Scratch::new("change");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    let kid = store.file.vault.kid.clone();
    assert!(matches!(
        store.change_password("not the password at all", OTHER),
        Err(StoreError::WrongPassword)
    ));
    assert!(matches!(
        store.change_password(PASSWORD, "short"),
        Err(StoreError::WeakPassword(12))
    ));
    store.change_password(PASSWORD, OTHER).expect("changed");
    drop(store);

    let mut store = scratch.open();
    assert!(matches!(
        store.unlock(PASSWORD),
        Err(StoreError::WrongPassword)
    ));
    store.unlock(OTHER).expect("new password");
    assert_eq!(store.body().expect("open"), &homelab());
    assert_eq!(store.file.vault.kid, kid, "the data key stays");

    // The previous copy holds the new file, so the old password opens nothing here.
    let previous = fs::read(sibling(&scratch.store(), ".previous")).expect("previous");
    assert_eq!(previous, fs::read(scratch.store()).expect("store"));
}

#[test]
fn locking_wipes_the_open_store() {
    let scratch = Scratch::new("lock");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    store.lock();
    assert!(store.is_locked());
    assert!(matches!(store.body(), Err(StoreError::Locked)));
    assert!(matches!(store.save(homelab()), Err(StoreError::Locked)));
    assert!(matches!(
        store.change_password(PASSWORD, OTHER),
        Err(StoreError::Locked)
    ));
    store.unlock(PASSWORD).expect("unlocked again");
    assert_eq!(store.body().expect("open"), &homelab());
}

#[test]
fn the_file_names_no_host_and_hides_the_size() {
    let scratch = Scratch::new("bytes");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    store.change_password(PASSWORD, OTHER).expect("changed");
    for path in [scratch.store(), sibling(&scratch.store(), ".previous")] {
        let bytes = fs::read(&path).expect("file");
        for secret in [
            "nas-garage",
            "198.51.100.23",
            "alice-ops",
            "garage door 451",
            "root password",
            "s3cret-root",
            PASSWORD,
            OTHER,
        ] {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{secret} is readable in {}",
                path.display()
            );
        }
        let file = StoreFile::parse(&bytes).expect("parses");
        let sealed = encoding::decode(&file.body, "body").expect("base64url");
        // Algorithm id, nonce, the padded body and the tag.
        assert_eq!(sealed.len(), 1 + 24 + body::MIN_SIZE + 16);
    }
}

#[test]
fn a_second_instance_cannot_open_the_store() {
    let scratch = Scratch::new("busy");
    let store = scratch.create();
    let error = Store::open(&scratch.store(), scratch.seen(), CHEAP).err();
    assert!(matches!(error, Some(StoreError::Busy)));
    drop(store);
    scratch.open();
}

#[test]
fn an_older_copy_is_refused_until_open_anyway_succeeds() {
    let scratch = Scratch::new("rollback");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    let older = fs::read(scratch.store()).expect("older");
    store.save(Body::default()).expect("saved again");
    drop(store);
    fs::write(scratch.store(), older).expect("rolled back");

    let mut store = scratch.open();
    assert!(matches!(store.unlock(PASSWORD), Err(StoreError::Rollback)));
    assert!(matches!(
        store.unlock_loaded(OTHER, true),
        Err(StoreError::WrongPassword)
    ));
    assert!(matches!(store.unlock(PASSWORD), Err(StoreError::Rollback)));
    store.unlock_loaded(PASSWORD, true).expect("open anyway");
    assert_eq!(store.body().expect("open"), &homelab());
}

/// The copy opens on another machine (its own data and state folders) with the same password,
/// holds the hosts with their pinned host keys and no path of the first machine, and does not
/// follow later changes.
#[test]
fn an_exported_copy_opens_elsewhere_as_a_separate_store() {
    let first = Scratch::new("export-first");
    let mut store = first.create();
    let mut body = homelab();
    body.hosts[0].host_keys = vec![HOST_KEY.to_owned()];
    store.save(body.clone()).expect("saved");
    store.lock();
    let copy = first.0.join("usb/store copy.sshable");
    store.export(&copy).expect("exported while locked");
    let bytes = fs::read(&copy).expect("copy");
    assert_eq!(
        fs::metadata(&copy).expect("copy").permissions().mode() & 0o777,
        0o600
    );
    let root = first.0.to_string_lossy();
    assert!(!String::from_utf8_lossy(&bytes).contains(root.as_ref()));

    let second = Scratch::new("export-second");
    fs::create_dir_all(second.0.join("data")).expect("folder");
    fs::copy(&copy, second.store()).expect("carried over");
    store.unlock(PASSWORD).expect("unlocked");
    store
        .save(Body::default())
        .expect("changed on the first machine");

    let mut moved = second.open();
    moved.unlock(PASSWORD).expect("same password");
    assert_eq!(moved.body().expect("open"), &body);
}

#[test]
fn export_never_overwrites_the_store_or_its_files() {
    let scratch = Scratch::new("export-self");
    let store = scratch.create();
    for name in [
        "store.sshable",
        "store.sshable.previous",
        "store.sshable.lock",
    ] {
        let error = store.export(&scratch.0.join("data").join(name));
        assert!(matches!(error, Err(StoreError::Invalid(_))), "{name}");
    }
    let error = store.export(&scratch.0.join("data/../data/store.sshable"));
    assert!(matches!(error, Err(StoreError::Invalid(_))));
    store
        .export(&scratch.0.join("data/backup.sshable"))
        .expect("another name in the same folder");
}

#[test]
fn a_changed_file_does_not_unlock() {
    let scratch = Scratch::new("tamper");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    drop(store);
    let original = StoreFile::parse(&fs::read(scratch.store()).expect("file")).expect("parses");

    let mut body = original.clone();
    let mut sealed = encoding::decode(&body.body, "body").expect("base64url");
    sealed[40] ^= 1;
    body.body = encoding::encode(&sealed);
    let mut epoch = original.clone();
    epoch.vault.epoch += 1;
    let mut swapped = original.clone();
    swapped.store = encoding::encode(&[1; STORE_ID_BYTES]);

    for changed in [body, epoch, swapped] {
        fs::write(scratch.store(), encode(&changed).expect("json")).expect("written");
        let mut store = scratch.open();
        let error = store.unlock(PASSWORD).expect_err("refused");
        assert!(matches!(error, StoreError::Damaged), "{error:?}");
    }
}

#[test]
fn another_format_is_refused_before_unlocking() {
    let scratch = Scratch::new("format");
    drop(scratch.create());
    let mut file = StoreFile::parse(&fs::read(scratch.store()).expect("file")).expect("parses");
    file.format = "sshable/store/v2".to_owned();
    fs::write(scratch.store(), encode(&file).expect("json")).expect("written");
    let error = Store::open(&scratch.store(), scratch.seen(), CHEAP).err();
    assert!(matches!(error, Some(StoreError::Format)));
    fs::write(scratch.store(), b"not json").expect("written");
    let error = Store::open(&scratch.store(), scratch.seen(), CHEAP).err();
    assert!(matches!(error, Some(StoreError::Format)));
}

/// RFC 6238's SHA-1 test secret.
const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// An Ed25519 key that opens with [`KEY_PASSPHRASE`], made for these tests only.
const LOCKED_KEY: &str = include_str!("../../tests/fixtures/ed25519-passphrase");
const KEY_PASSPHRASE: &str = "open sesame";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICY97hskNLsrWumY0W4NZjWIgUMCqgsBSYDzZO413CPG";

fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn input(name: &str) -> HostInput {
    HostInput {
        name: name.to_owned(),
        address: "192.0.2.40".to_owned(),
        port: 22,
        user: "admin".to_owned(),
        ..HostInput::default()
    }
}

fn import(name: &str, passphrase: Option<&str>) -> KeyInput {
    KeyInput::Import {
        name: name.to_owned(),
        private: secret(LOCKED_KEY),
        passphrase: passphrase.map(secret),
    }
}

#[test]
fn a_password_and_totp_host_survives_a_reopen_without_showing_its_secrets() {
    let scratch = Scratch::new("totp-host");
    let mut store = scratch.create();
    let id = store
        .add_host(&HostInput {
            port: 2222,
            password: Change::Set(secret("pa55word-in-store")),
            totp: Change::Set(secret(&format!(
                "otpauth://totp/Lab:admin?secret={TOTP_SECRET}&issuer=Lab"
            ))),
            host_keys: vec![format!("{HOST_KEY} root@nas")],
            ..input("pihole")
        })
        .expect("added");
    drop(store);

    let mut store = scratch.open();
    store.unlock(PASSWORD).expect("unlocked");
    let host = store.body().expect("open").host(&id).expect("stored");
    assert_eq!(host.password.as_deref(), Some("pa55word-in-store"));
    assert_eq!(host.totp.as_ref().expect("totp").secret, TOTP_SECRET);
    assert_eq!(host.host_keys, [HOST_KEY]);
    let summary = store.hosts().expect("listed");
    assert_eq!(summary.len(), 1);
    assert_eq!(
        (summary[0].port, summary[0].password, summary[0].totp),
        (2222, true, true)
    );
    assert_eq!(
        summary[0].host_keys,
        ["SHA256:uqYX672kPzEKRD/Qynu7TLdnCUlNd1eJyjOI26benEQ"]
    );
    let listed = format!("{summary:?}");
    assert!(!listed.contains("pa55word") && !listed.contains(TOTP_SECRET));
    let bytes = fs::read(scratch.store()).expect("file");
    for text in ["pihole", "pa55word-in-store", TOTP_SECRET] {
        assert!(
            !bytes
                .windows(text.len())
                .any(|window| window == text.as_bytes())
        );
    }
}

#[test]
fn a_key_with_a_passphrase_needs_the_right_one() {
    let scratch = Scratch::new("key-passphrase");
    let mut store = scratch.create();
    for wrong in [None, Some("not it")] {
        assert!(matches!(
            store.add_key(&import("laptop", wrong)),
            Err(StoreError::Invalid(_))
        ));
    }
    let key = store
        .add_key(&import("laptop", Some(KEY_PASSPHRASE)))
        .expect("imported");
    let id = store
        .add_host(&HostInput {
            key: Some(key.clone()),
            security_key: None,
            ..input("router")
        })
        .expect("added");
    let Some(KeyKind::Openssh { passphrase, .. }) = store
        .body()
        .expect("open")
        .keys
        .first()
        .map(|key| key.kind.clone())
    else {
        panic!("an OpenSSH key");
    };
    assert_eq!(passphrase.as_deref(), Some(KEY_PASSPHRASE));
    let keys = store.keys().expect("listed");
    assert_eq!(keys[0].kind, KeyType::File);
    assert!(keys[0].public.starts_with("ssh-ed25519 ") && keys[0].public.ends_with(" laptop"));
    assert_eq!(
        store.hosts().expect("listed")[0].key.as_deref(),
        Some(key.as_str())
    );

    assert!(matches!(store.remove_key(&key), Err(StoreError::InUse)));
    store.remove_host(&id).expect("removed");
    store.remove_key(&key).expect("removed");
    assert!(store.keys().expect("listed").is_empty());
}

#[test]
fn a_generated_key_shows_its_public_key_and_every_factor_combines() {
    let scratch = Scratch::new("generated");
    let mut store = scratch.create();
    let key = store
        .add_key(&KeyInput::Generate {
            name: "homelab".to_owned(),
        })
        .expect("generated");
    let token = store
        .add_key(&KeyInput::Pkcs11 {
            name: "yubikey piv".to_owned(),
            provider: "/usr/lib/x86_64-linux-gnu/libykcs11.so".to_owned(),
            public: format!("{HOST_KEY} piv"),
            pin: Some(secret("123456")),
        })
        .expect("added");
    let keys = store.keys().expect("listed");
    assert!(keys[0].public.starts_with("ssh-ed25519 ") && keys[0].public.ends_with(" homelab"));
    assert_eq!(keys[1].kind, KeyType::Pkcs11);
    assert_ne!(keys[0].fingerprint, keys[1].fingerprint);

    store
        .add_host(&HostInput {
            password: Change::Set(secret("pw")),
            totp: Change::Set(secret(TOTP_SECRET)),
            key: Some(key),
            security_key: None,
            ..input("bastion")
        })
        .expect("key, password and TOTP");
    store
        .add_host(&HostInput {
            key: Some(token),
            security_key: None,
            ..input("vault")
        })
        .expect("token");
    store.add_host(&input("open")).expect("no credentials");
    assert!(matches!(
        store.add_host(&HostInput {
            key: Some("missing".to_owned()),
            security_key: None,
            ..input("lost")
        }),
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.add_key(&KeyInput::Generate {
            name: "homelab".to_owned()
        }),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn a_passkey_is_a_security_key_other_than_the_hosts_key() {
    let scratch = Scratch::new("passkey");
    let mut store = scratch.create();
    let file = store
        .add_key(&import("laptop", Some(KEY_PASSPHRASE)))
        .expect("imported");
    let handle = crate::SoftwareKey::new(None)
        .ssh_key("ssh:", true, false, 5)
        .expect("key")
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("handle file");
    let passkey = store
        .add_key(&KeyInput::Import {
            name: "token".to_owned(),
            private: secret(&handle),
            passphrase: None,
        })
        .expect("imported");
    let host = |key: &str, second: &str| HostInput {
        key: Some(key.to_owned()),
        security_key: Some(second.to_owned()),
        ..input("router")
    };

    for wrong in [host(&file, &file), host(&passkey, &passkey)] {
        assert!(matches!(
            store.add_host(&wrong),
            Err(StoreError::Invalid(_))
        ));
    }
    let id = store.add_host(&host(&file, &passkey)).expect("added");
    assert_eq!(
        store.hosts().expect("listed")[0].security_key.as_deref(),
        Some(passkey.as_str())
    );
    assert!(matches!(store.remove_key(&passkey), Err(StoreError::InUse)));
    store.remove_host(&id).expect("removed");
    store.remove_key(&passkey).expect("no longer used");
}

#[test]
fn edits_keep_clear_or_replace_each_secret() {
    let scratch = Scratch::new("edit");
    let mut store = scratch.create();
    let id = store
        .add_host(&HostInput {
            password: Change::Set(secret("first")),
            totp: Change::Set(secret(TOTP_SECRET)),
            secrets: vec![
                SecretInput {
                    name: "root".to_owned(),
                    value: Some(secret("root-value")),
                    ..SecretInput::default()
                },
                SecretInput {
                    name: "db".to_owned(),
                    value: Some(secret("db-value")),
                    ..SecretInput::default()
                },
            ],
            ..input("nas")
        })
        .expect("added");
    let root = store.hosts().expect("listed")[0].secrets[0].0.clone();

    store
        .edit_host(
            &id,
            &HostInput {
                address: "nas.lan".to_owned(),
                totp: Change::Clear,
                secrets: vec![SecretInput {
                    id: Some(root.clone()),
                    name: "root password".to_owned(),
                    value: None,
                }],
                ..input("nas renamed")
            },
        )
        .expect("edited");
    let host = store
        .body()
        .expect("open")
        .host(&id)
        .expect("stored")
        .clone();
    assert_eq!(
        (host.name.as_str(), host.address.as_str()),
        ("nas renamed", "nas.lan")
    );
    assert_eq!(host.password.as_deref(), Some("first"));
    assert!(host.totp.is_none());
    assert_eq!(host.secrets.len(), 1);
    assert_eq!(
        (
            host.secrets[0].id.as_str(),
            host.secrets[0].name.as_str(),
            host.secrets[0].value.as_str()
        ),
        (root.as_str(), "root password", "root-value")
    );

    store
        .edit_host(
            &id,
            &HostInput {
                password: Change::Set(secret("second")),
                ..input("nas renamed")
            },
        )
        .expect("edited");
    let host = store
        .body()
        .expect("open")
        .host(&id)
        .expect("stored")
        .clone();
    assert_eq!(host.password.as_deref(), Some("second"));
    assert!(host.secrets.is_empty());

    let unknown = HostInput {
        secrets: vec![SecretInput {
            id: Some("not-a-secret".to_owned()),
            name: "x".to_owned(),
            value: None,
        }],
        ..input("nas renamed")
    };
    assert!(matches!(
        store.edit_host(&id, &unknown),
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.edit_host("not-a-host", &input("x")),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn bad_input_and_a_locked_store_change_nothing() {
    let scratch = Scratch::new("refused");
    let mut store = scratch.create();
    store.add_host(&input("nas")).expect("added");
    for bad in [
        input("nas"),
        input(" "),
        HostInput {
            port: 0,
            ..input("other")
        },
        HostInput {
            address: "-oProxyCommand=sh".to_owned(),
            ..input("other")
        },
        HostInput {
            password: Change::Set(secret("")),
            ..input("other")
        },
        HostInput {
            host_keys: vec!["not a key".to_owned()],
            ..input("other")
        },
        HostInput {
            secrets: vec![
                SecretInput {
                    name: "a".to_owned(),
                    value: Some(secret("1")),
                    ..SecretInput::default()
                },
                SecretInput {
                    name: "a".to_owned(),
                    value: Some(secret("2")),
                    ..SecretInput::default()
                },
            ],
            ..input("other")
        },
    ] {
        assert!(matches!(store.add_host(&bad), Err(StoreError::Invalid(_))));
    }
    assert_eq!(store.hosts().expect("listed").len(), 1);
    store.lock();
    assert!(matches!(
        store.add_host(&input("other")),
        Err(StoreError::Locked)
    ));
}

/// RFC 6238 appendix B, with its SHA-1, SHA-256 and SHA-512 secrets and 8 digits.
#[test]
fn totp_codes_match_the_rfc_vectors() {
    let totp = |secret: &[u8], algorithm| Totp {
        secret: data_encoding::BASE32_NOPAD.encode(secret),
        algorithm,
        digits: 8,
        period: 30,
    };
    let sha1 = totp(b"12345678901234567890", TotpAlgorithm::Sha1);
    let sha256 = totp(b"12345678901234567890123456789012", TotpAlgorithm::Sha256);
    let sha512 = totp(
        b"1234567890123456789012345678901234567890123456789012345678901234",
        TotpAlgorithm::Sha512,
    );
    for (now, codes) in [
        (59, ["94287082", "46119246", "90693936"]),
        (1_111_111_109, ["07081804", "68084774", "25091201"]),
        (20_000_000_000, ["65353130", "77737706", "47863826"]),
    ] {
        assert_eq!(*sha1.code(now), codes[0]);
        assert_eq!(*sha256.code(now), codes[1]);
        assert_eq!(*sha512.code(now), codes[2]);
    }
    let six = Totp::parse(TOTP_SECRET).expect("parsed");
    assert_eq!(*six.code(59), "287082");
}

#[test]
fn rotation_leaves_nothing_for_the_old_key() {
    let scratch = Scratch::new("rotated");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    let old = store.data_key().expect("open");
    let (kid, epoch) = (store.file.vault.kid.clone(), store.file.vault.epoch);
    let done = store.rotate(Some(PASSWORD)).expect("rotated");
    assert!(done.left.is_empty() && done.recovery_key.is_none());
    assert_ne!(store.file.vault.kid, kid);
    assert_eq!(store.file.vault.epoch, epoch + 1);
    assert!(open_body(&old, &store.file).is_err());
    let previous = fs::read(sibling(&scratch.store(), ".previous")).expect("previous");
    assert_eq!(previous, fs::read(scratch.store()).expect("store"));
    store.save(homelab()).expect("saves go on");
    drop(store);

    let mut store = scratch.open();
    store.unlock(PASSWORD).expect("the same password");
    assert_eq!(store.body().expect("open"), &homelab());
}

#[test]
fn ordinary_saves_work_but_rotation_waits_for_writable_key_history() {
    let scratch = Scratch::new("seen-fails");
    let mut store = scratch.create();
    let blocked = scratch.0.join("state/seen.json.new");
    fs::create_dir_all(&blocked).expect("folder");
    let key = store
        .new_recovery_key(Some(PASSWORD))
        .expect("ordinary save works");
    let before = fs::read(scratch.store()).expect("store contents");
    assert!(store.rotate(Some(PASSWORD)).is_err());
    assert_eq!(fs::read(scratch.store()).expect("unchanged store"), before);
    drop(store);

    fs::remove_dir(&blocked).expect("removed");
    let mut store = scratch.open();
    store
        .recover(&key, OTHER)
        .expect("existing recovery key still works");
    let rotated = store
        .rotate(Some(OTHER))
        .expect("rotation with writable history");
    let fresh = rotated.recovery_key.expect("new recovery key");
    drop(store);
    let mut store = scratch.open();
    assert!(
        store.recover(&key, PASSWORD).is_err(),
        "old key rotated away"
    );
    store
        .recover(&fresh, PASSWORD)
        .expect("the new recovery key");
}

#[test]
fn reads_a_replacement_before_unlocking() {
    let local = Scratch::new("replace-locked");
    let elsewhere = Scratch::new("replace-locked-elsewhere");
    let mut store = local.create();
    store.export(&elsewhere.store()).expect("exported");
    let mut replacement = elsewhere.open();
    replacement.unlock(PASSWORD).expect("copy unlocked");
    replacement.save(homelab()).expect("host added");
    replacement
        .change_password(PASSWORD, OTHER)
        .expect("password changed");

    store.lock();
    replacement.export(&local.store()).expect("file replaced");
    assert!(matches!(
        store.unlock(PASSWORD),
        Err(StoreError::WrongPassword)
    ));
    store.unlock(OTHER).expect("replacement unlocked");
    assert_eq!(store.body().expect("open").hosts[0].name, "nas-garage");
}

#[test]
fn refuses_to_save_over_a_replaced_store_and_preserves_both_versions() {
    let local = Scratch::new("replace-open");
    let elsewhere = Scratch::new("replace-open-elsewhere");
    let mut store = local.create();
    store.save(Body::default()).expect("saved");
    let previous = sibling(&local.store(), ".previous");
    let previous_bytes = fs::read(&previous).expect("previous copy");
    let open_bytes = fs::read(local.store()).expect("open version");

    store.export(&elsewhere.store()).expect("exported");
    let mut replacement = elsewhere.open();
    replacement.unlock(PASSWORD).expect("copy unlocked");
    replacement.save(homelab()).expect("host added");
    replacement.export(&local.store()).expect("file replaced");
    let replacement_bytes = fs::read(local.store()).expect("replacement");

    assert!(matches!(
        store.save(Body::default()),
        Err(StoreError::Changed)
    ));
    assert!(matches!(
        store.change_password(PASSWORD, OTHER),
        Err(StoreError::Changed)
    ));
    assert_eq!(
        fs::read(local.store()).expect("replacement kept"),
        replacement_bytes
    );
    assert_eq!(
        fs::read(previous).expect("previous copy kept"),
        previous_bytes
    );

    let exported = local.0.join("open-version.sshable");
    store.export(&exported).expect("open version exported");
    assert_eq!(fs::read(exported).expect("exported bytes"), open_bytes);
    assert!(store.reopen(&local.store()).expect("same file reopened"));
    store.unlock(PASSWORD).expect("replacement unlocked");
    assert_eq!(store.body().expect("open").hosts[0].name, "nas-garage");
}

#[test]
fn keeps_the_previous_copy_when_a_replacement_is_detected_during_save() {
    let scratch = Scratch::new("replace-after-check");
    let mut store = scratch.create();
    store.save(Body::default()).expect("saved");
    let previous = sibling(&scratch.store(), ".previous");
    let previous_bytes = fs::read(&previous).expect("previous copy");
    let original = read_expected(&scratch.store(), Some(store.revision))
        .expect("first revision check")
        .expect("original exists");

    fs::write(scratch.store(), b"replacement from outside").expect("replaced before commit");
    assert!(matches!(
        install_store(
            &scratch.store(),
            &original,
            Some(&original),
            Some(store.revision)
        ),
        Err(StoreError::Changed)
    ));
    assert_eq!(
        fs::read(scratch.store()).expect("replacement kept"),
        b"replacement from outside"
    );
    assert_eq!(
        fs::read(previous).expect("previous copy kept"),
        previous_bytes
    );
}

#[test]
fn an_unreadable_rollback_file_needs_acknowledgment_before_it_is_preserved() {
    for (name, bytes) in [("empty", &b""[..]), ("cut-off", &b"{\"partial\":"[..])] {
        let scratch = Scratch::new(name);
        drop(scratch.create());
        let history = scratch.0.join("state/seen.json");
        fs::write(&history, bytes).expect("damage rollback history");
        let mut store = scratch.open();
        assert!(matches!(
            store.unlock(PASSWORD),
            Err(StoreError::SeenUnavailable)
        ));
        assert!(matches!(
            store.unlock_loaded(OTHER, true),
            Err(StoreError::WrongPassword)
        ));
        assert_eq!(fs::read(&history).expect("unmodified"), bytes);

        store
            .unlock_loaded(PASSWORD, true)
            .expect("explicit unlock");
        let warning = store.seen_warning().expect("preservation warning");
        let preserved = fs::read_dir(history.parent().expect("state directory"))
            .expect("state entries")
            .filter_map(Result::ok)
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("seen.json.damaged-")
            })
            .expect("unreadable copy preserved");
        assert!(warning.contains("seen.json"));
        assert_eq!(fs::read(preserved.path()).expect("preserved bytes"), bytes);
        assert!(
            scratch
                .seen()
                .get(&store.file.store)
                .expect("new history")
                .is_some()
        );
    }
}

#[test]
fn a_failed_rollback_write_keeps_the_store_open_and_uses_the_epoch_in_memory() {
    let scratch = Scratch::new("history-write");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    let older = fs::read(scratch.store()).expect("older");
    store.save(Body::default()).expect("newer");
    drop(store);
    fs::write(scratch.store(), older).expect("older restored");
    let blocked = scratch.0.join("state/seen.json.new");
    fs::create_dir(&blocked).expect("prevent writing seen.json");

    let mut store = scratch.open();
    store
        .unlock_loaded(PASSWORD, true)
        .expect("store stays open");
    assert!(
        store
            .seen_warning()
            .expect("write warning")
            .contains("seen.json")
    );
    store.save(homelab()).expect("in-memory epoch allows save");
    store.lock();
    store
        .unlock(PASSWORD)
        .expect("in-memory epoch allows another unlock");
    fs::remove_dir(blocked).expect("restore history writes");
    store
        .save(Body::default())
        .expect("history saved on next change");
    assert_eq!(store.seen_warning(), None);
}

#[test]
fn failed_rebuild_leaves_invalid_history_visible_after_restart() {
    let scratch = Scratch::new("history-rebuild-write");
    drop(scratch.create());
    let history = scratch.0.join("state/seen.json");
    fs::write(&history, b"{").expect("damage history");
    let blocked = sibling(&history, ".new");
    fs::create_dir(&blocked).expect("prevent writing seen.json");
    let mut store = scratch.open();
    store
        .unlock_loaded(PASSWORD, true)
        .expect("store unlocks despite history write failure");
    assert_eq!(
        fs::read(&history).expect("unreadable history remains"),
        b"{"
    );
    assert!(
        store
            .seen_warning()
            .expect("warning")
            .contains("could not save seen.json")
    );
    drop(store);

    let mut reopened = scratch.open();
    assert!(matches!(
        reopened.unlock(PASSWORD),
        Err(StoreError::SeenUnavailable)
    ));
    fs::remove_dir(blocked).expect("restore history writes");
    reopened
        .unlock_loaded(PASSWORD, true)
        .expect("history rebuilt");
    assert!(
        reopened
            .seen_warning()
            .expect("preservation warning")
            .contains("unreadable copy")
    );
}

#[test]
fn new_host_keys_require_authorization_to_reuse_saved_credentials() {
    let scratch = Scratch::new("host-key-change");
    let mut store = scratch.create();
    let original = HostInput {
        password: Change::Set(Zeroizing::new("host password".to_owned())),
        ..input("router")
    };
    let id = store.add_host(&original).expect("new host");
    let updated = HostInput {
        address: "198.51.100.91".to_owned(),
        host_keys: vec![HOST_KEY.to_owned()],
        ..input("router")
    };

    assert!(matches!(
        store.draft_host(Some(&id), &updated, HostKeyProof::Password(None)),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.edit_host(&id, &updated),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.draft_host(Some(&id), &updated, HostKeyProof::Password(Some(OTHER))),
        Err(StoreError::WrongPassword)
    ));
    assert!(matches!(
        store.edit_host_confirmed(&id, &updated, HostKeyProof::Password(Some(OTHER))),
        Err(StoreError::WrongPassword)
    ));
    assert_eq!(
        store
            .draft_host(Some(&id), &updated, HostKeyProof::Password(Some(PASSWORD)))
            .expect("authorized draft")
            .password
            .as_deref(),
        Some("host password")
    );
    store
        .edit_host_confirmed(&id, &updated, HostKeyProof::Password(Some(PASSWORD)))
        .expect("authorized save");

    let moved = HostInput {
        name: "gateway".to_owned(),
        address: "198.51.100.92".to_owned(),
        user: "operator".to_owned(),
        ..updated
    };
    store.edit_host(&id, &moved).expect("keeps the same key");
    let removed = HostInput {
        host_keys: Vec::new(),
        ..moved
    };
    store.edit_host(&id, &removed).expect("only removes a key");
    let fresh = HostInput {
        name: "other host".to_owned(),
        address: "198.51.100.93".to_owned(),
        host_keys: vec![HOST_KEY.to_owned()],
        ..original
    };
    store
        .add_host(&fresh)
        .expect("new host with new credentials");
}

#[test]
fn local_rotation_remembers_the_new_key_and_warns_on_the_previous_copy() {
    let scratch = Scratch::new("rotated-history");
    let mut store = scratch.create();
    let previous = fs::read(scratch.store()).expect("original copy");
    let old_key = store.file.vault.kid.clone();
    store.rotate(Some(PASSWORD)).expect("rotated");
    let new_key = store.file.vault.kid.clone();
    assert_ne!(new_key, old_key);
    assert_eq!(
        scratch
            .seen()
            .latest(&store.file.store)
            .expect("history")
            .expect("observed")
            .kid(),
        Some(new_key.as_str())
    );
    store.lock();
    store.unlock(PASSWORD).expect("local rotation recognized");
    store.lock();

    fs::write(scratch.store(), previous).expect("prior copy restored");
    assert!(matches!(
        store.unlock(PASSWORD),
        Err(StoreError::StoreKeyChanged)
    ));
    assert_eq!(new_key, store.seen_key.expect("last authenticated key"));
}

#[test]
fn rotation_on_another_machine_requires_explicit_acceptance() {
    let first = Scratch::new("rotated-on-second");
    let second = Scratch::new("rotated-other");
    let mut local = first.create();
    let recovery = local
        .new_recovery_key(Some(PASSWORD))
        .expect("recovery key");
    local.export(&second.store()).expect("portable copy");
    let mut remote = second.open();
    remote.unlock(PASSWORD).expect("opened elsewhere");
    remote.rotate(Some(PASSWORD)).expect("remote rotation");
    let remote_key = remote.file.vault.kid.clone();
    local.lock();
    remote
        .export(&first.store())
        .expect("rotated file moved back");

    assert!(matches!(
        local.unlock(PASSWORD),
        Err(StoreError::StoreKeyChanged)
    ));
    assert!(matches!(local.vault(), Err(StoreError::StoreKeyChanged)));
    assert!(matches!(
        local.recover(&recovery, OTHER),
        Err(StoreError::StoreKeyChanged)
    ));
    local
        .unlock_loaded(PASSWORD, true)
        .expect("accepted intentionally");
    local.lock();
    local.unlock(PASSWORD).expect("approved key remembered");
    assert_eq!(local.seen_key.as_deref(), Some(remote_key.as_str()));
}

#[test]
fn a_different_remembered_key_is_checked_even_when_the_file_epoch_is_higher() {
    let scratch = Scratch::new("key-before-epoch");
    let mut store = scratch.create();
    store.save(homelab()).expect("next epoch");
    store.lock();
    scratch
        .seen()
        .replace(&store.file.store, store.file.vault.epoch - 1, "another-key")
        .expect("synthetic background key history");
    assert!(matches!(
        store.unlock(PASSWORD),
        Err(StoreError::StoreKeyChanged)
    ));
}

#[test]
fn existing_epoch_only_history_is_upgraded_after_unlock() {
    let scratch = Scratch::new("legacy-history");
    let store = scratch.create();
    let store_id = store.file.store.clone();
    let epoch = store.file.vault.epoch;
    let kid = store.file.vault.kid.clone();
    drop(store);
    let legacy = serde_json::json!({store_id.clone(): epoch});
    fs::write(scratch.0.join("state/seen.json"), legacy.to_string()).expect("legacy file");
    let mut reopened = scratch.open();
    reopened.unlock(PASSWORD).expect("legacy memory accepted");
    let version = scratch
        .seen()
        .latest(&store_id)
        .expect("read")
        .expect("known");
    assert_eq!(version.epoch(), epoch);
    assert_eq!(version.kid(), Some(kid.as_str()));
}

#[test]
fn key_history_is_checked_again_after_the_credential_operation() {
    let scratch = Scratch::new("history-after-credential");
    let mut store = scratch.create();
    store.lock();
    let (id, header, epoch) = store.vault().expect("initial history check");
    let slot = store.password().expect("password slot");
    let keys = unlock(&header, &slot.id, &Secret::Passphrase(PASSWORD), epoch)
        .expect("credential succeeds");
    scratch
        .seen()
        .replace(&id, header.epoch + 1, "other-store-key")
        .expect("history advanced");
    assert!(matches!(
        store.unlock_with(keys, false),
        Err(StoreError::StoreKeyChanged)
    ));
    assert!(store.is_locked());
}

#[test]
fn only_connection_identity_changes_require_replacing_the_live_master() {
    let scratch = Scratch::new("edit-connection");
    let mut store = scratch.create();
    let form = HostInput {
        host_keys: vec![HOST_KEY.to_owned()],
        ..input("router")
    };
    let id = store.add_host(&form).expect("host added");
    let renamed = HostInput {
        name: "gateway".to_owned(),
        ..form
    };
    assert!(matches!(
        store.edit_host_confirmed(&id, &renamed, HostKeyProof::Password(None)),
        Ok(HostEdit::Unchanged)
    ));
    let new_password = HostInput {
        password: Change::Set(Zeroizing::new("new host password".to_owned())),
        ..renamed
    };
    assert!(matches!(
        store.edit_host_confirmed(&id, &new_password, HostKeyProof::Password(None)),
        Ok(HostEdit::Retry)
    ));
    let removed = HostInput {
        host_keys: Vec::new(),
        ..new_password
    };
    assert!(matches!(
        store.edit_host_confirmed(&id, &removed, HostKeyProof::Password(None)),
        Ok(HostEdit::Reconnect)
    ));
}

#[test]
fn previous_copy_restores_after_authentication_without_losing_damaged_bytes() {
    for (name, bytes) in [
        ("empty-recovery", Some(&b""[..])),
        ("truncated-recovery", Some(&b"{\"vault\":"[..])),
        ("invalid-body-recovery", None),
    ] {
        let scratch = Scratch::new(name);
        let mut store = scratch.create();
        store.save(homelab()).expect("first host saved");
        store
            .save(Body::default())
            .expect("previous copy with host");
        drop(store);
        let damage = bytes.map_or_else(
            || {
                let mut file = StoreFile::parse(&fs::read(scratch.store()).expect("primary"))
                    .expect("valid store structure");
                let mut body = encoding::decode(&file.body, "body").expect("encoded body");
                body[40] ^= 1;
                file.body = encoding::encode(&body);
                encode(&file).expect("file with damaged body")
            },
            <[u8]>::to_vec,
        );
        fs::write(scratch.store(), &damage).expect("primary damaged");

        let before = fs::read(sibling(&scratch.store(), ".previous")).expect("previous file");
        let mut store = if bytes.is_none() {
            let mut store = scratch.open();
            assert!(matches!(store.unlock(PASSWORD), Err(StoreError::Damaged)));
            let previous = store
                .prepare_previous()
                .expect("prepare previous from locked store");
            store.select_previous(previous);
            store
        } else {
            Store::open_previous(&scratch.store(), scratch.seen(), CHEAP)
                .expect("select previous copy")
        };
        assert!(store.using_previous());
        assert!(matches!(
            store.unlock(OTHER),
            Err(StoreError::WrongPassword)
        ));
        assert_eq!(fs::read(scratch.store()).expect("still damaged"), damage);
        assert_eq!(store.preserved_path(), None);

        store.unlock(PASSWORD).expect("authenticated restoration");
        assert_eq!(fs::read(scratch.store()).expect("restored"), before);
        assert_eq!(
            fs::read(store.preserved_path().expect("archive")).expect("damaged bytes"),
            damage
        );
        assert_eq!(store.body().expect("open").hosts[0].name, "nas-garage");
        assert!(!store.using_previous());
    }
}

#[test]
fn selecting_previous_refuses_a_primary_repaired_since_it_was_read() {
    let scratch = Scratch::new("repair-before-selection");
    let mut store = scratch.create();
    store.save(homelab()).expect("previous fixture");
    let healthy = fs::read(scratch.store()).expect("healthy primary");
    drop(store);
    let mut invalid = StoreFile::parse(&healthy).expect("current format");
    let mut body = encoding::decode(&invalid.body, "body").expect("body");
    body[40] ^= 1;
    invalid.body = encoding::encode(&body);
    fs::write(scratch.store(), encode(&invalid).expect("invalid body")).expect("replaced");
    let mut store = scratch.open();
    assert!(matches!(store.unlock(PASSWORD), Err(StoreError::Damaged)));

    fs::write(scratch.store(), &healthy).expect("repaired by another program");
    assert!(matches!(store.prepare_previous(), Err(StoreError::Changed)));
    assert_eq!(
        fs::read(scratch.store()).expect("repaired file kept"),
        healthy
    );
    assert!(!store.using_previous());
    store
        .unlock(PASSWORD)
        .expect("retry confirms the repaired file");
}

#[test]
fn a_restored_copy_keeps_its_history_if_the_new_password_write_fails() {
    let scratch = Scratch::new("restore-password-write");
    let mut store = scratch.create();
    let key = store
        .new_recovery_key(Some(PASSWORD))
        .expect("recovery key");
    store.save(homelab()).expect("previous copy");
    drop(store);
    fs::write(scratch.store(), b"{").expect("primary damaged");
    let blocked = sibling(&scratch.store(), ".previous.new");
    fs::create_dir(&blocked).expect("prevent password commit");
    let mut store =
        Store::open_previous(&scratch.store(), scratch.seen(), CHEAP).expect("previous selected");
    assert!(matches!(
        store.recover(&key, OTHER),
        Err(StoreError::RestoredPasswordFailed)
    ));
    assert!(store.is_locked());
    assert!(!store.using_previous());
    assert_eq!(
        fs::read(store.preserved_path().expect("archive")).expect("damaged bytes"),
        b"{"
    );

    fs::remove_dir(blocked).expect("prevented write cleared");
    store
        .recover(&key, OTHER)
        .expect("recovery retries without resetting history");
    store.lock();
    store.unlock(OTHER).expect("new password saved");
}
