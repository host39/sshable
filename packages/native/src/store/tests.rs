use super::*;

use std::os::unix::fs::PermissionsExt;

const PASSWORD: &str = "correct horse battery staple";
const OTHER: &str = "tr0ub4dor and three more words";

/// The cheapest cost RSAuth accepts, so tests stay fast.
const CHEAP: Cost = Cost::fixed(19 * 1024, 1);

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
            name: "nas-garage".to_owned(),
            address: "198.51.100.23".to_owned(),
            user: "alice-ops".to_owned(),
        }],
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
        for secret in ["nas-garage", "198.51.100.23", "alice-ops", PASSWORD, OTHER] {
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
fn an_older_copy_is_refused_until_forgotten() {
    let scratch = Scratch::new("rollback");
    let mut store = scratch.create();
    store.save(homelab()).expect("saved");
    let older = fs::read(scratch.store()).expect("older");
    store.save(Body::default()).expect("saved again");
    drop(store);
    fs::write(scratch.store(), older).expect("rolled back");

    let mut store = scratch.open();
    assert!(matches!(store.unlock(PASSWORD), Err(StoreError::Rollback)));
    store.forget_seen().expect("forgotten");
    store.unlock(PASSWORD).expect("open anyway");
    assert_eq!(store.body().expect("open"), &homelab());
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
        scratch.seen().forget(&changed.store).expect("reset");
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
