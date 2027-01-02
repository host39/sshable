use super::*;

use std::sync::Arc;

const PIN: &str = "2468";
const RP: &str = "example.localhost";

fn party() -> Party<'static> {
    Party {
        rp_id: RP,
        rp_name: "Example",
        user: b"user",
        user_name: "user",
        algorithms: &[-7, -8],
    }
}

fn connected(keys: &[&SoftwareKey]) -> (SecurityKeys, SoftwareKeys) {
    let plugged = SoftwareKeys::default();
    for key in keys {
        plugged.plug(key);
    }
    (SecurityKeys::new(Box::new(plugged.clone())), plugged)
}

fn wanted(credential: &[u8], salt: u8) -> Wanted {
    Wanted {
        credential: credential.to_vec(),
        salt: [salt; 32],
    }
}

#[test]
fn creates_and_evaluates_on_every_kind_of_key() {
    let go = AtomicBool::new(false);
    for key in [
        SoftwareKey::new(Some(PIN)),
        SoftwareKey::new(Some(PIN)).older(),
        SoftwareKey::new(Some(PIN)).strict(),
    ] {
        let (keys, _) = connected(&[&key]);
        let id = keys.create(&party(), &[], Some(PIN), &go).expect("created");
        let evaluate = |salt| {
            let wanted = [wanted(b"another key's credential", 9), wanted(&id, salt)];
            keys.evaluate(RP, &wanted, Some(PIN), &go)
        };
        let (found, first) = evaluate(1).expect("evaluated");
        assert_eq!(found, id);
        assert_eq!(evaluate(1).expect("again").1, first);
        assert_ne!(evaluate(2).expect("other salt").1, first);
        assert_eq!(
            key.touches(),
            4,
            "looking for the credential takes no touch"
        );
        assert!(matches!(
            keys.create(&party(), &[id], Some(PIN), &go),
            Err(FidoError::Registered)
        ));
    }
}

#[test]
fn asks_for_the_pin_and_counts_wrong_ones() {
    let go = AtomicBool::new(false);
    let key = SoftwareKey::new(Some(PIN));
    let (keys, _) = connected(&[&key]);
    let create = |pin| keys.create(&party(), &[], pin, &go);
    assert!(matches!(create(None), Err(FidoError::PinOn(_))));
    assert!(matches!(create(Some("12")), Err(FidoError::WrongPin(None))));
    assert_eq!(key.retries(), 8, "a PIN no key can have costs no try");
    assert!(matches!(
        create(Some("1111")),
        Err(FidoError::WrongPin(Some(7)))
    ));
    assert!(matches!(
        create(Some("1111")),
        Err(FidoError::WrongPin(Some(6)))
    ));
    assert!(matches!(create(Some("1111")), Err(FidoError::Replug)));
    assert_eq!(key.touches(), 0);

    let bare = SoftwareKey::new(None);
    let (keys, _) = connected(&[&bare]);
    assert!(matches!(
        keys.create(&party(), &[], None, &go),
        Err(FidoError::NoPin)
    ));
}

#[test]
fn picks_the_key_that_holds_the_credential() {
    let go = AtomicBool::new(false);
    let (one, two) = (SoftwareKey::new(Some("1357")), SoftwareKey::new(Some(PIN)));
    let (keys, plugged) = connected(&[]);
    assert!(matches!(
        keys.create(&party(), &[], Some(PIN), &go),
        Err(FidoError::Missing)
    ));
    plugged.plug(&two);
    let id = keys.create(&party(), &[], Some(PIN), &go).expect("created");
    plugged.unplug_all();
    plugged.plug(&one);
    assert!(matches!(
        keys.evaluate(RP, &[wanted(&id, 1)], Some(PIN), &go),
        Err(FidoError::Unknown)
    ));
    plugged.plug(&two);
    keys.evaluate(RP, &[wanted(&id, 1)], Some(PIN), &go)
        .expect("found on the second key");
    assert_eq!(one.retries(), 8, "the other key never saw the PIN");
    assert!(matches!(
        keys.create(&party(), &[], Some(PIN), &go),
        Err(FidoError::Several)
    ));
}

#[test]
fn never_tries_a_pin_on_one_of_several_strict_keys() {
    let go = AtomicBool::new(false);
    let other = SoftwareKey::new(Some("1357")).strict();
    let mine = SoftwareKey::new(Some(PIN)).strict();
    let plain = SoftwareKey::new(Some(PIN));
    let (keys, plugged) = connected(&[&mine]);
    let id = keys.create(&party(), &[], Some(PIN), &go).expect("created");
    let ssh = mine.ssh_key("ssh:", true, false, 1).expect("key");
    plugged.unplug_all();
    for key in [&other, &mine, &plain] {
        plugged.plug(key);
    }
    assert!(matches!(
        keys.evaluate(RP, &[wanted(&id, 1)], Some(PIN), &go),
        Err(FidoError::Several)
    ));
    assert!(matches!(
        keys.sign(&ssh, b"session", Some(PIN), &go),
        Some(Err(FidoError::Several))
    ));
    assert_eq!((other.retries(), mine.retries()), (8, 8));

    let easy = plain.ssh_key("ssh:", true, false, 2).expect("key");
    keys.sign(&easy, b"session", None, &go)
        .expect("a device's")
        .expect("a key that says what it holds still signs");
}

#[test]
fn a_cancelled_request_stops_waiting_for_the_touch() {
    let key = SoftwareKey::new(Some(PIN));
    key.attend(false);
    let (keys, _) = connected(&[&key]);
    let cancel = Arc::new(AtomicBool::new(false));
    let stopping = Arc::clone(&cancel);
    let stopper = std::thread::spawn(move || {
        std::thread::sleep(3 * POLL);
        stopping.store(true, Ordering::Release);
    });
    assert!(matches!(
        keys.create(&party(), &[], Some(PIN), &cancel),
        Err(FidoError::Cancelled)
    ));
    stopper.join().expect("stopper");
    assert_eq!(key.touches(), 0);

    // The key is free for the next request.
    key.attend(true);
    keys.create(&party(), &[], Some(PIN), &AtomicBool::new(false))
        .expect("created");
}

/// Checks `signed` as `sshd` does: over the application's hash, the flags, the counter and the
/// message's hash.
fn verified_flags(key: &ssh_key::PrivateKey, signed: &[u8]) -> u8 {
    use signature::Verifier;
    let signature = ssh_key::Signature::try_from(signed).expect("signature");
    key.public_key()
        .key_data()
        .verify(b"session", &signature)
        .expect("sshd accepts it");
    signed[signed.len() - 5]
}

#[test]
fn signs_for_openssh_keys_of_both_kinds() {
    let go = AtomicBool::new(false);
    let device = SoftwareKey::new(Some(PIN));
    let (keys, _) = connected(&[&SoftwareKey::new(Some(PIN)), &device]);
    for (seed, ed25519) in [(1, true), (2, false)] {
        let key = device.ssh_key("ssh:", ed25519, false, seed).expect("key");
        for _ in 0..8 {
            let signed = keys.sign(&key, b"session", None, &go).expect("a device's");
            assert_eq!(verified_flags(&key, &signed.expect("signed")), 0x01);
        }
    }
    let other = SoftwareKey::new(None).ssh_key("ssh:", true, false, 3);
    let missing = keys.sign(&other.expect("key"), b"session", None, &go);
    assert!(matches!(missing, Some(Err(FidoError::Unknown))));
}

#[test]
fn a_hidden_key_signs_after_the_pin() {
    let go = AtomicBool::new(false);
    let device = SoftwareKey::new(Some(PIN));
    let (keys, plugged) = connected(&[&device]);
    let key = device.ssh_key("ssh:work", true, true, 1).expect("key");
    let sign = |pin| keys.sign(&key, b"session", pin, &go).expect("a device's");
    assert!(matches!(sign(None), Err(FidoError::PinOn(_))));
    assert!(matches!(sign(Some("1111")), Err(FidoError::WrongPin(_))));
    assert_eq!(
        verified_flags(&key, &sign(Some(PIN)).expect("signed")),
        0x05
    );
    // The PIN is never tried on a key that may be another one.
    plugged.plug(&SoftwareKey::new(Some("9999")));
    assert!(matches!(sign(Some(PIN)), Err(FidoError::Several)));
}

#[test]
fn an_automatic_ssh_pin_prompt_cannot_move_to_a_replacement_device() {
    let go = AtomicBool::new(false);
    let device = SoftwareKey::new(Some(PIN));
    let (keys, plugged) = connected(&[&device]);
    let keys = Arc::new(keys);
    let key = device.ssh_key("ssh:work", true, true, 1).expect("key");
    let error = keys
        .sign(&key, b"session", None, &go)
        .expect("security key")
        .expect_err("automatic PIN prompt");
    let selected = keys
        .for_choice(Some(error.pin_device().expect("prompt has a device")))
        .expect("original handle");

    plugged.unplug_all();
    let replacement = SoftwareKey::new(Some("1357"));
    plugged.plug(&replacement);
    assert!(matches!(
        selected.sign(&key, b"session", Some(PIN), &go),
        Some(Err(FidoError::SelectionLost))
    ));
    assert_eq!(replacement.retries(), 8);
}

#[test]
fn lists_the_ssh_keys_of_a_device() {
    let go = AtomicBool::new(false);
    let device = SoftwareKey::new(Some(PIN));
    let (keys, _) = connected(&[&device]);
    assert!(keys.residents(Some(PIN), &go).expect("none").is_empty());
    let expected = [
        device.ssh_key("ssh:", true, false, 1).expect("key"),
        device.ssh_key("ssh:", false, false, 2).expect("key"),
        device.ssh_key("ssh:work", true, true, 3).expect("key"),
    ];
    device.ssh_key("example.localhost", true, false, 4);
    assert!(matches!(
        keys.residents(None, &go),
        Err(FidoError::PinOn(_))
    ));
    let found = keys.residents(Some(PIN), &go).expect("listed");
    let found: Vec<_> = found.into_iter().map(|found| found.key).collect();
    assert_eq!(found, expected);
    let old = SoftwareKey::new(Some(PIN)).older();
    let (keys, _) = connected(&[&old]);
    assert!(matches!(
        keys.residents(Some(PIN), &go),
        Err(FidoError::Unlisted)
    ));
}
