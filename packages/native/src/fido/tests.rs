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
    assert!(matches!(create(None), Err(FidoError::PinNeeded)));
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
