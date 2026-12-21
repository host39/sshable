//! A security key in software for tests: CTAPHID and the CTAP 2.1 commands SSHable sends, with a
//! PIN, its retry counter and `hmac-secret`. libfido2's Python sibling (python-fido2) accepts it as
//! a key (docs/security-keys.md), which keeps it honest. It protects nothing: never use it outside
//! tests.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ciborium::Value;
use hmac::{Hmac, KeyInit, Mac};
use p256::SecretKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rsauth::vault::{OsRandom, Random};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::fido::cbor::{at, bytes, decode, descriptor, encode, field, named, numbered};
use crate::fido::channel::{
    BROADCAST, CANCEL, CAPABILITY_CBOR, CBOR, ERROR, FIRST, INIT, KEEPALIVE, NEXT, START,
};
use crate::fido::client::{
    ATTESTED, CLIENT_PIN, EXTENDED, GET_ASSERTION, GET_INFO, HMAC_SECRET, KEY_AGREEMENT,
    MAKE_CREDENTIAL, PERMIT_ASSERT, PERMIT_CREATE, RETRIES, TOKEN, TOKEN_WITH_PERMISSIONS,
    VERIFIED,
};
use crate::fido::error::FidoError;
use crate::fido::pin::{Protocol, Shared, cose, secret_key};
use crate::fido::{Finder, REPORT, Reports};

const PRESENT: u8 = 0x01;
const PIN_RETRIES: u8 = 8;
/// Wrong PINs in a row before the key wants to be plugged in again.
const PIN_STREAK: u8 = 3;

/// One software key. Clones are the same key, so a test can keep one and plug the other in.
#[derive(Clone)]
pub struct SoftwareKey(Arc<Mutex<Inner>>);

struct Inner {
    pin: Option<String>,
    protocols: Vec<i64>,
    /// CTAP 2.1 tokens with permissions; without them the key is a CTAP 2.0 one.
    permissions: bool,
    always_verifies: bool,
    /// Whether someone touches the key when it asks.
    attended: bool,
    touches: u32,
    retries: u8,
    streak: u8,
    agreement: SecretKey,
    token: Option<Token>,
    credentials: Vec<Credential>,
    counter: u32,
}

struct Token {
    secret: Vec<u8>,
    /// `None` for tokens without permissions, which allow everything.
    permissions: Option<u8>,
    rp_id: Option<String>,
}

struct Credential {
    id: Vec<u8>,
    rp_id: String,
    key: SigningKey,
    /// The `hmac-secret` seeds without and with user verification.
    seeds: [[u8; 32]; 2],
}

/// The keys plugged in, shared with the test that plugs them.
#[derive(Clone, Default)]
pub struct SoftwareKeys(Arc<Mutex<Vec<SoftwareKey>>>);

impl SoftwareKeys {
    pub fn plug(&self, key: &SoftwareKey) {
        self.keys().push(key.clone());
    }

    pub fn unplug_all(&self) {
        self.keys().clear();
    }

    fn keys(&self) -> MutexGuard<'_, Vec<SoftwareKey>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Finder for SoftwareKeys {
    fn find(&self) -> Result<Vec<Box<dyn Reports>>, FidoError> {
        Ok(self
            .keys()
            .iter()
            .map(|key| Box::new(key.connect()) as Box<dyn Reports>)
            .collect())
    }
}

impl SoftwareKey {
    /// A CTAP 2.1 key with `pin` set.
    pub fn new(pin: Option<&str>) -> Self {
        Self(Arc::new(Mutex::new(Inner {
            pin: pin.map(str::to_owned),
            protocols: vec![2, 1],
            permissions: true,
            always_verifies: false,
            attended: true,
            touches: 0,
            retries: PIN_RETRIES,
            streak: 0,
            agreement: secret_key(&mut OsRandom),
            token: None,
            credentials: Vec::new(),
            counter: 0,
        })))
    }

    /// Makes it a CTAP 2.0 key: PIN protocol one and tokens without permissions.
    #[must_use]
    pub fn older(self) -> Self {
        {
            let mut inner = self.inner();
            inner.protocols = vec![1];
            inner.permissions = false;
        }
        self
    }

    /// Makes it verify the person for every request (`alwaysUv`).
    #[must_use]
    pub fn strict(self) -> Self {
        self.inner().always_verifies = true;
        self
    }

    /// Whether someone is there to touch the key.
    pub fn attend(&self, attended: bool) {
        self.inner().attended = attended;
    }

    pub fn touches(&self) -> u32 {
        self.inner().touches
    }

    pub fn retries(&self) -> u8 {
        self.inner().retries
    }

    /// The key's side of a connection.
    pub fn connect(&self) -> impl Reports + use<> {
        Connection {
            key: self.clone(),
            incoming: Vec::new(),
            expected: 0,
            channel: [0; 4],
            outgoing: VecDeque::new(),
            waiting: false,
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Connection {
    key: SoftwareKey,
    incoming: Vec<u8>,
    expected: usize,
    channel: [u8; 4],
    outgoing: VecDeque<[u8; REPORT]>,
    /// The key blinks and no one touches it.
    waiting: bool,
}

impl Reports for Connection {
    fn send(&mut self, report: &[u8; REPORT]) -> io::Result<()> {
        self.channel.copy_from_slice(&report[..4]);
        if report[4] & START == 0 {
            let part = (self.expected - self.incoming.len()).min(NEXT);
            self.incoming.extend_from_slice(&report[5..5 + part]);
        } else {
            self.expected = usize::from(u16::from_be_bytes([report[5], report[6]]));
            self.incoming = report[7..7 + self.expected.min(FIRST)].to_vec();
            match report[4] {
                INIT => {
                    let mut answer = report[7..15].to_vec();
                    answer.extend([1, 2, 3, 4, 2, 1, 0, 0, CAPABILITY_CBOR]);
                    self.channel = BROADCAST;
                    self.reply(INIT, &answer);
                    return Ok(());
                }
                CANCEL => {
                    if self.waiting {
                        self.waiting = false;
                        self.reply(CBOR, &[0x2d]);
                    }
                    return Ok(());
                }
                CBOR => {}
                _ => {
                    self.reply(ERROR, &[1]);
                    return Ok(());
                }
            }
        }
        if self.incoming.len() == self.expected {
            let request = std::mem::take(&mut self.incoming);
            let answer = self.key.inner().answer(&request);
            // As a real key: it says that it works or waits before it answers.
            self.reply(KEEPALIVE, &[2]);
            match answer {
                Ok(answer) => {
                    let mut message = vec![0];
                    message.extend(encode(&answer).map_err(io::Error::other)?);
                    self.reply(CBOR, &message);
                }
                Err(Refusal::Untouched) => self.waiting = true,
                Err(Refusal::Status(status)) => self.reply(CBOR, &[status]),
            }
        }
        Ok(())
    }

    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT]>> {
        if self.outgoing.is_empty() {
            std::thread::sleep(timeout);
        }
        Ok(self.outgoing.pop_front())
    }
}

impl Connection {
    fn reply(&mut self, command: u8, payload: &[u8]) {
        let (first, rest) = payload.split_at(payload.len().min(FIRST));
        let mut report = [0u8; REPORT];
        report[..4].copy_from_slice(&self.channel);
        report[4] = command;
        report[5..7].copy_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
        report[7..7 + first.len()].copy_from_slice(first);
        self.outgoing.push_back(report);
        for (sequence, chunk) in (0u8..).zip(rest.chunks(NEXT)) {
            let mut report = [0u8; REPORT];
            report[..4].copy_from_slice(&self.channel);
            report[4] = sequence;
            report[5..5 + chunk.len()].copy_from_slice(chunk);
            self.outgoing.push_back(report);
        }
    }
}

enum Refusal {
    Status(u8),
    /// The key waits for a touch that does not come.
    Untouched,
}

const INVALID: Refusal = Refusal::Status(0x12);

impl From<FidoError> for Refusal {
    fn from(_: FidoError) -> Self {
        INVALID
    }
}

impl Inner {
    fn answer(&mut self, request: &[u8]) -> Result<Value, Refusal> {
        let (&command, body) = request.split_first().ok_or(INVALID)?;
        if command == GET_INFO {
            return Ok(self.info());
        }
        let request = decode(body)?;
        match command {
            CLIENT_PIN => self.client_pin(&request),
            MAKE_CREDENTIAL => self.create(&request),
            GET_ASSERTION => self.assert(&request),
            _ => Err(Refusal::Status(0x01)),
        }
    }

    fn info(&self) -> Value {
        let mut options = vec![
            ("rk", true.into()),
            ("up", true.into()),
            ("clientPin", self.pin.is_some().into()),
        ];
        if self.permissions {
            options.push(("alwaysUv", self.always_verifies.into()));
            options.push(("pinUvAuthToken", true.into()));
        }
        let version = if self.permissions {
            "FIDO_2_1"
        } else {
            "FIDO_2_0"
        };
        numbered(vec![
            (1, Value::Array(vec![version.into()])),
            (2, Value::Array(vec![HMAC_SECRET.into()])),
            (3, bytes(&[0; 16])),
            (4, named(options)),
            (5, 1200.into()),
            (
                6,
                Value::Array(
                    self.protocols
                        .iter()
                        .map(|number| (*number).into())
                        .collect(),
                ),
            ),
            (8, 64.into()),
        ])
    }

    fn protocol(&self, request: &Value, key: i64) -> Result<Protocol, Refusal> {
        let number = at(request, key).ok_or(INVALID)?;
        match self
            .protocols
            .iter()
            .find(|known| *number == (**known).into())
        {
            Some(1) => Ok(Protocol::One),
            Some(_) => Ok(Protocol::Two),
            None => Err(INVALID),
        }
    }

    fn client_pin(&mut self, request: &Value) -> Result<Value, Refusal> {
        let subcommand = at(request, 2)
            .and_then(Value::as_integer)
            .and_then(|number| i64::try_from(number).ok())
            .ok_or(INVALID)?;
        match subcommand {
            RETRIES => Ok(numbered(vec![(3, self.retries.into())])),
            KEY_AGREEMENT => Ok(numbered(vec![(1, cose(&self.agreement.public_key()))])),
            TOKEN | TOKEN_WITH_PERMISSIONS => {
                let protocol = self.protocol(request, 1)?;
                let shared =
                    Shared::derive(protocol, &self.agreement, at(request, 3).ok_or(INVALID)?)?;
                let given =
                    shared.decrypt(at(request, 6).and_then(Value::as_bytes).ok_or(INVALID)?)?;
                self.check_pin(&given)?;
                let mut secret = vec![0u8; 32];
                OsRandom.fill(&mut secret);
                let encrypted = shared.encrypt(&secret, &mut OsRandom)?;
                let scoped = subcommand == TOKEN_WITH_PERMISSIONS;
                self.token = Some(Token {
                    secret,
                    permissions: if scoped {
                        let permissions = at(request, 9).and_then(Value::as_integer);
                        Some(
                            permissions
                                .and_then(|permissions| u8::try_from(permissions).ok())
                                .ok_or(INVALID)?,
                        )
                    } else {
                        None
                    },
                    rp_id: at(request, 10).and_then(Value::as_text).map(str::to_owned),
                });
                Ok(numbered(vec![(2, Value::Bytes(encrypted))]))
            }
            _ => Err(Refusal::Status(0x3e)),
        }
    }

    fn check_pin(&mut self, given: &[u8]) -> Result<(), Refusal> {
        let pin = self.pin.as_ref().ok_or(Refusal::Status(0x35))?;
        if self.retries == 0 {
            return Err(Refusal::Status(0x32));
        }
        if self.streak >= PIN_STREAK {
            return Err(Refusal::Status(0x34));
        }
        self.retries -= 1;
        if given != &Sha256::digest(pin.as_bytes())[..16] {
            self.streak += 1;
            self.agreement = secret_key(&mut OsRandom);
            return Err(Refusal::Status(match (self.retries, self.streak) {
                (0, _) => 0x32,
                (_, PIN_STREAK) => 0x34,
                _ => 0x31,
            }));
        }
        self.retries = PIN_RETRIES;
        self.streak = 0;
        Ok(())
    }

    /// Whether the request carries a valid token for `permission` on `rp_id`.
    fn verified(
        &self,
        request: &Value,
        (hash, parameter, number): (i64, i64, i64),
        permission: u8,
        rp_id: &str,
    ) -> Result<bool, Refusal> {
        const BAD_PROOF: Refusal = Refusal::Status(0x33);
        let Some(given) = at(request, parameter) else {
            return if self.always_verifies {
                Err(Refusal::Status(0x36))
            } else {
                Ok(false)
            };
        };
        let protocol = self.protocol(request, number)?;
        let token = self.token.as_ref().ok_or(BAD_PROOF)?;
        let hash = at(request, hash).and_then(Value::as_bytes).ok_or(INVALID)?;
        let permitted = token
            .permissions
            .is_none_or(|permissions| permissions & permission != 0)
            && token.rp_id.as_deref().is_none_or(|bound| bound == rp_id);
        if permitted && given.as_bytes() == Some(&protocol.authenticate(&token.secret, hash)?) {
            Ok(true)
        } else {
            Err(BAD_PROOF)
        }
    }

    /// A touch ends the token, as CTAP 2.1 asks.
    fn touch(&mut self) -> Result<(), Refusal> {
        if !self.attended {
            return Err(Refusal::Untouched);
        }
        self.touches += 1;
        if self.permissions {
            self.token = None;
        }
        Ok(())
    }

    fn create(&mut self, request: &Value) -> Result<Value, Refusal> {
        let rp_id = at(request, 2)
            .and_then(|party| field(party, "id"))
            .and_then(Value::as_text)
            .ok_or(INVALID)?
            .to_owned();
        let verified = self.verified(request, (1, 8, 9), PERMIT_CREATE, &rp_id)?;
        if !verified && self.pin.is_some() {
            return Err(Refusal::Status(0x36));
        }
        let hash = at(request, 1).and_then(Value::as_bytes).ok_or(INVALID)?;
        let excluded = at(request, 5).and_then(Value::as_array);
        if excluded.is_some_and(|excluded| self.held(&rp_id, excluded).is_some()) {
            return Err(Refusal::Status(0x19));
        }
        let algorithms = at(request, 4).and_then(Value::as_array).ok_or(INVALID)?;
        if !algorithms
            .iter()
            .any(|algorithm| field(algorithm, "alg") == Some(&(-7).into()))
        {
            return Err(Refusal::Status(0x26));
        }
        self.touch()?;
        let secret = secret_key(&mut OsRandom);
        let mut id = vec![0u8; 48];
        let mut seeds = [[0u8; 32]; 2];
        OsRandom.fill(&mut id);
        seeds.iter_mut().for_each(|seed| OsRandom.fill(seed));

        let wants_secret = at(request, 6)
            .and_then(|extensions| field(extensions, HMAC_SECRET))
            .is_some();
        let mut public = cose(&secret.public_key());
        if let Value::Map(entries) = &mut public {
            entries[1].1 = (-7).into();
        }
        let mut attested = vec![0u8; 16];
        attested.extend(u16::try_from(id.len()).unwrap_or(0).to_be_bytes());
        attested.extend_from_slice(&id);
        attested.extend(encode(&public)?);
        let extensions = wants_secret.then(|| named(vec![(HMAC_SECRET, true.into())]));
        let data = self.data(
            &rp_id,
            PRESENT,
            verified,
            Some(&attested),
            extensions.as_ref(),
        )?;
        let key = SigningKey::from(secret);
        let signature: Signature = key.sign(&[data.as_slice(), hash].concat());
        self.credentials.push(Credential {
            id,
            rp_id,
            key,
            seeds,
        });
        Ok(numbered(vec![
            (1, "packed".into()),
            (2, Value::Bytes(data)),
            (
                3,
                named(vec![
                    ("alg", (-7).into()),
                    ("sig", bytes(signature.to_der().as_bytes())),
                ]),
            ),
        ]))
    }

    fn assert(&mut self, request: &Value) -> Result<Value, Refusal> {
        let rp_id = at(request, 1)
            .and_then(Value::as_text)
            .ok_or(INVALID)?
            .to_owned();
        let verified = self.verified(request, (2, 6, 7), PERMIT_ASSERT, &rp_id)?;
        let hash = at(request, 2).and_then(Value::as_bytes).ok_or(INVALID)?;
        let allowed = at(request, 3).and_then(Value::as_array).ok_or(INVALID)?;
        let index = self.held(&rp_id, allowed).ok_or(Refusal::Status(0x2e))?;
        let up = at(request, 5).and_then(|options| field(options, "up"));
        let present = up != Some(&false.into());
        let secret = at(request, 4).and_then(|extensions| field(extensions, HMAC_SECRET));
        let mut extensions = None;
        if present {
            self.touch()?;
            if let Some(input) = secret {
                let seed = self.credentials[index].seeds[usize::from(verified)];
                extensions = Some(self.secret(input, &seed)?);
            }
        }
        self.counter += 1;
        let flags = if present { PRESENT } else { 0 };
        let data = self.data(&rp_id, flags, verified, None, extensions.as_ref())?;
        let credential = &self.credentials[index];
        let signature: Signature = credential.key.sign(&[data.as_slice(), hash].concat());
        Ok(numbered(vec![
            (1, descriptor(&credential.id)),
            (2, Value::Bytes(data)),
            (3, bytes(signature.to_der().as_bytes())),
        ]))
    }

    /// The `hmac-secret` output: HMAC-SHA256 of the decrypted salt under the credential's seed.
    fn secret(&self, input: &Value, seed: &[u8; 32]) -> Result<Value, Refusal> {
        let protocol = if at(input, 4).is_some() {
            self.protocol(input, 4)?
        } else {
            Protocol::One
        };
        let shared = Shared::derive(protocol, &self.agreement, at(input, 1).ok_or(INVALID)?)?;
        let salt = at(input, 2).and_then(Value::as_bytes).ok_or(INVALID)?;
        if at(input, 3).and_then(Value::as_bytes) != Some(&shared.authenticate(salt)?) {
            return Err(Refusal::Status(0x33));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(seed).map_err(|_| INVALID)?;
        mac.update(&shared.decrypt(salt)?);
        let output = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        Ok(named(vec![(
            HMAC_SECRET,
            Value::Bytes(shared.encrypt(&*output, &mut OsRandom)?),
        )]))
    }

    fn held(&self, rp_id: &str, allowed: &[Value]) -> Option<usize> {
        self.credentials.iter().position(|credential| {
            credential.rp_id == rp_id
                && allowed
                    .iter()
                    .any(|item| field(item, "id").and_then(Value::as_bytes) == Some(&credential.id))
        })
    }

    fn data(
        &self,
        rp_id: &str,
        mut flags: u8,
        verified: bool,
        attested: Option<&[u8]>,
        extensions: Option<&Value>,
    ) -> Result<Vec<u8>, Refusal> {
        if verified {
            flags |= VERIFIED;
        }
        if attested.is_some() {
            flags |= ATTESTED;
        }
        if extensions.is_some() {
            flags |= EXTENDED;
        }
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend(self.counter.to_be_bytes());
        data.extend_from_slice(attested.unwrap_or_default());
        if let Some(extensions) = extensions {
            data.extend(encode(extensions)?);
        }
        Ok(data)
    }
}
