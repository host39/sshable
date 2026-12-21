//! CTAP2 commands on one security key (CTAP 2.1, section 6), as far as SSHable needs them:
//! what the key can do, user verification, credentials with `hmac-secret`, and its outputs.

use ciborium::Value;
use rsauth::vault::{OsRandom, Random};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::fido::cbor::{at, bytes, decode, descriptor, encode, field, named, numbered};
use crate::fido::channel::Channel;
use crate::fido::error::FidoError;
use crate::fido::pin::{Protocol, Shared};
use crate::fido::{Evaluated, Wanted};

pub(super) const MAKE_CREDENTIAL: u8 = 0x01;
pub(super) const GET_ASSERTION: u8 = 0x02;
pub(super) const GET_INFO: u8 = 0x04;
pub(super) const CLIENT_PIN: u8 = 0x06;

/// Subcommands of [`CLIENT_PIN`].
pub(super) const RETRIES: i64 = 1;
pub(super) const KEY_AGREEMENT: i64 = 2;
pub(super) const TOKEN: i64 = 5;
pub(super) const TOKEN_BY_BIOMETRICS: i64 = 6;
pub(super) const TOKEN_WITH_PERMISSIONS: i64 = 9;

/// What a token may be used for.
pub(super) const PERMIT_CREATE: u8 = 0x01;
pub(super) const PERMIT_ASSERT: u8 = 0x02;

/// Authenticator data flags.
pub(super) const VERIFIED: u8 = 0x04;
pub(super) const ATTESTED: u8 = 0x40;
pub(super) const EXTENDED: u8 = 0x80;
/// The relying party hash, the flags and the counter in front of authenticator data.
pub(super) const HEADER: usize = 37;
const AAGUID: usize = 16;

pub(super) const HMAC_SECRET: &str = "hmac-secret";
/// The credential id length every key accepts when it states no limit of its own.
const CREDENTIAL_LIMIT: usize = 128;
/// CTAP2's bounds of a PIN in UTF-8 bytes. A PIN outside them is wrong without asking the key,
/// which would count it as a try.
const PIN_BYTES: std::ops::RangeInclusive<usize> = 4..=63;

/// Whom a credential is made for.
pub(crate) struct Party<'a> {
    pub rp_id: &'a str,
    pub rp_name: &'a str,
    pub user: &'a [u8],
    pub user_name: &'a str,
    /// COSE algorithm numbers, best first.
    pub algorithms: &'a [i64],
}

struct Info {
    hmac_secret: bool,
    /// Whether a PIN is set; `None` when the key cannot have one.
    pin: Option<bool>,
    /// Whether a fingerprint (or another built-in check) is set up.
    biometrics: bool,
    /// Whether the key hands out tokens with permissions (CTAP 2.1).
    permissions: bool,
    always_verifies: bool,
    protocol: Protocol,
    credential_limit: usize,
}

/// How one request proves that the person was verified.
enum Proof {
    Token {
        protocol: Protocol,
        token: Zeroizing<Vec<u8>>,
    },
    /// The key checks the person itself during the request (CTAP 2.0 fingerprint keys).
    BuiltIn,
}

pub(super) struct Client<'a> {
    channel: Channel<'a>,
    info: Info,
}

/// An assertion's authenticator data, split.
struct Asserted {
    verified: bool,
    extensions: Option<Value>,
}

impl<'a> Client<'a> {
    pub fn new(mut channel: Channel<'a>) -> Result<Self, FidoError> {
        let info = Info::read(&decode(&channel.request(&[GET_INFO])?)?);
        Ok(Self { channel, info })
    }

    /// Whether the key wants the person verified before it answers anything (`alwaysUv`).
    pub fn always_verifies(&self) -> bool {
        self.info.always_verifies
    }

    pub fn create(
        &mut self,
        party: &Party<'_>,
        existing: &[Vec<u8>],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, FidoError> {
        if !self.info.hmac_secret {
            return Err(FidoError::Unsupported);
        }
        if !self.info.always_verifies && self.holds(party.rp_id, existing, None)?.is_some() {
            return Err(FidoError::Registered);
        }
        let proof = self.verify(pin, PERMIT_CREATE, party.rp_id)?;
        let hash = challenge();
        let mut request = vec![
            (1, bytes(&hash)),
            (
                2,
                named(vec![
                    ("id", party.rp_id.into()),
                    ("name", party.rp_name.into()),
                ]),
            ),
            (
                3,
                named(vec![
                    ("id", bytes(party.user)),
                    ("name", party.user_name.into()),
                    ("displayName", party.user_name.into()),
                ]),
            ),
            (
                4,
                Value::Array(
                    party
                        .algorithms
                        .iter()
                        .map(|algorithm| {
                            named(vec![
                                ("alg", (*algorithm).into()),
                                ("type", "public-key".into()),
                            ])
                        })
                        .collect(),
                ),
            ),
        ];
        if self.info.always_verifies && !existing.is_empty() {
            // It could not be asked without a proof, so it checks the list itself.
            request.push((5, self.allowed(existing)));
        }
        request.push((6, named(vec![(HMAC_SECRET, true.into())])));
        proof.sign(&mut request, &hash, (7, 8, 9))?;
        let answer = self.call(MAKE_CREDENTIAL, request)?;
        let data = at(&answer, 2)
            .and_then(Value::as_bytes)
            .ok_or_else(|| FidoError::protocol("the new credential has no data"))?;
        let (credential, extensions) = attested(data, party.rp_id)
            .ok_or_else(|| FidoError::protocol("the new credential cannot be read"))?;
        let secret = extensions
            .as_ref()
            .and_then(|extensions| field(extensions, HMAC_SECRET))
            .and_then(Value::as_bool);
        if secret != Some(true) {
            return Err(FidoError::Unsupported);
        }
        Ok(credential)
    }

    /// The `hmac-secret` output of whichever of `wanted` this key holds, or `None` when it holds
    /// none of them.
    pub fn evaluate(
        &mut self,
        rp_id: &str,
        wanted: &[Wanted],
        pin: Option<&str>,
    ) -> Result<Option<Evaluated>, FidoError> {
        let ids: Vec<Vec<u8>> = wanted.iter().map(|item| item.credential.clone()).collect();
        let mut proof = None;
        if self.info.always_verifies {
            proof = Some(self.verify(pin, PERMIT_ASSERT, rp_id)?);
        }
        // Each credential has a salt of its own and one request carries one salt, so the key is
        // first asked, without a touch, which credential it holds.
        let Some(found) = self.holds(rp_id, &ids, proof.as_ref())? else {
            return Ok(None);
        };
        let Some(item) = wanted.iter().find(|item| item.credential == found) else {
            return Ok(None);
        };
        let proof = match proof {
            Some(proof) => proof,
            None => self.verify(pin, PERMIT_ASSERT, rp_id)?,
        };
        let (shared, public) = self.agree()?;
        let salt = shared.encrypt(&item.salt, &mut OsRandom)?;
        let tag = shared.authenticate(&salt)?;
        let input = numbered(vec![
            (1, public),
            (2, Value::Bytes(salt)),
            (3, Value::Bytes(tag)),
            (4, shared.protocol.number().into()),
        ]);
        let answer = self.assert(rp_id, &found, Some(input), true, Some(&proof))?;
        if !answer.verified {
            return Err(FidoError::protocol("it did not verify the person"));
        }
        let output = answer
            .extensions
            .as_ref()
            .and_then(|extensions| field(extensions, HMAC_SECRET))
            .and_then(Value::as_bytes)
            .ok_or(FidoError::Unsupported)?;
        let output = shared.decrypt(output)?;
        let output: [u8; 32] = output
            .as_slice()
            .try_into()
            .map_err(|_| FidoError::protocol("its secret has a wrong length"))?;
        Ok(Some((found, Zeroizing::new(output))))
    }

    /// Which of `ids` the key holds, asked without a touch.
    fn holds(
        &mut self,
        rp_id: &str,
        ids: &[Vec<u8>],
        proof: Option<&Proof>,
    ) -> Result<Option<Vec<u8>>, FidoError> {
        for id in ids {
            if id.len() > self.info.credential_limit {
                continue;
            }
            match self.assert(rp_id, id, None, false, proof) {
                Ok(_) => return Ok(Some(id.clone())),
                // Keys answer a foreign credential id with either of these.
                Err(FidoError::Unknown | FidoError::Protocol(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn assert(
        &mut self,
        rp_id: &str,
        credential: &[u8],
        secret: Option<Value>,
        touch: bool,
        proof: Option<&Proof>,
    ) -> Result<Asserted, FidoError> {
        let hash = challenge();
        let mut request = vec![
            (1, rp_id.into()),
            (2, bytes(&hash)),
            (3, Value::Array(vec![descriptor(credential)])),
        ];
        if let Some(secret) = secret {
            request.push((4, named(vec![(HMAC_SECRET, secret)])));
        }
        if !touch {
            request.push((5, named(vec![("up", false.into())])));
        }
        if let Some(proof) = proof {
            proof.sign(&mut request, &hash, (5, 6, 7))?;
        }
        let answer = self.call(GET_ASSERTION, request)?;
        // The answer may leave the credential out when only one was allowed.
        if let Some(answered) = at(&answer, 1).and_then(|answered| field(answered, "id"))
            && answered.as_bytes().map(Vec::as_slice) != Some(credential)
        {
            return Err(FidoError::protocol("it answered for another credential"));
        }
        at(&answer, 2)
            .and_then(Value::as_bytes)
            .and_then(|data| asserted(data, rp_id))
            .ok_or_else(|| FidoError::protocol("its assertion cannot be read"))
    }

    /// Verifies the person for one request on `rp_id`: by fingerprint while no PIN is given, by
    /// PIN otherwise.
    fn verify(
        &mut self,
        pin: Option<&str>,
        permission: u8,
        rp_id: &str,
    ) -> Result<Proof, FidoError> {
        let info = &self.info;
        let Some(pin) = pin else {
            if !info.biometrics {
                return Err(match info.pin {
                    Some(true) => FidoError::PinNeeded,
                    _ => FidoError::NoPin,
                });
            }
            if !info.permissions {
                return Ok(Proof::BuiltIn);
            }
            let (shared, public) = self.agree()?;
            return self.token(
                &shared,
                vec![
                    (1, shared.protocol.number().into()),
                    (2, TOKEN_BY_BIOMETRICS.into()),
                    (3, public),
                    (9, permission.into()),
                    (10, rp_id.into()),
                ],
            );
        };
        if info.pin != Some(true) {
            return Err(FidoError::NoPin);
        }
        if !PIN_BYTES.contains(&pin.len()) {
            return Err(FidoError::WrongPin(None));
        }
        let permissions = info.permissions;
        let (shared, public) = self.agree()?;
        let hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(pin.as_bytes())));
        let mut request = vec![
            (1, shared.protocol.number().into()),
            (
                2,
                if permissions {
                    TOKEN_WITH_PERMISSIONS
                } else {
                    TOKEN
                }
                .into(),
            ),
            (3, public),
            (6, Value::Bytes(shared.encrypt(&hash[..16], &mut OsRandom)?)),
        ];
        if permissions {
            request.push((9, permission.into()));
            request.push((10, rp_id.into()));
        }
        match self.token(&shared, request) {
            Err(FidoError::WrongPin(_)) => Err(FidoError::WrongPin(self.retries())),
            token => token,
        }
    }

    fn token(&mut self, shared: &Shared, request: Vec<(i64, Value)>) -> Result<Proof, FidoError> {
        let answer = self.call(CLIENT_PIN, request)?;
        let token = at(&answer, 2)
            .and_then(Value::as_bytes)
            .ok_or_else(|| FidoError::protocol("it gave no token"))?;
        Ok(Proof::Token {
            protocol: shared.protocol,
            token: shared.decrypt(token)?,
        })
    }

    /// The PIN tries left, when the key says.
    fn retries(&mut self) -> Option<u8> {
        let answer = self
            .call(
                CLIENT_PIN,
                vec![(1, self.info.protocol.number().into()), (2, RETRIES.into())],
            )
            .ok()?;
        u8::try_from(at(&answer, 3)?.as_integer()?).ok()
    }

    fn agree(&mut self) -> Result<(Shared, Value), FidoError> {
        let protocol = self.info.protocol;
        let answer = self.call(
            CLIENT_PIN,
            vec![(1, protocol.number().into()), (2, KEY_AGREEMENT.into())],
        )?;
        let peer = at(&answer, 1).ok_or_else(|| FidoError::protocol("it gave no public key"))?;
        Shared::agree(protocol, peer, &mut OsRandom)
    }

    /// The credentials of `ids` short enough for this key, as descriptors.
    fn allowed(&self, ids: &[Vec<u8>]) -> Value {
        Value::Array(
            ids.iter()
                .filter(|id| id.len() <= self.info.credential_limit)
                .map(|id| descriptor(id))
                .collect(),
        )
    }

    fn call(&mut self, command: u8, request: Vec<(i64, Value)>) -> Result<Value, FidoError> {
        let mut message = vec![command];
        message.extend(encode(&numbered(request))?);
        let answer = self.channel.request(&message)?;
        if answer.is_empty() {
            return Ok(Value::Map(Vec::new()));
        }
        decode(&answer)
    }
}

impl Info {
    fn read(info: &Value) -> Self {
        let options = at(info, 4);
        let option = |name| {
            options
                .and_then(|options| field(options, name))
                .and_then(Value::as_bool)
        };
        let two = at(info, 6)
            .and_then(Value::as_array)
            .is_some_and(|protocols| protocols.contains(&2.into()));
        Self {
            hmac_secret: at(info, 2)
                .and_then(Value::as_array)
                .is_some_and(|extensions| extensions.contains(&HMAC_SECRET.into())),
            pin: option("clientPin"),
            biometrics: option("uv") == Some(true),
            permissions: option("pinUvAuthToken") == Some(true),
            always_verifies: option("alwaysUv") == Some(true),
            protocol: if two { Protocol::Two } else { Protocol::One },
            credential_limit: at(info, 8)
                .and_then(Value::as_integer)
                .and_then(|limit| usize::try_from(limit).ok())
                .unwrap_or(CREDENTIAL_LIMIT),
        }
    }
}

impl Proof {
    /// Adds the proof over `hash` to a request, at the option, parameter and protocol keys that
    /// command uses.
    fn sign(
        &self,
        request: &mut Vec<(i64, Value)>,
        hash: &[u8],
        (options, parameter, number): (i64, i64, i64),
    ) -> Result<(), FidoError> {
        match self {
            Self::BuiltIn => request.push((options, named(vec![("uv", true.into())]))),
            Self::Token { protocol, token } => {
                request.push((parameter, Value::Bytes(protocol.authenticate(token, hash)?)));
                request.push((number, protocol.number().into()));
            }
        }
        Ok(())
    }
}

/// A random client data hash: no one checks the signatures of the store's credentials.
fn challenge() -> [u8; 32] {
    let mut hash = [0u8; 32];
    OsRandom.fill(&mut hash);
    hash
}

/// The flags of authenticator data and what follows its header, when it is `rp_id`'s.
fn header<'d>(data: &'d [u8], rp_id: &str) -> Option<(u8, &'d [u8])> {
    let (header, rest) = data.split_at_checked(HEADER)?;
    (header[..32] == *Sha256::digest(rp_id.as_bytes())).then_some((header[32], rest))
}

fn asserted(data: &[u8], rp_id: &str) -> Option<Asserted> {
    let (flags, rest) = header(data, rp_id)?;
    let extensions = if flags & EXTENDED != 0 {
        Some(decode(rest).ok()?)
    } else {
        None
    };
    Some(Asserted {
        verified: flags & VERIFIED != 0,
        extensions,
    })
}

/// The id of a new credential and the extensions after its public key.
fn attested(data: &[u8], rp_id: &str) -> Option<(Vec<u8>, Option<Value>)> {
    let (flags, rest) = header(data, rp_id)?;
    if flags & ATTESTED == 0 {
        return None;
    }
    let (length, rest) = rest.get(AAGUID..)?.split_first_chunk::<2>()?;
    let (credential, mut rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    // Reads the public key off the front, which leaves the extensions.
    ciborium::from_reader::<Value, _>(&mut rest).ok()?;
    let extensions = if flags & EXTENDED != 0 {
        Some(decode(rest).ok()?)
    } else {
        None
    };
    Some((credential.to_vec(), extensions))
}
