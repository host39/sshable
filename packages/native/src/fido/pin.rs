//! The PIN/UV auth protocols one and two (CTAP 2.1, sections 6.5.6 and 6.5.7): a key agreement
//! with the security key, under which the PIN goes in and the token and `hmac-secret` outputs
//! come out. All primitives are RustCrypto's.

use aes::Aes256;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use ciborium::Value;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use rsauth::vault::Random;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::fido::cbor::{at, bytes, numbered};
use crate::fido::error::FidoError;

const BLOCK: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    One,
    Two,
}

impl Protocol {
    pub fn number(self) -> i64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// The MAC a request carries to prove it knows `key`.
    pub fn authenticate(self, key: &[u8], message: &[u8]) -> Result<Vec<u8>, FidoError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(key)
            .map_err(|_| FidoError::protocol("its token has a wrong length"))?;
        mac.update(message);
        let mut tag = mac.finalize().into_bytes().to_vec();
        if self == Self::One {
            tag.truncate(BLOCK);
        }
        Ok(tag)
    }
}

/// The secret shared with one key for one ceremony, wiped when dropped.
pub(super) struct Shared {
    pub protocol: Protocol,
    mac: Zeroizing<[u8; 32]>,
    cipher: Zeroizing<[u8; 32]>,
}

impl Shared {
    /// Agrees on a secret with the holder of `peer`, a COSE key. Returns it with the COSE key of
    /// this side.
    pub fn agree(
        protocol: Protocol,
        peer: &Value,
        source: &mut dyn Random,
    ) -> Result<(Self, Value), FidoError> {
        let own = secret_key(source);
        let public = cose(&own.public_key());
        Ok((Self::derive(protocol, &own, peer)?, public))
    }

    pub(super) fn derive(
        protocol: Protocol,
        own: &SecretKey,
        peer: &Value,
    ) -> Result<Self, FidoError> {
        let peer = point(peer).ok_or_else(|| FidoError::protocol("its public key is not valid"))?;
        let shared = p256::ecdh::diffie_hellman(own.to_nonzero_scalar(), peer.as_affine());
        let shared = shared.raw_secret_bytes();
        let mut mac = Zeroizing::new([0u8; 32]);
        let mut cipher = Zeroizing::new([0u8; 32]);
        match protocol {
            Protocol::One => {
                mac.copy_from_slice(&Sha256::digest(shared));
                *cipher = *mac;
            }
            Protocol::Two => {
                let hkdf = Hkdf::<Sha256>::new(Some(&[0u8; 32]), shared);
                hkdf.expand(b"CTAP2 HMAC key", &mut *mac)
                    .and_then(|()| hkdf.expand(b"CTAP2 AES key", &mut *cipher))
                    .map_err(|_| FidoError::protocol("no key can be derived"))?;
            }
        }
        Ok(Self {
            protocol,
            mac,
            cipher,
        })
    }

    pub fn authenticate(&self, message: &[u8]) -> Result<Vec<u8>, FidoError> {
        self.protocol.authenticate(&*self.mac, message)
    }

    /// AES-256-CBC without padding: `plain` is a multiple of 16 bytes. Protocol one uses a zero
    /// IV, as the standard says; protocol two a random one in front of the text.
    pub fn encrypt(&self, plain: &[u8], source: &mut dyn Random) -> Result<Vec<u8>, FidoError> {
        let mut iv = [0u8; BLOCK];
        let mut encrypted = Vec::new();
        if self.protocol == Protocol::Two {
            source.fill(&mut iv);
            encrypted.extend_from_slice(&iv);
        }
        let start = encrypted.len();
        encrypted.resize(start + plain.len(), 0);
        cbc::Encryptor::<Aes256>::new((&*self.cipher).into(), &iv.into())
            .encrypt_padded_b2b::<NoPadding>(plain, &mut encrypted[start..])
            .map_err(|_| FidoError::protocol("the request cannot be encrypted"))?;
        Ok(encrypted)
    }

    pub fn decrypt(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, FidoError> {
        let wrong = || FidoError::protocol("its answer cannot be decrypted");
        let (iv, encrypted) = match self.protocol {
            Protocol::One => ([0u8; BLOCK], encrypted),
            Protocol::Two => {
                let (iv, encrypted) = encrypted.split_first_chunk().ok_or_else(wrong)?;
                (*iv, encrypted)
            }
        };
        let mut plain = Zeroizing::new(vec![0u8; encrypted.len()]);
        cbc::Decryptor::<Aes256>::new((&*self.cipher).into(), &iv.into())
            .decrypt_padded_b2b::<NoPadding>(encrypted, &mut plain)
            .map_err(|_| wrong())?;
        Ok(plain)
    }
}

/// A random P-256 key: random bytes outside the curve's order (about one in 2^32) are redrawn.
pub(super) fn secret_key(source: &mut dyn Random) -> SecretKey {
    loop {
        let mut seed = Zeroizing::new([0u8; 32]);
        source.fill(&mut *seed);
        if let Ok(key) = SecretKey::from_slice(&*seed) {
            return key;
        }
    }
}

/// The COSE key of a key agreement: P-256 with the algorithm CTAP2 names for it (-25).
pub(super) fn cose(key: &PublicKey) -> Value {
    let point = key.to_sec1_point(false);
    let coordinates = &point.as_bytes()[1..];
    numbered(vec![
        (1, 2.into()),
        (3, (-25).into()),
        (-1, 1.into()),
        (-2, bytes(&coordinates[..32])),
        (-3, bytes(&coordinates[32..])),
    ])
}

/// The point of a P-256 COSE key, checked to be on the curve.
pub(super) fn point(key: &Value) -> Option<PublicKey> {
    let (x, y) = (at(key, -2)?.as_bytes()?, at(key, -3)?.as_bytes()?);
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    PublicKey::from_sec1_bytes(&[&[4], x.as_slice(), y].concat()).ok()
}
