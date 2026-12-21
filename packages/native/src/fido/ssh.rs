//! OpenSSH keys on a security key (#35, `PROTOCOL.u2f`): signing for an `sk-*` key whose handle
//! the store holds, and reading the resident ones back from the device.

use std::sync::atomic::AtomicBool;

use ciborium::Value;
use p256::ecdsa::Signature;
use sha2::{Digest, Sha256};
use ssh_key::encoding::Encode;
use ssh_key::private::{self, KeypairData};
use ssh_key::public;
use ssh_key::{Algorithm, PrivateKey};

use crate::fido::SecurityKeys;
use crate::fido::cbor::at;
use crate::fido::client::{Listed, Request, Signed};
use crate::fido::error::FidoError;
use crate::fido::pin::point;

/// What an OpenSSH key says about its use (`SSH_SK_*`).
const TOUCH: u8 = 0x01;
const VERIFY: u8 = 0x04;
const RESIDENT: u8 = 0x20;

/// The `credProtect` level that hides a credential until the person is verified.
const PROTECTED: i64 = 3;
/// Every OpenSSH application starts with this.
const PREFIX: &str = "ssh:";

/// A resident OpenSSH key found on a device.
pub(crate) struct Resident {
    pub application: String,
    pub user: String,
    pub key: PrivateKey,
}

impl SecurityKeys {
    /// Signs `data` with `key` on the device that holds it, and returns the signature as the agent
    /// protocol carries it. `None` when `key` is not a security key.
    pub(crate) fn sign(
        &self,
        key: &PrivateKey,
        data: &[u8],
        pin: Option<&str>,
        cancel: &AtomicBool,
    ) -> Option<Result<Vec<u8>, FidoError>> {
        let (application, credential, flags) = match key.key_data() {
            KeypairData::SkEd25519(key) => {
                (key.public().application(), key.key_handle(), key.flags())
            }
            KeypairData::SkEcdsaSha2NistP256(key) => {
                (key.public().application(), key.key_handle(), key.flags())
            }
            _ => return None,
        };
        let request = Request {
            rp_id: application,
            credential,
            hash: Sha256::digest(data).into(),
            touch: flags & TOUCH != 0,
            verify: flags & VERIFY != 0,
            pin,
        };
        let signed = self.assert(&request, cancel);
        Some(signed.and_then(|signed| blob(&key.algorithm(), &signed)))
    }

    /// The resident OpenSSH keys of the one connected device.
    pub(crate) fn residents(
        &self,
        pin: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Vec<Resident>, FidoError> {
        let listed = self.list(PREFIX, pin, cancel)?;
        Ok(listed.into_iter().filter_map(resident).collect())
    }
}

/// `string` algorithm, `string` signature, `byte` flags, `uint32` counter.
fn blob(algorithm: &Algorithm, signed: &Signed) -> Result<Vec<u8>, FidoError> {
    let wrong = || FidoError::protocol("its signature cannot be read");
    let signature = if *algorithm == Algorithm::SkEcdsaSha2NistP256 {
        let signature = Signature::from_der(&signed.signature).map_err(|_| wrong())?;
        let (r, s) = signature.split_bytes();
        let mut pair = Vec::new();
        for number in [r, s] {
            // An `mpint`: no leading zeros, and one in front of a high bit, which means negative.
            let start = number.iter().position(|byte| *byte != 0).unwrap_or(0);
            let mut digits = vec![0; usize::from(number[start] >= 0x80)];
            digits.extend_from_slice(&number[start..]);
            digits.encode(&mut pair).map_err(|_| wrong())?;
        }
        pair
    } else {
        signed.signature.clone()
    };
    let mut blob = Vec::new();
    algorithm
        .as_str()
        .encode(&mut blob)
        .and_then(|()| signature.encode(&mut blob))
        .map_err(|_| wrong())?;
    blob.push(signed.flags);
    blob.extend(signed.counter.to_be_bytes());
    Ok(blob)
}

/// The OpenSSH key of a listed credential, or `None` for one OpenSSH cannot use.
fn resident(listed: Listed) -> Option<Resident> {
    let mut flags = TOUCH | RESIDENT;
    if listed.protection == Some(PROTECTED) {
        flags |= VERIFY;
    }
    let key = private_key(&listed.rp_id, &listed.public, listed.credential, flags)?;
    Some(Resident {
        application: listed.rp_id,
        user: listed.user,
        key,
    })
}

/// The handle file's content for a credential with the COSE key `cose`.
pub(super) fn private_key(
    application: &str,
    cose: &Value,
    credential: Vec<u8>,
    flags: u8,
) -> Option<PrivateKey> {
    let algorithm = at(cose, 3)?.as_integer()?;
    if algorithm == (-8).into() {
        let bytes: [u8; 32] = at(cose, -2)?.as_bytes()?.as_slice().try_into().ok()?;
        let public = public::SkEd25519::new(public::Ed25519PublicKey(bytes), application);
        private::SkEd25519::new(public, flags, credential)
            .ok()
            .map(PrivateKey::from)
    } else if algorithm == (-7).into() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let public =
            public::SkEcdsaSha2NistP256::new(point(cose)?.to_sec1_point(false), application);
        private::SkEcdsaSha2NistP256::new(public, flags, credential)
            .ok()
            .map(PrivateKey::from)
    } else {
        None
    }
}
