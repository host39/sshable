//! A private SSH agent for one sign-in (ADR-001): it holds the host's decrypted key, signs on the
//! person's security keys, and
//! answers only the master SSHable started, on a socket in the runtime folder. The passphrase
//! never reaches `ssh`, and no decrypted key touches the disk.
//!
//! It speaks the three messages a client needs (`draft-miller-ssh-agent`): list identities, sign,
//! and failure for everything else. It runs one connection at a time on its own thread.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use signature::Signer;
use ssh_key::encoding::{Decode, Decoder, Encode};
use ssh_key::private::KeypairData;
use ssh_key::{HashAlg, PrivateKey, Signature};
use zeroize::Zeroizing;

use crate::connect::ask::Device;
use crate::connect::peer::Peer;

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
/// Sign request flags for RSA keys: `rsa-sha2-256` and `rsa-sha2-512`.
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
/// OpenSSH's own agent refuses longer messages.
const MESSAGE_LIMIT: usize = 256 * 1024;

/// What signs for one key.
pub(crate) enum Signing {
    /// The decrypted private key.
    Held(Box<PrivateKey>),
    /// A security key, which the person touches (#35).
    Device(Device),
}

pub(crate) struct Agent {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    /// The connection being served, so stopping can end it.
    current: Arc<Mutex<Option<UnixStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl Agent {
    /// Serves `keys`, in the order `ssh` offers them, at `path` to the process whose id `owner` holds once the master starts.
    pub fn start(path: PathBuf, keys: Vec<Signing>, owner: Arc<AtomicU32>) -> io::Result<Self> {
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let stop = Arc::new(AtomicBool::new(false));
        let current = Arc::new(Mutex::new(None));
        let (stopping, serving) = (Arc::clone(&stop), Arc::clone(&current));
        let thread = std::thread::Builder::new()
            .name("sshable-agent".to_owned())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stopping.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    if !owned(&stream, owner.load(Ordering::Acquire)) {
                        tracing::warn!("native.agent.peer.refused");
                        continue;
                    }
                    if let Ok(clone) = stream.try_clone() {
                        *serving.lock().unwrap_or_else(PoisonError::into_inner) = Some(clone);
                    }
                    // Stopped before it could see this connection, so nothing else would end it.
                    if stopping.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(error) = serve(stream, &keys, &stopping) {
                        tracing::warn!(error = %error, "native.agent.connection.failed");
                    }
                    serving
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take();
                }
            })?;
        Ok(Self {
            path,
            stop,
            current,
            thread: Some(thread),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Agent {
    /// Ends the open connection, stops the thread (which drops and wipes the key) and removes
    /// the socket.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(stream) = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        drop(UnixStream::connect(&self.path));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

/// Whether the peer is the user's own process `owner`.
fn owned(stream: &UnixStream, owner: u32) -> bool {
    Peer::of(stream).is_ok_and(|peer| peer.mine() && peer.process == owner)
}

fn serve(mut stream: UnixStream, keys: &[Signing], stop: &Arc<AtomicBool>) -> io::Result<()> {
    loop {
        let mut length = [0u8; 4];
        match stream.read_exact(&mut length) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > MESSAGE_LIMIT {
            return Err(io::Error::other("agent message length out of range"));
        }
        let mut message = Zeroizing::new(vec![0u8; length]);
        stream.read_exact(&mut message)?;
        let reply = respond(keys, &message, stop).unwrap_or_else(|| vec![FAILURE]);
        let length = u32::try_from(reply.len()).map_err(io::Error::other)?;
        stream.write_all(&length.to_be_bytes())?;
        stream.write_all(&reply)?;
    }
}

/// The reply to one message, or `None` for a failure.
fn respond(keys: &[Signing], message: &[u8], stop: &Arc<AtomicBool>) -> Option<Vec<u8>> {
    let (&kind, body) = message.split_first()?;
    let mut body = Decoder::from_bytes(body).ok()?;
    let blob = |key: &Signing| {
        match key {
            Signing::Held(key) => key.public_key(),
            Signing::Device(device) => device.key.public_key(),
        }
        .to_bytes()
        .ok()
    };
    let mut reply = Vec::new();
    match kind {
        REQUEST_IDENTITIES => {
            reply.push(IDENTITIES_ANSWER);
            u32::try_from(keys.len()).ok()?.encode(&mut reply).ok()?;
            for key in keys {
                blob(key)?.encode(&mut reply).ok()?;
                "".encode(&mut reply).ok()?;
            }
        }
        SIGN_REQUEST => {
            let requested = Vec::<u8>::decode(&mut body).ok()?;
            let data = Vec::<u8>::decode(&mut body).ok()?;
            let flags = u32::decode(&mut body).ok()?;
            let key = keys
                .iter()
                .find(|key| blob(key).as_ref() == Some(&requested))?;
            let signature = match key {
                Signing::Held(key) => sign(key, &data, flags)?.encode_vec().ok()?,
                Signing::Device(device) => device.sign(&data, stop)?,
            };
            reply.push(SIGN_RESPONSE);
            signature.encode(&mut reply).ok()?;
        }
        _ => return None,
    }
    Some(reply)
}

/// Signs `data`. RSA keys sign with the SHA-2 hash the flags ask for; plain `ssh-rsa` (SHA-1) is
/// refused, as OpenSSH 8.8 and newer do.
fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Option<Signature> {
    match key.key_data() {
        KeypairData::Rsa(pair) => {
            let hash = if flags & RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if flags & RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                return None;
            };
            (pair, Some(hash)).try_sign(data).ok()
        }
        _ => key.try_sign(data).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use ssh_key::PublicKey;
    use ssh_key::private::Ed25519Keypair;

    fn key() -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]))
    }

    fn held(key: &PrivateKey) -> [Signing; 1] {
        [Signing::Held(Box::new(key.clone()))]
    }

    #[test]
    fn lists_its_keys() {
        let key = key();
        let reply = respond(&held(&key), &[REQUEST_IDENTITIES], &Arc::default()).expect("answer");
        let mut body = Decoder::from_bytes(&reply[1..]).expect("decoder");
        assert_eq!(reply[0], IDENTITIES_ANSWER);
        assert_eq!(u32::decode(&mut body).expect("count"), 1);
        let blob = Vec::<u8>::decode(&mut body).expect("blob");
        assert_eq!(
            PublicKey::from_bytes(&blob).expect("public key"),
            *key.public_key()
        );
    }

    #[test]
    fn signs_for_its_key_only() {
        let key = key();
        let blob = key.public_key().to_bytes().expect("blob");
        let mut request = vec![SIGN_REQUEST];
        blob.encode(&mut request).expect("blob");
        b"session data"
            .as_slice()
            .encode(&mut request)
            .expect("data");
        0u32.encode(&mut request).expect("flags");
        let reply = respond(&held(&key), &request, &Arc::default()).expect("signed");
        assert_eq!(reply[0], SIGN_RESPONSE);
        let mut body = Decoder::from_bytes(&reply[1..]).expect("decoder");
        let encoded = Vec::<u8>::decode(&mut body).expect("signature");
        let signature = Signature::decode(&mut Decoder::from_bytes(&encoded).expect("decoder"))
            .expect("decoded");
        signature::Verifier::verify(key.public_key(), b"session data", &signature).expect("valid");

        let other = PrivateKey::from(Ed25519Keypair::from_seed(&[8u8; 32]));
        let mut foreign = vec![SIGN_REQUEST];
        other
            .public_key()
            .to_bytes()
            .expect("blob")
            .encode(&mut foreign)
            .expect("blob");
        b"x".as_slice().encode(&mut foreign).expect("data");
        0u32.encode(&mut foreign).expect("flags");
        assert!(respond(&held(&key), &foreign, &Arc::default()).is_none());
    }

    #[test]
    fn fails_other_messages() {
        assert!(respond(&held(&key()), &[27], &Arc::default()).is_none());
        assert!(respond(&held(&key()), &[], &Arc::default()).is_none());
    }
}
