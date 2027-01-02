//! Hosts in the store body (#16): what SSHable needs to sign in to one machine, how the form's
//! input is checked, and the list view that never carries a secret. Every credential is optional,
//! since servers ask for different factors (`docs/hosts.md`).

use std::fmt;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use ssh_key::{HashAlg, PublicKey};
use zeroize::{Zeroize, Zeroizing};

use crate::store::body::Body;
use crate::store::error::StoreError;

/// The longest name of a host, key or quick secret, in characters.
const NAME_LENGTH: usize = 64;
/// The longest DNS name.
const ADDRESS_LENGTH: usize = 253;
const USER_LENGTH: usize = 255;
/// RFC 4226 asks for at least 128 bits; 80 bits is the shortest secret services hand out.
const TOTP_MIN_BYTES: usize = 10;

/// A host as stored. Private: never logged, and only [`HostSummary`] leaves the store for lists.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Host {
    /// Random, stable across edits; logs and sockets name a host by it.
    pub id: String,
    pub name: String,
    /// A DNS name or an IP address, without the port.
    pub address: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub totp: Option<Totp>,
    /// The id of the stored key ([`crate::Key`]) this host signs in with.
    pub key: Option<String>,
    /// The id of a FIDO2 security key (`sk-*`) the server asks for on top of the other
    /// credentials, as with `AuthenticationMethods publickey,publickey`.
    pub security_key: Option<String>,
    /// Quick secrets (#26): extra named secrets copied while the host is connected.
    pub secrets: Vec<QuickSecret>,
    /// The pinned host keys, OpenSSH public keys without a comment (trust on first use, ADR-001).
    pub host_keys: Vec<String>,
}

/// A TOTP secret and its parameters (RFC 6238), as pasted or read from an `otpauth://` URI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Totp {
    /// Base32 without padding, upper case.
    pub secret: String,
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    /// Seconds per code.
    pub period: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuickSecret {
    pub id: String,
    pub name: String,
    pub value: String,
}

/// What an edit does to one secret field. On add, [`Change::Keep`] is the same as
/// [`Change::Clear`]. Secrets are never shown back, so the form sends `Keep` for untouched ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Change<T> {
    #[default]
    Keep,
    Clear,
    Set(T),
}

/// The host form (#16, #19).
#[derive(Clone, Default)]
pub struct HostInput {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub password: Change<Zeroizing<String>>,
    /// A base32 secret or an `otpauth://totp/` URI.
    pub totp: Change<Zeroizing<String>>,
    pub key: Option<String>,
    pub security_key: Option<String>,
    /// The host's quick secrets after the edit; one left out is removed.
    pub secrets: Vec<SecretInput>,
    /// The accepted host keys as OpenSSH public keys, usually from [`crate::scan`].
    pub host_keys: Vec<String>,
}

/// A quick secret in the form: `id` names an existing one, and `value` `None` keeps its value.
#[derive(Clone, Default)]
pub struct SecretInput {
    pub id: Option<String>,
    pub name: String,
    pub value: Option<Zeroizing<String>>,
}

/// A host for the list window: no password, TOTP secret or quick secret value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSummary {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub password: bool,
    pub totp: bool,
    pub key: Option<String>,
    pub security_key: Option<String>,
    /// Quick secrets by id and name.
    pub secrets: Vec<(String, String)>,
    /// SHA-256 fingerprints of the pinned host keys, as `ssh` prints them.
    pub host_keys: Vec<String>,
}

impl fmt::Debug for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Host")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for HostInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("HostInput").finish_non_exhaustive()
    }
}

impl Host {
    pub fn summary(&self) -> HostSummary {
        HostSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            address: self.address.clone(),
            port: self.port,
            user: self.user.clone(),
            password: self.password.is_some(),
            totp: self.totp.is_some(),
            key: self.key.clone(),
            security_key: self.security_key.clone(),
            secrets: self
                .secrets
                .iter()
                .map(|secret| (secret.id.clone(), secret.name.clone()))
                .collect(),
            host_keys: self
                .host_keys
                .iter()
                .filter_map(|key| fingerprint(key))
                .collect(),
        }
    }
}

impl Body {
    pub fn hosts(&self) -> Vec<HostSummary> {
        self.hosts.iter().map(Host::summary).collect()
    }

    pub fn host(&self, id: &str) -> Result<&Host, StoreError> {
        self.hosts
            .iter()
            .find(|host| host.id == id)
            .ok_or(StoreError::NotFound)
    }

    /// Adds a host under `id`. `ids` names its new quick secrets, in order.
    pub(crate) fn add_host(
        &mut self,
        id: String,
        input: &HostInput,
        ids: &mut dyn FnMut() -> String,
    ) -> Result<(), StoreError> {
        let host = self.build(id, None, input, ids)?;
        self.hosts.push(host);
        Ok(())
    }

    /// Replaces every field of host `id`, keeping the secrets the input keeps.
    pub(crate) fn edit_host(
        &mut self,
        id: &str,
        input: &HostInput,
        ids: &mut dyn FnMut() -> String,
    ) -> Result<(), StoreError> {
        let index = self.index(id)?;
        let host = self.build(id.to_owned(), Some(&self.hosts[index]), input, ids)?;
        self.hosts[index] = host;
        Ok(())
    }

    /// The host `input` would save as, without saving it, so Test Connection can sign in before
    /// the form is saved. `id` names the host being edited, whose kept secrets come along.
    pub fn draft(&self, id: Option<&str>, input: &HostInput) -> Result<Host, StoreError> {
        let old = id.map(|id| self.host(id)).transpose()?;
        let id = id.map_or_else(String::new, str::to_owned);
        self.build(id, old, input, &mut String::new)
    }

    pub(crate) fn remove_host(&mut self, id: &str) -> Result<(), StoreError> {
        let index = self.index(id)?;
        self.hosts.remove(index).zeroize();
        Ok(())
    }

    fn index(&self, id: &str) -> Result<usize, StoreError> {
        self.hosts
            .iter()
            .position(|host| host.id == id)
            .ok_or(StoreError::NotFound)
    }

    fn build(
        &self,
        id: String,
        old: Option<&Host>,
        input: &HostInput,
        ids: &mut dyn FnMut() -> String,
    ) -> Result<Host, StoreError> {
        let name = name(&input.name, "The host needs a name.")?;
        if self
            .hosts
            .iter()
            .any(|host| host.id != id && host.name == name)
        {
            return Err(StoreError::Invalid("Another host already has this name."));
        }
        if input.port == 0 {
            return Err(StoreError::Invalid("The port must be between 1 and 65535."));
        }
        if let Some(key) = &input.key
            && !self.keys.iter().any(|stored| &stored.id == key)
        {
            return Err(StoreError::NotFound);
        }
        if let Some(second) = &input.security_key {
            let stored = self
                .keys
                .iter()
                .find(|stored| &stored.id == second)
                .ok_or(StoreError::NotFound)?;
            if !stored.is_security_key() {
                return Err(StoreError::Invalid("The passkey must be a security key."));
            }
            if input.key.as_ref() == Some(second) {
                return Err(StoreError::Invalid(
                    "The passkey must differ from the host's key.",
                ));
            }
        }
        let password = match &input.password {
            Change::Keep => old.and_then(|host| host.password.clone()),
            Change::Clear => None,
            Change::Set(password) if password.is_empty() => {
                return Err(StoreError::Invalid("The password is empty."));
            }
            Change::Set(password) => Some(password.to_string()),
        };
        let totp = match &input.totp {
            Change::Keep => old.and_then(|host| host.totp.clone()),
            Change::Clear => None,
            Change::Set(text) => Some(Totp::parse(text)?),
        };
        Ok(Host {
            id,
            name,
            address: address(&input.address)?,
            port: input.port,
            user: user(&input.user)?,
            password,
            totp,
            key: input.key.clone(),
            security_key: input.security_key.clone(),
            secrets: secrets(old, &input.secrets, ids)?,
            host_keys: host_keys(&input.host_keys)?,
        })
    }
}

impl Totp {
    /// Reads a base32 secret (spaces, dashes and padding allowed, any case) with the usual
    /// parameters (SHA-1, 6 digits, 30 seconds), or an `otpauth://totp/` URI with its own.
    pub fn parse(text: &str) -> Result<Self, StoreError> {
        let text = text.trim();
        let Some(uri) = strip_prefix(text, "otpauth://") else {
            return Ok(Self {
                secret: base32(text)?,
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period: 30,
            });
        };
        let Some(uri) = strip_prefix(uri, "totp/") else {
            return Err(StoreError::Invalid(
                "Only time-based codes (otpauth://totp/) are supported.",
            ));
        };
        let query = uri.split_once('?').map_or("", |(_, query)| query);
        let mut totp = Self {
            secret: String::new(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        };
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key.to_ascii_lowercase().as_str() {
                "secret" => totp.secret = base32(value)?,
                "algorithm" => {
                    totp.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        _ => {
                            return Err(StoreError::Invalid(
                                "The TOTP algorithm must be SHA1, SHA256 or SHA512.",
                            ));
                        }
                    }
                }
                "digits" => {
                    totp.digits = value
                        .parse()
                        .ok()
                        .filter(|digits| (6..=8).contains(digits))
                        .ok_or(StoreError::Invalid("TOTP codes must have 6 to 8 digits."))?;
                }
                "period" => {
                    totp.period = value
                        .parse()
                        .ok()
                        .filter(|period| (1..=300).contains(period))
                        .ok_or(StoreError::Invalid(
                            "The TOTP period must be 1 to 300 seconds.",
                        ))?;
                }
                // The label, issuer and image are for authenticator apps.
                _ => {}
            }
        }
        if totp.secret.is_empty() {
            return Err(StoreError::Invalid("The otpauth URI has no secret."));
        }
        Ok(totp)
    }
}

impl Totp {
    /// The code for `now`, in seconds since the Unix epoch (RFC 6238, dynamic truncation of
    /// RFC 4226), zero-padded to [`Totp::digits`].
    pub fn code(&self, now: u64) -> Zeroizing<String> {
        let key = Zeroizing::new(
            BASE32_NOPAD
                .decode(self.secret.as_bytes())
                .unwrap_or_default(),
        );
        let counter = (now / u64::from(self.period.max(1))).to_be_bytes();
        let digest = Zeroizing::new(match self.algorithm {
            TotpAlgorithm::Sha1 => mac::<Hmac<Sha1>>(&key, &counter),
            TotpAlgorithm::Sha256 => mac::<Hmac<Sha256>>(&key, &counter),
            TotpAlgorithm::Sha512 => mac::<Hmac<Sha512>>(&key, &counter),
        });
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let value = u32::from_be_bytes([
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        let code = value % 10u32.pow(u32::from(self.digits));
        Zeroizing::new(format!("{code:0width$}", width = usize::from(self.digits)))
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// `text` without `prefix`, matched without regard to case.
fn strip_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// The secret as upper case base32 without padding, checked to decode to at least 80 bits.
fn base32(text: &str) -> Result<String, StoreError> {
    let secret: String = text
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '='))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let secret = Zeroizing::new(secret);
    let bytes = Zeroizing::new(
        BASE32_NOPAD
            .decode(secret.as_bytes())
            .map_err(|_| StoreError::Invalid("The TOTP secret is not valid base32."))?,
    );
    if bytes.len() < TOTP_MIN_BYTES {
        return Err(StoreError::Invalid("The TOTP secret is too short."));
    }
    Ok(secret.to_string())
}

/// A trimmed, non-empty name of at most [`NAME_LENGTH`] characters without control characters.
pub(crate) fn name(text: &str, empty: &'static str) -> Result<String, StoreError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(StoreError::Invalid(empty));
    }
    if text.chars().count() > NAME_LENGTH || text.chars().any(char::is_control) {
        return Err(StoreError::Invalid(
            "Names have at most 64 characters and no control characters.",
        ));
    }
    Ok(text.to_owned())
}

/// A DNS name, an IPv4 address or an IPv6 address without brackets. The address becomes an
/// argument of `ssh` and `ssh-keyscan`, so it never starts with `-`.
pub(crate) fn address(text: &str) -> Result<String, StoreError> {
    let text = text.trim();
    let valid = !text.is_empty()
        && text.len() <= ADDRESS_LENGTH
        && !text.starts_with('-')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    if !valid {
        return Err(StoreError::Invalid(
            "The address must be a host name or an IP address, without the port.",
        ));
    }
    Ok(text.to_owned())
}

fn user(text: &str) -> Result<String, StoreError> {
    let text = text.trim();
    let valid = !text.is_empty()
        && text.len() <= USER_LENGTH
        && !text.starts_with('-')
        && !text.chars().any(|c| c.is_whitespace() || c.is_control());
    if !valid {
        return Err(StoreError::Invalid(
            "The user must not be empty, start with - or contain spaces.",
        ));
    }
    Ok(text.to_owned())
}

fn secrets(
    old: Option<&Host>,
    input: &[SecretInput],
    ids: &mut dyn FnMut() -> String,
) -> Result<Vec<QuickSecret>, StoreError> {
    let mut secrets: Vec<QuickSecret> = Vec::with_capacity(input.len());
    for secret in input {
        let name = name(&secret.name, "Each quick secret needs a name.")?;
        if secrets.iter().any(|other| other.name == name) {
            return Err(StoreError::Invalid(
                "Two quick secrets of this host have the same name.",
            ));
        }
        let value = match (&secret.id, &secret.value) {
            (_, Some(value)) if value.is_empty() => {
                return Err(StoreError::Invalid("A quick secret is empty."));
            }
            (_, Some(value)) => value.to_string(),
            (Some(id), None) => old
                .and_then(|host| host.secrets.iter().find(|stored| &stored.id == id))
                .ok_or(StoreError::NotFound)?
                .value
                .clone(),
            (None, None) => return Err(StoreError::Invalid("A quick secret is empty.")),
        };
        let id = match &secret.id {
            Some(id) if old.is_some_and(|host| host.secrets.iter().any(|s| &s.id == id)) => {
                id.clone()
            }
            Some(_) => return Err(StoreError::NotFound),
            None => ids(),
        };
        secrets.push(QuickSecret { id, name, value });
    }
    Ok(secrets)
}

/// Each key as `<algorithm> <base64>`, once.
fn host_keys(input: &[String]) -> Result<Vec<String>, StoreError> {
    let mut keys: Vec<String> = Vec::with_capacity(input.len());
    for key in input {
        let key = normalize(key).ok_or(StoreError::Invalid(
            "A host key is not an OpenSSH public key.",
        ))?;
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// An OpenSSH public key as `<algorithm> <base64>`, its comment dropped.
pub(crate) fn normalize(key: &str) -> Option<String> {
    let mut key = PublicKey::from_openssh(key.trim()).ok()?;
    key.set_comment("");
    key.to_openssh().ok()
}

/// The SHA-256 fingerprint of an OpenSSH public key, as `ssh` prints it.
pub fn fingerprint(key: &str) -> Option<String> {
    let key = PublicKey::from_openssh(key.trim()).ok()?;
    Some(key.fingerprint(HashAlg::Sha256).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238's SHA-1 test secret, "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn reads_a_plain_base32_secret() {
        let totp = Totp::parse(" gezd gnbv-gy3t qojq gezd gnbv gy3t qojq== ").expect("parsed");
        assert_eq!(totp.secret, RFC_SECRET);
        assert_eq!(
            (totp.algorithm, totp.digits, totp.period),
            (TotpAlgorithm::Sha1, 6, 30)
        );
    }

    #[test]
    fn reads_an_otpauth_uri_with_its_parameters() {
        let uri = format!(
            "OTPAUTH://totp/Lab:alice?secret={RFC_SECRET}&issuer=Lab&algorithm=sha256&digits=8&period=60"
        );
        let totp = Totp::parse(&uri).expect("parsed");
        assert_eq!(totp.secret, RFC_SECRET);
        assert_eq!(
            (totp.algorithm, totp.digits, totp.period),
            (TotpAlgorithm::Sha256, 8, 60)
        );
    }

    #[test]
    fn refuses_bad_totp_input() {
        for text in [
            "not base32 !",
            "GEZDGNBV",
            &format!("otpauth://hotp/Lab?secret={RFC_SECRET}"),
            "otpauth://totp/Lab?issuer=Lab",
            &format!("otpauth://totp/Lab?secret={RFC_SECRET}&digits=4"),
            &format!("otpauth://totp/Lab?secret={RFC_SECRET}&algorithm=MD5"),
            &format!("otpauth://totp/Lab?secret={RFC_SECRET}&period=0"),
        ] {
            assert!(
                matches!(Totp::parse(text), Err(StoreError::Invalid(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn addresses_and_users_never_become_options() {
        for good in ["nas.lan", "192.0.2.10", "2001:db8::1", "pi_4"] {
            assert_eq!(address(good).expect("valid"), good);
        }
        for bad in ["", "-oProxyCommand=x", "nas lan", "nas:22/x", "user@nas"] {
            assert!(address(bad).is_err(), "{bad}");
        }
        assert_eq!(user(" admin@corp ").expect("valid"), "admin@corp");
        for bad in ["", "-l", "al ice"] {
            assert!(user(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn host_keys_lose_their_comment_and_repeats() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICY97hskNLsrWumY0W4NZjWIgUMCqgsBSYDzZO413CPG";
        let keys = host_keys(&[format!("{key} root@nas"), key.to_owned()]).expect("valid");
        assert_eq!(keys, [key]);
        assert_eq!(
            fingerprint(key).expect("fingerprint"),
            "SHA256:uqYX672kPzEKRD/Qynu7TLdnCUlNd1eJyjOI26benEQ"
        );
        assert!(host_keys(&["ssh-ed25519 nope".to_owned()]).is_err());
    }
}
