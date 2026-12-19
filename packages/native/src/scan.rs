//! Test Connection's first step (#16, ADR-001): collect a host's keys with the system
//! `ssh-keyscan` so the person can compare the fingerprints and pin the ones they accept.

use std::process::{Command, Stdio};

use crate::store::{StoreError, address, fingerprint, normalize};

/// How long `ssh-keyscan` waits for a host, in seconds.
const TIMEOUT: &str = "5";

/// A host key the server offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey {
    /// `<algorithm> <base64>`, ready for [`crate::HostInput::host_keys`].
    pub key: String,
    /// The SHA-256 fingerprint, as `ssh` prints it.
    pub fingerprint: String,
}

/// Asks the host at `address`, `port` for its keys. Nothing is trusted or stored here.
pub fn scan(address_text: &str, port: u16) -> Result<Vec<HostKey>, StoreError> {
    let host = address(address_text)?;
    let output = Command::new("ssh-keyscan")
        .args(["-T", TIMEOUT, "-p", &port.to_string(), "--", &host])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    let keys = parse(&String::from_utf8_lossy(&output.stdout));
    if keys.is_empty() {
        return Err(StoreError::Invalid(
            "The host did not answer with an SSH host key.",
        ));
    }
    Ok(keys)
}

/// Reads `ssh-keyscan` lines (`<host> <algorithm> <base64>`), skipping comments and repeats.
fn parse(output: &str) -> Vec<HostKey> {
    let mut keys: Vec<HostKey> = Vec::new();
    for line in output.lines().filter(|line| !line.starts_with('#')) {
        let Some((_, key)) = line.trim().split_once(' ') else {
            continue;
        };
        let (Some(key), Some(fingerprint)) = (normalize(key), fingerprint(key)) else {
            continue;
        };
        if !keys.iter().any(|known| known.key == key) {
            keys.push(HostKey { key, fingerprint });
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_keyscan_lines() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICY97hskNLsrWumY0W4NZjWIgUMCqgsBSYDzZO413CPG";
        let output =
            format!("# nas:22 SSH-2.0-OpenSSH_9.6\n[nas]:2222 {key}\n[nas]:2222 {key}\nnoise\n");
        let keys = parse(&output);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, key);
        assert!(keys[0].fingerprint.starts_with("SHA256:"));
    }

    #[test]
    fn refuses_an_address_that_looks_like_an_option() {
        assert!(matches!(
            scan("-oProxyCommand=true", 22),
            Err(StoreError::Invalid(_))
        ));
    }

    /// `SSHABLE_TEST_HOST=user@host:port cargo test -p sshable-native -- --ignored`.
    #[test]
    #[ignore = "needs an SSH server (SSHABLE_TEST_HOST)"]
    fn scans_a_real_host() {
        let spec = std::env::var("SSHABLE_TEST_HOST").expect("SSHABLE_TEST_HOST=user@host:port");
        let (_, rest) = spec.split_once('@').expect("user@host:port");
        let (host, port) = rest.rsplit_once(':').expect("host:port");
        let keys = scan(host, port.parse().expect("port")).expect("scanned");
        assert!(!keys.is_empty());
    }
}
