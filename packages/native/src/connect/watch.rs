//! Signs that a live connection may be dead before its keep-alives notice (#18): the machine woke
//! from sleep, or the network changed (another interface, a new address, a VPN's routes).
//! `ServerAliveInterval` finds a dead link within about 45 seconds anyway; these let SSHable check
//! at once.

use std::collections::hash_map::DefaultHasher;
#[cfg(target_os = "linux")]
use std::fs;
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant, SystemTime};

/// How far the wall clock may run ahead of the monotonic clock between two looks before SSHable
/// counts it as a sleep.
const JUMP: Duration = Duration::from_secs(5);

pub(crate) struct Watch {
    start: Instant,
    wall: SystemTime,
    /// How far the wall clock ran ahead of the monotonic clock at the last look.
    gap: Duration,
    network: u64,
}

impl Watch {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            wall: SystemTime::now(),
            gap: Duration::ZERO,
            network: network(),
        }
    }

    /// Whether the machine slept or the network changed since the last call.
    pub fn moved(&mut self) -> bool {
        // `Instant` stops while the machine sleeps; the wall clock does not.
        let gap = SystemTime::now()
            .duration_since(self.wall)
            .unwrap_or_default()
            .saturating_sub(self.start.elapsed());
        let slept = gap > self.gap + JUMP;
        self.gap = gap;
        let network = network();
        let changed = network != self.network;
        self.network = network;
        if slept {
            tracing::info!("native.connection.resumed");
        }
        if changed {
            tracing::info!("native.connection.network-changed");
        }
        slept || changed
    }
}

/// The kernel's routes and addresses, with the columns that count use left out.
#[cfg(target_os = "linux")]
const TABLES: [(&str, &[usize]); 3] = [
    // Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
    ("/proc/net/route", &[4, 5]),
    // destination prefix source prefix next-hop metric refcnt use flags device
    ("/proc/net/ipv6_route", &[6, 7]),
    ("/proc/net/if_inet6", &[]),
];

/// A fingerprint of the routes and addresses. Missing tables count as empty.
#[cfg(target_os = "linux")]
fn network() -> u64 {
    let mut hasher = DefaultHasher::new();
    for (path, skip) in TABLES {
        let text = fs::read_to_string(path).unwrap_or_default();
        hash(&text, skip, &mut hasher);
    }
    hasher.finish()
}

/// A fingerprint of the interfaces' IP addresses. A new network or VPN brings a new address.
#[cfg(target_os = "macos")]
fn network() -> u64 {
    let mut hasher = DefaultHasher::new();
    for interface in nix::ifaddrs::getifaddrs().into_iter().flatten() {
        let Some(address) = interface.address else {
            continue;
        };
        if address.as_sockaddr_in().is_some() || address.as_sockaddr_in6().is_some() {
            interface.interface_name.hash(&mut hasher);
            address.to_string().hash(&mut hasher);
        }
    }
    hasher.finish()
}

#[cfg(target_os = "linux")]
fn hash(text: &str, skip: &[usize], hasher: &mut impl Hasher) {
    for line in text.lines() {
        for (column, field) in line.split_whitespace().enumerate() {
            if !skip.contains(&column) {
                field.hash(hasher);
            }
        }
        '\n'.hash(hasher);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn fingerprint(text: &str, skip: &[usize]) -> u64 {
        let mut hasher = DefaultHasher::new();
        hash(text, skip, &mut hasher);
        hasher.finish()
    }

    #[test]
    fn ignores_use_counters_but_not_routes() {
        let route = "eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\n";
        let used = "eth0 00000000 0102A8C0 0003 2 917 100 00000000 0 0 0\n";
        let moved = "wlan0 00000000 0102A8C0 0003 0 0 600 00000000 0 0 0\n";
        assert_eq!(fingerprint(route, &[4, 5]), fingerprint(used, &[4, 5]));
        assert_ne!(fingerprint(route, &[4, 5]), fingerprint(moved, &[4, 5]));
    }
}
