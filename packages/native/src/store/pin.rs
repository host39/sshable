//! Keeps the unlocked store out of swap (#32, ADR-002): the pages that hold the data key and every
//! string of the decrypted body are locked in memory (`mlock`) while the store is unlocked.
//!
//! `region` gives a safe guard per locked range, so SSHable's crates stay free of unsafe code.
//! Locks work on whole pages and do not nest, so [`Pins`] locks each page once and the store
//! drops its old pins before taking new ones. Core dumps need no `MADV_DONTDUMP`: the process is
//! not dumpable and its core limit is zero (`harden`).
//!
//! What stays unlocked: the decrypted padded body while it is parsed, the copies a move leaves on
//! the stack, and the Argon2id working memory. Locking is best effort: past `RLIMIT_MEMLOCK` the
//! rest stays swappable and SSHable logs it once per unlock.

use std::collections::BTreeSet;

/// Locked pages, unlocked when dropped.
#[derive(Default)]
pub(crate) struct Pins(#[expect(dead_code, reason = "held for its locks")] Vec<region::LockGuard>);

impl Pins {
    /// Locks the pages under each `(address, length)` range.
    pub fn new(ranges: impl IntoIterator<Item = (usize, usize)>) -> Self {
        let page = region::page::size();
        let mut pages = BTreeSet::new();
        for (address, length) in ranges {
            if length > 0 {
                pages.extend(address / page..=(address + length - 1) / page);
            }
        }
        let mut guards = Vec::new();
        for (first, count) in runs(&pages) {
            // Locking reads no memory, so a page address made from an integer is enough.
            match region::lock((first * page) as *const u8, count * page) {
                Ok(guard) => guards.push(guard),
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        locked = guards.len(),
                        "native.store.memory.lock-failed"
                    );
                    break;
                }
            }
        }
        Self(guards)
    }
}

/// Consecutive page numbers as `(first, count)` runs.
fn runs(pages: &BTreeSet<usize>) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for &page in pages {
        match runs.last_mut() {
            Some((first, count)) if *first + *count == page => *count += 1,
            _ => runs.push((page, 1)),
        }
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `VmLck` from `/proc/self/status`, in KiB.
    #[cfg(target_os = "linux")]
    fn locked() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .expect("status")
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .and_then(|value| value.trim().trim_end_matches(" kB").trim().parse().ok())
            .expect("VmLck")
    }

    #[test]
    fn joins_consecutive_pages() {
        let pages = BTreeSet::from([3, 4, 5, 9, 11, 12]);
        assert_eq!(runs(&pages), [(3, 3), (9, 1), (11, 2)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn locks_the_pages_while_held() {
        let secret = vec![7u8; 256 * 1024];
        let pins = Pins::new([(secret.as_ptr() as usize, secret.len())]);
        // Other tests may lock pages at the same time, so only a lower bound is certain.
        assert!(locked() >= 256, "{} KiB locked", locked());
        drop(pins);
    }
}
