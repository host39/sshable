//! The clipboard of quick secrets (#26, ADR-001). A copy goes to the regular clipboard only, never
//! the primary selection, marked so clipboard managers skip it, and is cleared after a while, but
//! only while the clipboard still holds it: a later copy of the person's own is never wiped.
//! SSHable keeps a SHA-256 digest of the copy to compare, not the secret.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

#[cfg(target_os = "macos")]
use arboard::SetExtApple;
#[cfg(target_os = "linux")]
use arboard::{LinuxClipboardKind, SetExtLinux};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// What SSHable needs from a clipboard: the system one, or a fake in tests.
pub trait Board: Send {
    /// Puts `text` on the clipboard, marked as sensitive.
    fn copy(&mut self, text: &str) -> Result<(), String>;
    /// The clipboard's text, `None` when it holds none or cannot be read.
    fn read(&mut self) -> Option<Zeroizing<String>>;
    fn clear(&mut self);
}

/// The desktop's clipboard through `arboard`: the Wayland data control protocol where the
/// compositor offers it (KDE, wlroots), X11 otherwise (also through XWayland on GNOME), and the
/// general pasteboard on macOS. On Linux the copy is served by this process, so the connection stays open while SSHable runs.
#[derive(Default)]
pub struct SystemBoard(Option<arboard::Clipboard>);

impl SystemBoard {
    fn open(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.0.is_none() {
            self.0 = Some(arboard::Clipboard::new().map_err(|error| error.to_string())?);
        }
        self.0
            .as_mut()
            .ok_or_else(|| "The clipboard is not available.".to_owned())
    }
}

impl Board for SystemBoard {
    fn copy(&mut self, text: &str) -> Result<(), String> {
        let set = self.open()?.set();
        #[cfg(target_os = "linux")]
        let set = set.clipboard(LinuxClipboardKind::Clipboard);
        set.exclude_from_history()
            .text(text)
            .map_err(|error| error.to_string())
    }

    fn read(&mut self) -> Option<Zeroizing<String>> {
        self.open().ok()?.get_text().ok().map(Zeroizing::new)
    }

    fn clear(&mut self) {
        if let Ok(clipboard) = self.open()
            && let Err(error) = clipboard.clear()
        {
            tracing::warn!(error = %error, "native.clipboard.clear-failed");
        }
    }
}

/// The copy SSHable made last, while it may still be on the clipboard.
struct Copied {
    /// Counts copies, so the timer of an older copy leaves a newer one alone.
    number: u64,
    digest: [u8; 32],
}

struct Inner {
    board: Box<dyn Board>,
    copied: Option<Copied>,
    count: u64,
}

/// The clipboard with the clearing timer. Cloning shares it.
#[derive(Clone)]
pub struct Clipboard(Arc<Mutex<Inner>>);

impl Clipboard {
    pub fn new(board: Box<dyn Board>) -> Self {
        Self(Arc::new(Mutex::new(Inner {
            board,
            copied: None,
            count: 0,
        })))
    }

    /// Copies `secret` and clears it after `clear`, if the clipboard still holds it then.
    pub fn copy(&self, secret: &str, clear: Duration) -> Result<(), String> {
        let number = {
            let mut inner = self.lock();
            inner.board.copy(secret)?;
            inner.count += 1;
            let number = inner.count;
            inner.copied = Some(Copied {
                number,
                digest: digest(secret),
            });
            number
        };
        let clipboard = self.clone();
        std::thread::Builder::new()
            .name("sshable-clipboard".to_owned())
            .spawn(move || {
                std::thread::sleep(clear);
                clipboard.expire(number);
            })
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Clears the clipboard now if it still holds the last copy, as locking and quitting do.
    pub fn wipe(&self) {
        let mut inner = self.lock();
        let Some(copied) = inner.copied.take() else {
            return;
        };
        let held = inner
            .board
            .read()
            .is_some_and(|text| digest(&text) == copied.digest);
        if held {
            inner.board.clear();
        }
    }

    /// The timer of copy `number` ran out.
    fn expire(&self, number: u64) {
        let current = self
            .lock()
            .copied
            .as_ref()
            .is_some_and(|copied| copied.number == number);
        if current {
            self.wipe();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A clipboard in memory that other apps can write to, as the person would.
    #[derive(Clone, Default)]
    pub(crate) struct FakeBoard(pub(crate) Arc<Mutex<Option<String>>>);

    impl FakeBoard {
        pub(crate) fn text(&self) -> Option<String> {
            self.0.lock().expect("fake board").clone()
        }

        pub(crate) fn set(&self, text: &str) {
            *self.0.lock().expect("fake board") = Some(text.to_owned());
        }
    }

    impl Board for FakeBoard {
        fn copy(&mut self, text: &str) -> Result<(), String> {
            self.set(text);
            Ok(())
        }

        fn read(&mut self) -> Option<Zeroizing<String>> {
            self.text().map(Zeroizing::new)
        }

        fn clear(&mut self) {
            *self.0.lock().expect("fake board") = None;
        }
    }

    const SHORT: Duration = Duration::from_millis(50);

    fn wait() {
        std::thread::sleep(SHORT * 6);
    }

    #[test]
    fn clears_the_copy_after_the_timeout() {
        let board = FakeBoard::default();
        let clipboard = Clipboard::new(Box::new(board.clone()));
        clipboard.copy("root-password", SHORT).expect("copied");
        assert_eq!(board.text().as_deref(), Some("root-password"));
        wait();
        assert_eq!(board.text(), None);
    }

    #[test]
    fn leaves_a_later_copy_of_the_person_alone() {
        let board = FakeBoard::default();
        let clipboard = Clipboard::new(Box::new(board.clone()));
        clipboard.copy("root-password", SHORT).expect("copied");
        board.set("something the person copied");
        wait();
        assert_eq!(board.text().as_deref(), Some("something the person copied"));
        clipboard.wipe();
        assert_eq!(board.text().as_deref(), Some("something the person copied"));
    }

    #[test]
    fn an_older_timer_leaves_a_newer_copy_alone() {
        let board = FakeBoard::default();
        let clipboard = Clipboard::new(Box::new(board.clone()));
        clipboard.copy("first", SHORT).expect("copied");
        clipboard
            .copy("second", Duration::from_secs(60))
            .expect("copied");
        wait();
        assert_eq!(board.text().as_deref(), Some("second"));
        clipboard.wipe();
        assert_eq!(board.text(), None);
    }
}
