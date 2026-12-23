//! USB security keys: `hidraw` on Linux, IOKit through `hidapi` on macOS.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
pub use crate::fido::hid::linux::Hid;
#[cfg(target_os = "macos")]
pub use crate::fido::hid::macos::Hid;

/// The HID usage page of FIDO devices.
const USAGE_PAGE: u32 = 0xf1d0;
