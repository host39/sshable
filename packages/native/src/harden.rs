//! Process hardening before the store opens (ADR-002): no core dumps and no debugger of the same
//! user, so a crash or another process never writes the decrypted store out.

use std::io;

use rustix::process::{Resource, Rlimit, setrlimit};

/// Refuses debuggers (`PR_SET_DUMPABLE` 0 on Linux, `PT_DENY_ATTACH` on macOS) and sets the core
/// size limit to zero. Call once at start, before anything is decrypted.
pub fn harden() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    #[cfg(target_os = "macos")]
    sshable_macos::deny_debuggers()?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustix::process::getrlimit;

    #[test]
    fn the_process_dumps_nothing() {
        harden().expect("hardened");
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::process::dumpable_behavior().expect("read"),
            rustix::process::DumpableBehavior::NotDumpable
        );
        let core = getrlimit(Resource::Core);
        assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
    }
}
