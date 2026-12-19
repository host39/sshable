//! Process hardening before the store opens (ADR-002): no core dumps and no ptrace by other
//! processes of the same user, so a crash or a debugger never writes the decrypted store out.

use std::io;

use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

/// Marks the process non-dumpable (`PR_SET_DUMPABLE` 0) and sets its core size limit to zero.
/// Call once at start, before anything is decrypted.
pub fn harden() -> io::Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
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

    use rustix::process::{dumpable_behavior, getrlimit};

    #[test]
    fn the_process_dumps_nothing() {
        harden().expect("hardened");
        assert_eq!(
            dumpable_behavior().expect("read"),
            DumpableBehavior::NotDumpable
        );
        let core = getrlimit(Resource::Core);
        assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
    }
}
