//! Who is on the other end of a Unix socket, for the broker and the agent.

use std::io;
use std::os::unix::net::UnixStream;

/// The process that connected, as the kernel recorded it.
pub(crate) struct Peer {
    pub user: u32,
    pub process: u32,
}

impl Peer {
    #[cfg(target_os = "linux")]
    pub fn of(stream: &UnixStream) -> io::Result<Self> {
        let peer = rustix::net::sockopt::socket_peercred(stream)?;
        Ok(Self {
            user: peer.uid.as_raw(),
            process: peer.pid.as_raw_nonzero().get().unsigned_abs(),
        })
    }

    #[cfg(target_os = "macos")]
    pub fn of(stream: &UnixStream) -> io::Result<Self> {
        use nix::sys::socket::{getsockopt, sockopt};

        Ok(Self {
            user: getsockopt(stream, sockopt::LocalPeerCred)?.uid(),
            process: getsockopt(stream, sockopt::LocalPeerPid)?.unsigned_abs(),
        })
    }

    /// Whether the process runs as the person.
    pub fn mine(&self) -> bool {
        self.user == rustix::process::geteuid().as_raw()
    }
}

/// The parent process id from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
pub(crate) fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may hold spaces and parentheses; the fields after its last `)` do not.
    let (_, fields) = stat.rsplit_once(')')?;
    fields.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn parent_of(pid: u32) -> Option<u32> {
    sshable_macos::parent_of(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_process_on_the_other_end() {
        let (near, _far) = UnixStream::pair().expect("sockets");
        let peer = Peer::of(&near).expect("peer");
        assert!(peer.mine());
        assert_eq!(peer.process, std::process::id());
    }

    #[test]
    fn reads_the_parent_process() {
        assert_eq!(
            parent_of(std::process::id()),
            Some(std::os::unix::process::parent_id())
        );
    }
}
