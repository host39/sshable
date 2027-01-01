//! Helper mode of the SSHable binary (ADR-001): `ssh` runs it as `SSH_ASKPASS` with a prompt and
//! as `KnownHostsCommand` with `--known`. It holds no secret: it forwards the request to the
//! running app's broker and prints the answer. An empty answer means refused, and askpass then
//! exits with an error so `ssh` gives up on that prompt.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use zeroize::Zeroizing;

/// The child environment variable with the broker's socket path, the only thing a master gets.
pub(crate) const BROKER: &str = "SSHABLE_BROKER";

/// The argument `KnownHostsCommand` passes.
pub(crate) const KNOWN: &str = "--known";

/// Runs helper mode when the process was started by a master, and returns its exit code. Call it
/// first in `main`, before logging or a window.
pub fn helper() -> Option<i32> {
    let socket = std::env::var_os(BROKER)?;
    let mut arguments = std::env::args_os().skip(1);
    let argument = arguments
        .next()
        .map(|argument| argument.to_string_lossy().into_owned())
        .unwrap_or_default();
    let known = argument == KNOWN;
    let request = if known {
        let offered: Vec<_> = arguments.take(3).collect();
        match offered.as_slice() {
            [phase, algorithm, key] => format!(
                "known\n{}\n{} {}",
                phase.to_string_lossy(),
                algorithm.to_string_lossy(),
                key.to_string_lossy()
            ),
            _ => "known\n".to_owned(),
        }
    } else {
        format!("ask\n{argument}")
    };
    let answer = UnixStream::connect(socket).and_then(|mut stream| {
        stream.write_all(request.as_bytes())?;
        stream.shutdown(Shutdown::Write)?;
        let mut answer = Zeroizing::new(Vec::new());
        stream.read_to_end(&mut answer)?;
        Ok(answer)
    });
    let Ok(answer) = answer else {
        return Some(1);
    };
    if !known && answer.is_empty() {
        return Some(1);
    }
    let mut stdout = io::stdout().lock();
    let written = stdout
        .write_all(&answer)
        .and_then(|()| {
            if known {
                Ok(())
            } else {
                stdout.write_all(b"\n")
            }
        })
        .and_then(|()| stdout.flush());
    Some(i32::from(written.is_err()))
}
