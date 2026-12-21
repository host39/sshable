//! The tests' software security key on stdin and stdout, 64-byte reports each way, for
//! `scripts/tests/software-key.py`. The first argument picks `new` (CTAP 2.1) or `older` (2.0).

use std::io::{self, Read, Write};
use std::time::Duration;

use sshable_native::{REPORT, Reports, SoftwareKey};

fn main() -> io::Result<()> {
    let key = SoftwareKey::new(Some("2468"));
    let key = match std::env::args().nth(1).as_deref() {
        Some("older") => key.older(),
        _ => key,
    };
    let mut connection = key.connect();
    let mut report = [0u8; REPORT];
    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    while input.read_exact(&mut report).is_ok() {
        connection.send(&report)?;
        while let Some(answer) = connection.receive(Duration::ZERO)? {
            output.write_all(&answer)?;
        }
        output.flush()?;
    }
    Ok(())
}
