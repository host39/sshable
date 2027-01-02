//! CTAPHID, the framing of CTAP2 messages in 64-byte HID reports (CTAP 2.1, section 11.2): a
//! channel per client, one message at a time, keep-alives while the key works or waits for a
//! touch, and cancellation.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rsauth::vault::{OsRandom, Random};

use crate::fido::error::FidoError;
use crate::fido::{POLL, REPORT, Reports};

pub(super) const BROADCAST: [u8; 4] = [0xff; 4];
/// Marks the first report of a message; the others carry a sequence number.
pub(super) const START: u8 = 0x80;
pub(super) const INIT: u8 = START | 0x06;
pub(super) const CBOR: u8 = START | 0x10;
pub(super) const CANCEL: u8 = START | 0x11;
pub(super) const KEEPALIVE: u8 = START | 0x3b;
pub(super) const ERROR: u8 = START | 0x3f;
/// The capability flag of keys that speak CTAP2.
pub(super) const CAPABILITY_CBOR: u8 = 0x04;
/// The error code of a key busy with another program.
const BUSY: u8 = 0x06;

/// Payload bytes in the first and in every later report.
pub(super) const FIRST: usize = REPORT - 7;
pub(super) const NEXT: usize = REPORT - 5;
/// The longest message the framing can carry.
pub(super) const LIMIT: usize = FIRST + 128 * NEXT;

/// How long a key gets to answer [`INIT`].
const GREETING: Duration = Duration::from_secs(3);
/// How long the person gets to touch the key; keys give up after about 30 seconds themselves.
const ANSWER: Duration = Duration::from_secs(60);
/// How long a cancelled key gets to confirm, so its late answer meets no one else.
const FAREWELL: Duration = Duration::from_secs(1);

pub(super) struct Channel<'a> {
    reports: Box<dyn Reports>,
    id: [u8; 4],
    cancel: &'a AtomicBool,
}

impl<'a> Channel<'a> {
    /// Gets a channel of its own from the key, or `None` when the key does not speak CTAP2.
    pub fn open(
        reports: Box<dyn Reports>,
        cancel: &'a AtomicBool,
    ) -> Result<Option<Self>, FidoError> {
        let mut channel = Self {
            reports,
            id: BROADCAST,
            cancel,
        };
        let mut nonce = [0u8; 8];
        OsRandom.fill(&mut nonce);
        channel.write(INIT, &nonce)?;
        let deadline = Instant::now() + GREETING;
        loop {
            // Other programs greet on the broadcast channel too: only the nonce tells them apart.
            let (command, answer) = channel.read(deadline)?;
            if command == INIT && answer.len() >= 17 && answer[..8] == nonce {
                channel.id.copy_from_slice(&answer[8..12]);
                return Ok((answer[16] & CAPABILITY_CBOR != 0).then_some(channel));
            }
        }
    }

    /// Sends one CTAP2 request (its command byte and CBOR) and returns the CBOR of the answer.
    /// Blocks while the key waits for a touch.
    pub fn request(&mut self, request: &[u8], operation: &str) -> Result<Vec<u8>, FidoError> {
        let deadline = Instant::now() + ANSWER;
        self.write(CBOR, request)?;
        loop {
            let (command, answer) = match self.read(deadline) {
                Err(error @ (FidoError::Cancelled | FidoError::Timeout)) => {
                    self.abandon()?;
                    return Err(error);
                }
                read => read?,
            };
            match command {
                KEEPALIVE => {}
                CBOR => {
                    let (&status, body) = answer
                        .split_first()
                        .ok_or_else(|| FidoError::protocol("its answer is empty"))?;
                    return if status == 0 {
                        Ok(body.to_vec())
                    } else {
                        Err(FidoError::status(status, operation))
                    };
                }
                ERROR if answer.first() == Some(&BUSY) => {
                    std::thread::sleep(POLL);
                    self.write(CBOR, request)?;
                }
                _ => return Err(FidoError::protocol("it reported a framing error")),
            }
        }
    }

    fn write(&mut self, command: u8, payload: &[u8]) -> Result<(), FidoError> {
        let length = u16::try_from(payload.len())
            .ok()
            .filter(|_| payload.len() <= LIMIT)
            .ok_or_else(|| FidoError::protocol("the request is too long"))?;
        let (first, rest) = payload.split_at(payload.len().min(FIRST));
        let mut report = [0u8; REPORT];
        report[..4].copy_from_slice(&self.id);
        report[4] = command;
        report[5..7].copy_from_slice(&length.to_be_bytes());
        report[7..7 + first.len()].copy_from_slice(first);
        self.reports.send(&report)?;
        for (sequence, chunk) in (0u8..).zip(rest.chunks(NEXT)) {
            let mut report = [0u8; REPORT];
            report[..4].copy_from_slice(&self.id);
            report[4] = sequence;
            report[5..5 + chunk.len()].copy_from_slice(chunk);
            self.reports.send(&report)?;
        }
        Ok(())
    }

    /// The next whole message on this channel.
    fn read(&mut self, deadline: Instant) -> Result<(u8, Vec<u8>), FidoError> {
        let first = loop {
            let report = self.report(deadline)?;
            if report[4] & START != 0 {
                break report;
            }
        };
        let length = usize::from(u16::from_be_bytes([first[5], first[6]]));
        if length > LIMIT {
            return Err(FidoError::protocol("its answer is too long"));
        }
        let mut message = first[7..7 + length.min(FIRST)].to_vec();
        let mut sequence = 0;
        while message.len() < length {
            let report = self.report(deadline)?;
            if report[4] != sequence {
                return Err(FidoError::protocol("its answer lost a part"));
            }
            sequence += 1;
            let part = (length - message.len()).min(NEXT);
            message.extend_from_slice(&report[5..5 + part]);
        }
        Ok((first[4], message))
    }

    /// The next report of this channel; other programs' reports are skipped.
    fn report(&mut self, deadline: Instant) -> Result<[u8; REPORT], FidoError> {
        loop {
            if self.cancel.load(Ordering::Acquire) {
                return Err(FidoError::Cancelled);
            }
            if Instant::now() > deadline {
                return Err(FidoError::Timeout);
            }
            if let Some(report) = self.reports.receive(POLL)?
                && report[..4] == self.id
            {
                return Ok(report);
            }
        }
    }

    /// Tells the key to stop waiting for a touch and swallows its last answer.
    fn abandon(&mut self) -> Result<(), FidoError> {
        self.write(CANCEL, &[])?;
        let deadline = Instant::now() + FAREWELL;
        while Instant::now() < deadline {
            if let Some(report) = self.reports.receive(POLL)?
                && report[..4] == self.id
                && report[4] == CBOR
            {
                break;
            }
        }
        Ok(())
    }
}
