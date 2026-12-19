//! The Argon2id cost of the password slot (ADR-002): 128 MiB, one lane, and as many passes as take
//! about a second on this machine, never fewer than 5 or more than 16. The cost is never lowered:
//! a slower machine waits longer instead of weakening the store.

use std::time::Duration;

use rsauth::vault::{KdfParams, Random};

/// RSAuth's upper memory bound, in KiB.
pub const MEMORY: u32 = 128 * 1024;
/// The fewest passes a calibrated store uses.
pub const MIN_PASSES: u32 = 5;
/// RSAuth's upper pass bound.
pub const MAX_PASSES: u32 = 16;

/// How a new password slot is priced, and whether a fast unlock raises the price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    memory: u32,
    passes: u32,
    target: Option<Duration>,
}

impl Cost {
    /// The store's cost: 128 MiB, at least 5 passes, raised toward one second per unlock.
    pub const fn calibrated() -> Self {
        Self {
            memory: MEMORY,
            passes: MIN_PASSES,
            target: Some(Duration::from_secs(1)),
        }
    }

    /// A fixed cost that is never raised, for tests (RSAuth refuses values outside its bounds).
    pub const fn fixed(memory: u32, passes: u32) -> Self {
        Self {
            memory,
            passes,
            target: None,
        }
    }

    /// The parameters of a new slot, with a fresh salt.
    pub(crate) fn params(&self, source: &mut dyn Random) -> KdfParams {
        KdfParams {
            m: self.memory,
            t: self.passes,
            p: 1,
            ..KdfParams::generate(source)
        }
    }

    /// The pass count to use instead of `passes` when deriving with it took `elapsed`: `None`
    /// when it took at least half the target or cannot go higher.
    pub(crate) fn raise(&self, passes: u32, elapsed: Duration) -> Option<u32> {
        let target = self.target?;
        if passes >= MAX_PASSES || elapsed >= target / 2 {
            return None;
        }
        let scaled = f64::from(passes) * target.as_secs_f64() / elapsed.as_secs_f64().max(1e-3);
        // The clamp keeps the float within RSAuth's bounds, so the cast is exact.
        let raised = scaled
            .ceil()
            .clamp(f64::from(MIN_PASSES), f64::from(MAX_PASSES)) as u32;
        (raised > passes).then_some(raised)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fast_machine_gets_more_passes() {
        let cost = Cost::calibrated();
        assert_eq!(cost.raise(5, Duration::from_millis(250)), Some(16));
        assert_eq!(cost.raise(5, Duration::from_millis(400)), Some(13));
        assert_eq!(cost.raise(8, Duration::from_millis(450)), Some(16));
    }

    #[test]
    fn a_slow_or_maxed_machine_keeps_its_passes() {
        let cost = Cost::calibrated();
        assert_eq!(cost.raise(5, Duration::from_millis(500)), None);
        assert_eq!(cost.raise(5, Duration::from_secs(3)), None);
        assert_eq!(cost.raise(16, Duration::from_millis(10)), None);
    }

    #[test]
    fn a_fixed_cost_never_changes() {
        assert_eq!(Cost::fixed(19 * 1024, 1).raise(1, Duration::ZERO), None);
    }
}
