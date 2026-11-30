// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! What an acknowledged aarch64 interrupt is, decided before anything acts
//! on it.
//!
//! `timer_isr_inner` acknowledges the interrupt first and matches on this
//! classification: only the timer's interrupt runs the scheduler, and so
//! only it can switch tasks; a spurious ID returns at once; any other ID is
//! disabled and completed. Pure, with no backend dependency, so the host
//! test build compiles it on every architecture (declared in
//! `src/arch/mod.rs`) and `make test` runs its tests in CI, whose host is
//! not aarch64.

/// HARDWARE: first of the GICv3 special INTIDs (1020-1023). An acknowledge
/// that returns one acknowledged nothing: 1023 means no pending interrupt
/// was observable; 1020-1022 concern Secure and EL3 handling, which this
/// kernel does not do. Arm IHI 0069H.b, Special INTIDs (p. 2-36); a write
/// of one to `ICC_EOIR1_EL1` is ignored (§ 12.2.10).
pub const SPECIAL_INTID_FIRST: u32 = 1020;

/// HARDWARE: last of the GICv3 special INTIDs (see `SPECIAL_INTID_FIRST`).
pub const SPECIAL_INTID_LAST: u32 = 1023;

/// What an acknowledged interrupt ID is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqKind {
    /// The timer's interrupt: the one that runs the scheduler.
    Timer,
    /// A special INTID: nothing was acknowledged, so nothing is completed.
    Spurious,
    /// Any other ID. Nothing in this kernel handles one at interrupt level
    /// on aarch64; the handler disables it and completes it.
    Other(u32),
}

/// Classify `intid`, the value of `ICC_IAR1_EL1` masked to its INTID
/// field, given the timer's ID. Total over `u32`; a special INTID is
/// `Spurious` whatever `timer_intid` is.
pub const fn classify(intid: u32, timer_intid: u32) -> IrqKind {
    if intid >= SPECIAL_INTID_FIRST && intid <= SPECIAL_INTID_LAST {
        IrqKind::Spurious
    } else if intid == timer_intid {
        IrqKind::Timer
    } else {
        IrqKind::Other(intid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value the aarch64 backend passes (`timer::TIMER_PPI_INTID`).
    const TIMER: u32 = 30;

    #[test]
    fn the_timer_id_is_the_timer() {
        assert_eq!(classify(TIMER, TIMER), IrqKind::Timer);
    }

    #[test]
    fn every_special_id_is_spurious() {
        for id in SPECIAL_INTID_FIRST..=SPECIAL_INTID_LAST {
            assert_eq!(classify(id, TIMER), IrqKind::Spurious, "INTID {id}");
        }
    }

    #[test]
    fn a_special_id_is_spurious_even_as_the_timer_id() {
        assert_eq!(classify(1023, 1023), IrqKind::Spurious);
    }

    #[test]
    fn everything_else_is_other() {
        // SGIs, the PPIs either side of the timer, SPIs at both ends, the
        // first ID past the special range, an LPI, and the top of u32.
        for id in [0, 15, 16, 29, 31, 32, 1019, 1024, 8192, u32::MAX] {
            assert_eq!(classify(id, TIMER), IrqKind::Other(id), "INTID {id}");
        }
    }
}
