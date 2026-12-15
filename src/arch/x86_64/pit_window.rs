// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! The APIC timer calibration window, as pure logic over read-backs of
//! PIT (8254 Programmable Interval Timer) channel 0.
//!
//! `apic::calibrate_against_pit` loads channel 0 with a count in mode 0
//! and polls it. In mode 0 the counter decrements once per input clock,
//! reaches 0 after `reload` clocks, and then keeps counting: 0 is followed
//! by 0xFFFF (Intel 8254 datasheet, "Mode 0: Interrupt on Terminal
//! Count"). A poll therefore sees the terminal count itself only if it
//! lands on the one input clock (0.84 µs) in which the counter reads 0.
//! A loop that waits for that read waits for luck: under KVM, where each
//! poll is several VM exits, it took one to six further laps of the
//! counter (54.9 ms each) on every one of 13 boots, and the kernel then
//! divided the APIC ticks of the whole wait by the 10 ms it believed had
//! passed. The scheduler tick came out 6.5 to 34 times too long
//! (2026-12-05).
//!
//! So the window ends at the first read that shows the terminal count
//! reached *or passed*, and its length is what that read says it was,
//! not what was asked for. Both follow from one subtraction modulo 2^16,
//! which the `u16` type carries.
//!
//! A read is believed only once two reads have differed. Some firmware
//! clock-gates the 8254 (the Dell Precision 3630's first boot,
//! 2026-10-22); a counter that is not running holds one value forever,
//! whatever that value is, and must end in the caller's poll bound and a
//! typed error, not in a window computed from a number that means
//! nothing. The same rule covers a first latch that lands before the
//! 8254 has loaded the count.
//!
//! What the PIT alone cannot show: a pause longer than one lap of the
//! counter between the load and the read that ends the window (a virtual
//! CPU descheduled for more than 54.9 ms). The count then reads as if the
//! lap had not happened.
//!
//! This module has no dependency on the x86_64 backend, so the host test
//! build compiles it on every architecture (`src/arch/mod.rs` declares it
//! under `any(target_arch = "x86_64", test)`), the same way
//! `riscv64/entry_branch.rs` is.

/// What one latched read of PIT channel 0 says about the calibration
/// window that began when the counter was loaded with `reload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PitRead {
    /// The counter is still above 0 on its first way down.
    Counting,
    /// The terminal count was reached, or passed. `pit_ticks` is the
    /// number of PIT input clocks between the load and this read.
    Elapsed {
        /// PIT input clocks since the load: `reload` when the read is the
        /// terminal count itself, more when the counter had wrapped.
        pit_ticks: u32,
    },
}

/// Classify a latched read `count` of a mode-0 counter loaded with
/// `reload`.
///
/// Precondition: the counter has loaded `reload` and is running
/// ([`step`] establishes both before it calls this), and fewer than 2^16
/// input clocks have passed since the load.
pub const fn classify(reload: u16, count: u16) -> PitRead {
    if count != 0 && count <= reload {
        PitRead::Counting
    } else {
        // The counter holds (reload - elapsed) mod 2^16, so the elapsed
        // clocks are (reload - count) mod 2^16: `reload` at the terminal
        // count, and `reload` + 1 at the 0xFFFF that follows it.
        PitRead::Elapsed { pit_ticks: reload.wrapping_sub(count) as u32 }
    }
}

/// What the reads so far have shown about the counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// No read yet.
    Unread,
    /// Every read so far returned `count`: nothing shows the counter is
    /// running.
    Still {
        /// The one value read so far.
        count: u16,
    },
    /// Two reads differed: the counter is running.
    Running,
}

/// What the caller's poll loop does after a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Poll again, carrying this state.
    Continue(Window),
    /// The window is over; it lasted `pit_ticks` PIT input clocks, up to
    /// the read that was just classified.
    Done {
        /// PIT input clocks between the load and that read.
        pit_ticks: u32,
    },
}

/// Advance the calibration window by one latched read `count` of a
/// mode-0 counter loaded with `reload`.
///
/// The window ends at the first read that both follows proof that the
/// counter is running (it differs from an earlier read) and shows the
/// terminal count reached or passed. A counter that never changes never
/// ends it; the caller bounds its polls.
pub const fn step(window: Window, reload: u16, count: u16) -> Step {
    let running = match window {
        Window::Unread => false,
        Window::Still { count: first } => first != count,
        Window::Running => true,
    };
    if !running {
        return Step::Continue(Window::Still { count });
    }
    match classify(reload, count) {
        PitRead::Counting => Step::Continue(Window::Running),
        PitRead::Elapsed { pit_ticks } => Step::Done { pit_ticks },
    }
}

/// The frequency, in Hz, of a counter that advanced `counter_ticks` while
/// a PIT clocked at `pit_hz` advanced `pit_ticks`.
///
/// `None` when no rate can be stated: no PIT clocks elapsed, the counter
/// did not advance, or the rate does not fit in 32 bits.
pub const fn frequency(counter_ticks: u32, pit_ticks: u32, pit_hz: u32) -> Option<u32> {
    if pit_ticks == 0 {
        return None;
    }
    let hz = (counter_ticks as u64 * pit_hz as u64) / pit_ticks as u64;
    if hz == 0 || hz > u32::MAX as u64 {
        None
    } else {
        Some(hz as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reload `apic.rs` uses: 10 ms of a 1 193 182 Hz clock.
    const RELOAD: u16 = 11932;
    const PIT_HZ: u32 = 1_193_182;

    /// APIC ticks a 62.5 MHz timer (KVM's 1 GHz bus behind divide-by-16)
    /// counts in `pit_ticks` PIT clocks.
    fn apic_ticks_at_62_5_mhz(pit_ticks: u32) -> u32 {
        (62_500_000u64 * pit_ticks as u64 / PIT_HZ as u64) as u32
    }

    #[test]
    fn a_count_on_the_way_down_is_still_counting() {
        assert_eq!(classify(RELOAD, RELOAD), PitRead::Counting);
        assert_eq!(classify(RELOAD, RELOAD - 1), PitRead::Counting);
        assert_eq!(classify(RELOAD, 1), PitRead::Counting);
    }

    #[test]
    fn the_terminal_count_ends_the_window_at_its_asked_length() {
        assert_eq!(classify(RELOAD, 0), PitRead::Elapsed { pit_ticks: RELOAD as u32 });
    }

    #[test]
    fn a_read_after_the_wrap_ends_the_window_at_its_real_length() {
        assert_eq!(classify(RELOAD, 0xFFFF), PitRead::Elapsed { pit_ticks: RELOAD as u32 + 1 });
        assert_eq!(classify(RELOAD, 0xF000), PitRead::Elapsed { pit_ticks: RELOAD as u32 + 0x1000 });
        // The last read the wrap can be told from: one clock before the
        // counter is back at `reload`.
        assert_eq!(classify(RELOAD, RELOAD + 1), PitRead::Elapsed { pit_ticks: 0xFFFF });
    }

    #[test]
    fn every_count_is_counting_or_elapsed_with_a_window_no_shorter_than_asked() {
        for count in 0..=u16::MAX {
            match classify(RELOAD, count) {
                PitRead::Counting => assert!(count >= 1 && count <= RELOAD, "count {}", count),
                PitRead::Elapsed { pit_ticks } => {
                    assert!(pit_ticks >= RELOAD as u32 && pit_ticks <= 0xFFFF, "count {}", count);
                }
            }
        }
    }

    #[test]
    fn the_frequency_does_not_depend_on_how_late_the_window_ended() {
        for late in [0u32, 1, 7, 0x1000, 0xFFFF - RELOAD as u32] {
            let pit_ticks = RELOAD as u32 + late;
            let hz = frequency(apic_ticks_at_62_5_mhz(pit_ticks), pit_ticks, PIT_HZ);
            let hz = hz.expect("a rate") as i64;
            assert!((hz - 62_500_000).abs() < 10_000, "late {}: {} Hz", late, hz);
        }
    }

    /// What the 13 KVM boots printed. The loop that waited for a read of
    /// 0 or 1 ended one whole lap late and divided by `RELOAD`; the first
    /// read after the terminal count, divided by its own length, gives
    /// the timer's rate.
    #[test]
    fn one_missed_lap_read_as_ten_milliseconds_is_the_405_mhz_the_kvm_boots_printed() {
        let waited = RELOAD as u32 + 0x1_0000;
        let apic = apic_ticks_at_62_5_mhz(waited);
        let believed = frequency(apic, RELOAD as u32, PIT_HZ).expect("a rate");
        assert_eq!(believed / 1_000_000, 405);

        let PitRead::Elapsed { pit_ticks } = classify(RELOAD, 0xFFF0) else {
            panic!("a read past the terminal count is Elapsed");
        };
        let measured = frequency(apic_ticks_at_62_5_mhz(pit_ticks), pit_ticks, PIT_HZ).expect("a rate");
        assert_eq!(measured / 1_000_000, 62);
    }

    /// Feed `reads` to `step` in order; the index and length of the read
    /// that ended the window, if one did.
    fn run(reads: &[u16]) -> Option<(usize, u32)> {
        let mut window = Window::Unread;
        for (i, &count) in reads.iter().enumerate() {
            match step(window, RELOAD, count) {
                Step::Continue(next) => window = next,
                Step::Done { pit_ticks } => return Some((i, pit_ticks)),
            }
        }
        None
    }

    #[test]
    fn a_running_counter_ends_the_window_at_the_first_read_past_the_terminal_count() {
        // Caught exactly.
        assert_eq!(run(&[RELOAD - 3, 6000, 40, 0]), Some((3, RELOAD as u32)));
        // Missed: the read after 40 is already past the wrap.
        assert_eq!(run(&[RELOAD - 3, 6000, 40, 0xFFF0]), Some((3, RELOAD as u32 + 0x10)));
    }

    #[test]
    fn a_first_poll_that_comes_after_the_wrap_ends_the_window_one_read_later() {
        // The virtual CPU was descheduled across the whole countdown: the
        // first read is past the wrap. The second differs, so the counter
        // is running, and its own length is the one reported.
        assert_eq!(run(&[0xF000, 0xEFF0]), Some((1, RELOAD as u32 + 0x1010)));
    }

    #[test]
    fn a_counter_that_never_changes_never_ends_the_window() {
        for stuck in [0u16, 1, 5000, RELOAD, RELOAD + 1, 0xFFFF] {
            assert_eq!(run(&[stuck; 64]), None, "stuck at {}", stuck);
        }
    }

    #[test]
    fn a_first_latch_from_before_the_load_is_not_read_as_a_wrap() {
        // 0xC000 is what the counter held before the 8254 loaded the
        // count; the next read is the loaded counter on its way down.
        assert_eq!(run(&[0xC000, RELOAD - 2, 3000, 0]), Some((3, RELOAD as u32)));
    }

    #[test]
    fn no_rate_without_pit_clocks_a_moving_counter_or_32_bits_to_hold_it() {
        assert_eq!(frequency(1000, 0, PIT_HZ), None);
        assert_eq!(frequency(0, RELOAD as u32, PIT_HZ), None);
        assert_eq!(frequency(u32::MAX, 1, PIT_HZ), None);
    }
}
