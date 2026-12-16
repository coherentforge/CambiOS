// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! The ANSI output sequences the line editor emits: cursor left, clear
//! to end of line, and return to column 1. These write directly through
//! a [`Backend`] — they don't cache any state, so emitting a redundant
//! sequence is cheap but always safe.

use crate::backend::Backend;

fn write_uint(backend: &mut impl Backend, mut n: u32) {
    // Max value: u32::MAX = 4_294_967_295 → 10 digits.
    let mut buf = [0u8; 10];
    if n == 0 {
        backend.write(b"0");
        return;
    }
    let mut len = 0;
    while n > 0 {
        buf[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    // Reverse in place.
    let (mut i, mut j) = (0, len - 1);
    while i < j {
        buf.swap(i, j);
        i += 1;
        j -= 1;
    }
    backend.write(&buf[..len]);
}

/// Move cursor left by `n` columns. A `n == 0` is a no-op (no sequence
/// is emitted).
pub fn cursor_left(backend: &mut impl Backend, n: u16) {
    if n == 0 {
        return;
    }
    backend.write(b"\x1b[");
    write_uint(backend, n as u32);
    backend.write(b"D");
}

/// Clear from the cursor to end of line.
pub fn clear_to_eol(backend: &mut impl Backend) {
    backend.write(b"\x1b[K");
}

/// Move the cursor to column 1 of the current line.
pub fn cursor_to_col1(backend: &mut impl Backend) {
    backend.write(b"\r");
}
