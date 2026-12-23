// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! Stands where the kernel's `src/scheduler/mod.rs` does, so that
//! `super::task::TaskId` inside the included `entry.rs` resolves.

pub mod task {
    //! Stand-in for `crate::scheduler::task`.

    /// Stand-in for the kernel's `TaskId`: the same packed `u64`.
    ///
    /// `entry.rs` copies and compares task ids and reads nothing inside
    /// one, so the slot and generation accessors are left out. The
    /// harnesses draw every `u64`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TaskId(u64);

    impl TaskId {
        /// The kernel's `TaskId::from_raw`.
        pub const fn from_raw(raw: u64) -> Self {
            TaskId(raw)
        }
    }
}

// The file under proof, as the kernel compiles it. Its `#[cfg(test)]`
// module is not compiled here.
#[path = "../../../src/scheduler/entry.rs"]
pub mod entry;
