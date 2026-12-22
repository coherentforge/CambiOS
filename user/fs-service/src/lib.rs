// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! The file service's pure logic, as a library so its tests run on the
//! host (`make host-test-user-fs-service`). The service itself is
//! `main.rs`, which is `no_main` and cannot link a test harness.

#![cfg_attr(not(test), no_std)]

pub mod owners;
