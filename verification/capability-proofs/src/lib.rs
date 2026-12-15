// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Kani proof harnesses for the kernel's capability manager.
//!
//! Proves soundness of the zero-trust capability check at its core:
//! grant/revoke state is correctly reflected by `verify_access`, revocation
//! is atomic and effective, rights cannot be escalated through delegation,
//! and stale `ProcessId` references (wrong generation) are always rejected.
//!
//! The proven module (`src/ipc/capability.rs`) is included via `#[path]` —
//! no fork, no copy. Because `capability.rs` imports
//! `crate::ipc::{ProcessId, EndpointId, CapabilityRights, Principal}` and
//! references `crate::ipc::interceptor::{IpcInterceptor, InterceptDecision}`,
//! we provide minimal stubs for those names in this crate's `ipc` module
//! so the include resolves. The stubs are drop-in replacements — same
//! public API surface the kernel's own `src/ipc/mod.rs` exposes.
//!
//! The audit-emit path in `CapabilityManager::revoke` is guarded by
//! `#[cfg(not(any(test, fuzzing)))]`; `build.rs` sets `--cfg fuzzing`
//! so that branch is compiled out and we do not drag the kernel's
//! `crate::audit` / `crate::scheduler` graphs into the proof crate.
//!
//! Run with `cargo kani` from this directory.

extern crate alloc;

pub mod ipc {
    //! Minimal stand-ins for the `crate::ipc` names that
    //! `src/ipc/capability.rs` imports. Public API matches the kernel
    //! definitions closely enough that `capability.rs` compiles unchanged.

    /// Number of endpoints: sizes the capability manager's registrant
    /// table. The kernel's value is 64 (`src/ipc/mod.rs`); 8 here keeps
    /// the table and the pass over it in `unregister_process` small for
    /// the solver, the way `MAX_CAPS_PER_PROCESS` is 16 under `cfg(kani)`.
    /// The registration properties are over which record an id selects
    /// and who holds it, not over how many records there are.
    pub const MAX_ENDPOINTS: usize = 8;

    /// Message endpoint identifier — mirrors `src/ipc/mod.rs`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct EndpointId(pub u32);

    /// Process identifier with generation counter (Phase 3.2c, ADR-008).
    /// Encodes `(slot_index: u32, generation: u32)` in a single `u64`.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ProcessId(u64);

    impl ProcessId {
        #[inline]
        pub const fn new(slot: u32, generation: u32) -> Self {
            ProcessId((slot as u64) | ((generation as u64) << 32))
        }
        #[inline]
        pub const fn slot(&self) -> u32 {
            self.0 as u32
        }
        #[inline]
        pub const fn generation(&self) -> u32 {
            (self.0 >> 32) as u32
        }
        #[inline]
        pub const fn as_raw(&self) -> u64 {
            self.0
        }
        #[inline]
        pub const fn from_raw(raw: u64) -> Self {
            ProcessId(raw)
        }
    }

    impl core::fmt::Debug for ProcessId {
        fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            write!(f, "ProcessId(slot={}, gen={})", self.slot(), self.generation())
        }
    }

    /// Ed25519 public-key identity — mirrors `src/ipc/mod.rs`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Principal {
        pub public_key: [u8; 32],
    }

    impl Principal {
        pub const fn from_public_key(key: [u8; 32]) -> Self {
            Principal { public_key: key }
        }
        pub const fn from_aid(aid: [u8; 32]) -> Self {
            Principal { public_key: aid }
        }
        pub const ZERO: Self = Principal { public_key: [0u8; 32] };
        pub fn is_zero(&self) -> bool {
            self.public_key == [0u8; 32]
        }
        /// Mirrors `Principal::aid` (the AID and the key coincide in v1).
        pub fn aid(&self) -> &[u8; 32] {
            &self.public_key
        }
    }

    impl core::fmt::Debug for Principal {
        fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            write!(f, "Principal(...)")
        }
    }

    /// IPC capability rights — mirrors `src/ipc/mod.rs`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CapabilityRights {
        pub send: bool,
        pub receive: bool,
        pub delegate: bool,
        pub revoke: bool,
    }

    impl CapabilityRights {
        pub const EMPTY: Self = CapabilityRights {
            send: false,
            receive: false,
            delegate: false,
            revoke: false,
        };
        pub const FULL: Self = CapabilityRights {
            send: true,
            receive: true,
            delegate: true,
            revoke: true,
        };
        pub const SEND_ONLY: Self = CapabilityRights {
            send: true,
            receive: false,
            delegate: false,
            revoke: false,
        };
        pub const RECV_ONLY: Self = CapabilityRights {
            send: false,
            receive: true,
            delegate: false,
            revoke: false,
        };
    }

    /// Interceptor stub. `src/ipc/capability.rs` accepts
    /// `Option<&dyn IpcInterceptor>` in `delegate_capability_with_interceptor`.
    /// The proofs always pass `None`, but the trait must exist so the
    /// type signature resolves and the `use InterceptDecision;` inside
    /// the function body type-checks.
    pub mod interceptor {
        use super::{CapabilityRights, EndpointId, ProcessId};

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum DenyReason {
            Other,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum InterceptDecision {
            Allow,
            Deny(DenyReason),
        }

        pub trait IpcInterceptor: Send + Sync {
            fn on_delegate(
                &self,
                source: ProcessId,
                target: ProcessId,
                endpoint: EndpointId,
                rights: CapabilityRights,
            ) -> InterceptDecision;
        }
    }

    // The proven kernel source is re-exported from `crate::_capability_src`
    // (declared at the crate root below). Declaring `mod capability` here
    // would force `#[path]` resolution through a non-existent `src/ipc/`
    // directory in this crate; keeping the `#[path]` include at the crate
    // root sidesteps that while still letting callers use the expected
    // `crate::ipc::capability::...` import.
    pub use crate::_capability_src as capability;
}

// Proven kernel source, included verbatim. Declared at the crate root so
// `#[path]` resolves against `<crate>/src/`, matching the buddy-/elf-/frame-
// proofs convention. Re-exported through `crate::ipc::capability` above so
// `src/ipc/capability.rs`'s internal `crate::ipc::{...}` imports still
// resolve to this crate's `ipc` stub module.
#[path = "../../../src/ipc/capability.rs"]
pub mod _capability_src;

#[cfg(kani)]
mod proofs {
    use super::ipc::capability::*;
    use super::ipc::{CapabilityRights, EndpointId, ProcessId, MAX_ENDPOINTS};
    extern crate alloc;
    use alloc::boxed::Box;

    // ========================================================================
    // Tier A — `ProcessCapabilities` invariants
    //
    // The inner capability table is a pure state machine with no
    // `&'static mut [...]` dependency. Harnesses exercise it directly.
    // ========================================================================

    /// P3.1 — `verify_access` on a fresh table rejects every endpoint.
    ///
    /// For any symbolic endpoint and symbolic required rights,
    /// `verify_access` on an empty `ProcessCapabilities` returns
    /// `Err(AccessDenied)`. This is the base case that makes the
    /// capability check sound: without a grant, access is denied.
    #[kani::proof]
    fn proof_verify_access_empty_table_denies() {
        let caps = ProcessCapabilities::new(ProcessId::new(1, 0));
        let endpoint = EndpointId(kani::any());
        let required = any_rights();

        assert!(matches!(
            caps.verify_access(endpoint, required),
            Err(CapabilityError::AccessDenied)
        ));
    }

    /// P3.2 — `grant(ep, rights)` followed by `verify_access(ep, rights)`
    /// succeeds. The composition property: a granted capability is
    /// immediately visible to the check.
    #[kani::proof]
    #[kani::unwind(2)]
    fn proof_grant_then_verify_access_succeeds() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));
        let endpoint = EndpointId(kani::any());
        let rights = any_rights();

        caps.grant(endpoint, rights).unwrap();
        assert!(caps.verify_access(endpoint, rights).is_ok());
    }

    /// P3.3 — After `revoke(ep)` succeeds, `verify_access(ep, any_rights)`
    /// returns `Err(AccessDenied)`. Revocation is effective immediately
    /// and leaves no residual rights.
    #[kani::proof]
    #[kani::unwind(2)]
    fn proof_revoke_denies_future_access() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));
        let endpoint = EndpointId(kani::any());
        let rights = any_rights();

        caps.grant(endpoint, rights).unwrap();
        caps.revoke(endpoint).unwrap();

        let check = any_rights();
        assert!(matches!(
            caps.verify_access(endpoint, check),
            Err(CapabilityError::AccessDenied)
        ));
    }

    /// P3.4 — `revoke` on an endpoint the process never held returns
    /// `Err(EndpointNotFound)` and leaves the table unchanged.
    #[kani::proof]
    fn proof_revoke_absent_endpoint_errors() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));
        let endpoint = EndpointId(kani::any());
        let count_before = caps.capability_count();

        assert!(matches!(
            caps.revoke(endpoint),
            Err(CapabilityError::EndpointNotFound)
        ));
        assert_eq!(caps.capability_count(), count_before);
    }

    /// P3.5 — A second `grant` on the same endpoint upgrades the rights
    /// in place and does not increment `count`. This is the existing-
    /// endpoint branch at capability.rs:154-162.
    #[kani::proof]
    #[kani::unwind(2)]
    fn proof_grant_same_endpoint_upgrades_rights() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));
        let endpoint = EndpointId(kani::any());

        caps.grant(endpoint, CapabilityRights::SEND_ONLY).unwrap();
        assert_eq!(caps.capability_count(), 1);

        // Upgrade to FULL — same endpoint, broader rights.
        caps.grant(endpoint, CapabilityRights::FULL).unwrap();
        assert_eq!(caps.capability_count(), 1);

        // verify_access now accepts FULL rights.
        assert!(caps.verify_access(endpoint, CapabilityRights::FULL).is_ok());
    }

    /// P3.6 — `capability_count()` never exceeds the table capacity
    /// (`MAX_CAPS_PER_PROCESS`) across a single grant/revoke. The table
    /// bounds are enforced by the `count >= MAX_CAPS_PER_PROCESS` check in
    /// `grant`; this proof witnesses that the `count` field actually
    /// respects the cap. The bound is read from the source const, so the
    /// proof tracks the capacity automatically.
    #[kani::proof]
    #[kani::unwind(2)]
    fn proof_count_bounded_after_ops() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));
        let endpoint = EndpointId(kani::any());

        // A single grant either succeeds (count == 1) or is irrelevant.
        let _ = caps.grant(endpoint, CapabilityRights::SEND_ONLY);
        assert!(caps.capability_count() as usize <= MAX_CAPS_PER_PROCESS);

        // A revoke never takes count past the cap either.
        let _ = caps.revoke(endpoint);
        assert!(caps.capability_count() as usize <= MAX_CAPS_PER_PROCESS);
    }

    /// P3.7 — When the table is full (`count == MAX_CAPS_PER_PROCESS`) and
    /// the endpoint is not already present, `grant` returns
    /// `Err(CapabilityFull)` without mutating state.
    ///
    /// We construct a full table by granting `MAX_CAPS_PER_PROCESS` distinct
    /// endpoints, then attempt one more grant with a fresh endpoint. The
    /// scan-for-existing loop inside `grant` terminates before the capacity
    /// check only when the endpoint matches an existing entry; the
    /// fresh-endpoint case exercises the capacity-reject branch directly.
    /// Unwind covers the fill loop (`MAX_CAPS_PER_PROCESS` iterations) plus
    /// the full-table scan inside the final rejected grant. The fill count
    /// and fresh-endpoint index are read from the source const, so this
    /// proof can no longer drift out of sync with the table capacity (the
    /// 32→64 bump previously left this harness asserting against 32 and it
    /// failed silently because the suite is not in any commit gate).
    #[kani::proof]
    #[kani::unwind(66)]
    fn proof_grant_at_capacity_rejects_new_endpoint() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));

        // Fill the table with MAX_CAPS_PER_PROCESS distinct endpoints
        // (indices 0..MAX_CAPS_PER_PROCESS).
        for i in 0..MAX_CAPS_PER_PROCESS as u32 {
            caps.grant(EndpointId(i), CapabilityRights::SEND_ONLY).unwrap();
        }
        assert_eq!(caps.capability_count() as usize, MAX_CAPS_PER_PROCESS);

        // A fresh endpoint (index == MAX_CAPS_PER_PROCESS, just past the
        // filled range) is rejected without mutating count.
        assert!(matches!(
            caps.grant(
                EndpointId(MAX_CAPS_PER_PROCESS as u32),
                CapabilityRights::SEND_ONLY
            ),
            Err(CapabilityError::CapabilityFull)
        ));
        assert_eq!(caps.capability_count() as usize, MAX_CAPS_PER_PROCESS);
    }

    // ========================================================================
    // Tier B — `CapabilityManager` cross-process properties
    //
    // Construct a small manager via `Box::leak` on an `alloc::vec::Vec`,
    // analogous to the kernel's `new_for_test_with_capacity` (which is
    // `#[cfg(test)]`-gated, so unavailable to this crate). Slot counts
    // are bounded small for tractability; the proven properties are
    // quantified over state, not state size.
    // ========================================================================

    /// Construct a 4-slot `CapabilityManager` from a leaked `Box<[...]>`,
    /// matching `from_object_slice`'s `&'static mut [Option<ProcessCapabilities>]`
    /// contract.
    fn make_manager(slots: usize) -> Box<CapabilityManager> {
        let mut v: alloc::vec::Vec<Option<ProcessCapabilities>> =
            alloc::vec::Vec::with_capacity(slots);
        for _ in 0..slots {
            v.push(None);
        }
        let boxed: Box<[Option<ProcessCapabilities>]> = v.into_boxed_slice();
        let slice: &'static mut [Option<ProcessCapabilities>] = Box::leak(boxed);
        CapabilityManager::from_object_slice(slice).unwrap()
    }

    /// C-19 — `bind_principal` binds no process to a value the message
    /// sender field reserves (identity.md § Kernel transcribes). For every
    /// 32-byte AID: if it decodes as anything but a Principal (all zero, or
    /// the kernel origin), the bind is `Err(ReservedPrincipal)` and the
    /// process stays unbound; otherwise the bind succeeds and the bound
    /// Principal is exactly that AID. So a process's messages, stamped from
    /// this table, never carry the kernel-origin value.
    ///
    /// Unwind covers: the 32-byte AID comparisons (`memcmp`, 32 iterations,
    /// in `WireSender::decode` and the asserts) and the `make_manager` init
    /// loop (3 iterations).
    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_bind_principal_refuses_reserved_sender_values() {
        let mut mgr = make_manager(3);
        let pid = ProcessId::new(1, 0);
        mgr.register_process(pid).unwrap();

        let aid: [u8; 32] = kani::any();
        let result = mgr.bind_principal(pid, super::ipc::Principal::from_aid(aid));

        match cambios_abi::WireSender::decode(&aid) {
            cambios_abi::WireSender::Principal(_) => {
                assert!(result.is_ok());
                let bound = mgr.get_principal(pid).unwrap();
                assert!(*bound.aid() == aid);
                assert!(*bound.aid() != cambios_abi::KERNEL_ORIGIN_SENDER);
            }
            cambios_abi::WireSender::Unstamped | cambios_abi::WireSender::Kernel => {
                assert!(matches!(result, Err(CapabilityError::ReservedPrincipal)));
                assert!(mgr.get_principal(pid).is_err());
            }
        }
    }

    /// P3.9 — `lookup` (via `verify_access`) rejects any `ProcessId` whose
    /// generation does not match the generation stored when the slot was
    /// registered. Stale references cannot silently target a re-used
    /// slot. Phase 3.2c / ADR-008 § Open Problem 9.
    ///
    /// Unwind covers: `make_manager` init loop (3 iterations) and
    /// `verify_access`'s capability scan (up to `count` iterations, here 1).
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_stale_generation_rejected() {
        let mut mgr = make_manager(3);
        let registered = ProcessId::new(1, 0);
        mgr.register_process(registered).unwrap();
        mgr.grant_capability(registered, EndpointId(5), CapabilityRights::SEND_ONLY)
            .unwrap();

        // Stale ProcessId — same slot, different generation.
        let stale_gen: u32 = kani::any();
        kani::assume(stale_gen != 0);
        let stale = ProcessId::new(1, stale_gen);

        let result = mgr.verify_access(stale, EndpointId(5), CapabilityRights::SEND_ONLY);
        assert!(matches!(result, Err(CapabilityError::ProcessNotFound)));
    }

    /// P3.10 — `delegate_capability` refuses to delegate when the source
    /// does not hold the `delegate` right, returning
    /// `Err(AccessDenied)`. No rights flow to the target.
    ///
    /// Note the error is `AccessDenied`, not `InvalidOperation`: the
    /// `can_delegate` path (capability.rs:219-226) calls `verify_access`
    /// with `required.delegate = true`, which returns `AccessDenied`
    /// when the held cap lacks that bit. The plan's P3.10 line — "source
    /// lacks `delegate` ⇒ `Err(InvalidOperation)`" — was written from the
    /// "delegating-more-than-owned" branch (lines 233-244, which returns
    /// `InvalidOperation`); that's a distinct path. The no-escalation
    /// property is proven separately below.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_delegate_without_delegate_right_denied() {
        let mut mgr = make_manager(3);
        let source = ProcessId::new(1, 0);
        let target = ProcessId::new(2, 0);
        mgr.register_process(source).unwrap();
        mgr.register_process(target).unwrap();

        // Source has send+receive but no delegate.
        let owned = CapabilityRights {
            send: true,
            receive: true,
            delegate: false,
            revoke: false,
        };
        mgr.grant_capability(source, EndpointId(7), owned).unwrap();

        let result = mgr.delegate_capability(source, target, EndpointId(7), owned);
        assert!(matches!(result, Err(CapabilityError::AccessDenied)));

        // Target has not gained any right to EndpointId(7).
        let check = mgr.verify_access(target, EndpointId(7), CapabilityRights::SEND_ONLY);
        assert!(matches!(check, Err(CapabilityError::AccessDenied)));
    }

    /// P3.10b — `delegate_capability` refuses to grant rights the source
    /// does not hold, even when the source has the `delegate` right.
    /// This is the "no-escalation" property from ADR-007 / ADR-000:
    /// delegation is monotone-shrinking, never rights-amplifying.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_delegate_cannot_escalate_rights() {
        let mut mgr = make_manager(3);
        let source = ProcessId::new(1, 0);
        let target = ProcessId::new(2, 0);
        mgr.register_process(source).unwrap();
        mgr.register_process(target).unwrap();

        // Source has send + delegate but NOT receive.
        let owned = CapabilityRights {
            send: true,
            receive: false,
            delegate: true,
            revoke: false,
        };
        mgr.grant_capability(source, EndpointId(7), owned).unwrap();

        // Attempt to delegate send + receive — receive is not owned.
        let attempted = CapabilityRights {
            send: true,
            receive: true,
            delegate: false,
            revoke: false,
        };
        let result = mgr.delegate_capability(source, target, EndpointId(7), attempted);
        assert!(matches!(result, Err(CapabilityError::InvalidOperation)));

        // Target still has no access to EndpointId(7).
        let check = mgr.verify_access(target, EndpointId(7), CapabilityRights::SEND_ONLY);
        assert!(matches!(check, Err(CapabilityError::AccessDenied)));
    }

    /// P3.11 — `revoke_all_for_process` clears every endpoint capability
    /// and every system capability flag in one shot. After the call,
    /// any `verify_access` on any endpoint returns `Err(AccessDenied)`,
    /// and every system-cap query returns `Ok(false)`.
    // Unwind covers the per-process capability-array scan inside
    // `revoke_all_for_process` / `verify_access`, which is
    // `MAX_CAPS_PER_PROCESS` (64) slots wide. Sized as table + headroom,
    // matching P3.7; the prior value (34) was correct for the 32-slot table
    // and silently became insufficient after the 32→64 bump.
    #[kani::proof]
    #[kani::unwind(66)]
    fn proof_revoke_all_clears_endpoints_and_system_caps() {
        let mut mgr = make_manager(3);
        let pid = ProcessId::new(1, 0);
        mgr.register_process(pid).unwrap();
        mgr.grant_capability(pid, EndpointId(10), CapabilityRights::FULL).unwrap();
        mgr.grant_capability(pid, EndpointId(11), CapabilityRights::SEND_ONLY).unwrap();
        mgr.grant_system_capability(pid, CapabilityKind::CreateProcess).unwrap();
        mgr.grant_system_capability(pid, CapabilityKind::CreateChannel).unwrap();
        mgr.grant_system_capability(pid, CapabilityKind::LegacyPortIo).unwrap();
        mgr.grant_system_capability(pid, CapabilityKind::MapFramebuffer).unwrap();
        mgr.grant_system_capability(pid, CapabilityKind::LargeChannel).unwrap();

        let count = mgr.revoke_all_for_process(pid).unwrap();
        assert_eq!(count, 2);

        // Endpoint capabilities gone.
        let ep: u32 = kani::any();
        let probe = mgr.verify_access(pid, EndpointId(ep), CapabilityRights::SEND_ONLY);
        assert!(matches!(probe, Err(CapabilityError::AccessDenied)));

        // All five system-cap flags cleared.
        assert_eq!(
            mgr.has_system_capability(pid, CapabilityKind::CreateProcess).unwrap(),
            false
        );
        assert_eq!(
            mgr.has_system_capability(pid, CapabilityKind::CreateChannel).unwrap(),
            false
        );
        assert_eq!(
            mgr.has_system_capability(pid, CapabilityKind::LegacyPortIo).unwrap(),
            false
        );
        assert_eq!(
            mgr.has_system_capability(pid, CapabilityKind::MapFramebuffer).unwrap(),
            false
        );
        assert_eq!(
            mgr.has_system_capability(pid, CapabilityKind::LargeChannel).unwrap(),
            false
        );
    }

    /// P3.12 — `revoke(holder, endpoint, revoker)` is denied unless the
    /// revoker holds the `revoke` right on `endpoint`, and a denied call
    /// leaves the holder's capability intact. Authority is the `revoke`
    /// right (ADR-007 § "Who can revoke", path 2); the check runs before
    /// any table mutation.
    ///
    /// The revoker's standing is symbolic: either no capability on the
    /// endpoint at all, or one with any combination of send / receive /
    /// delegate and `revoke` clear. No such combination confers revocation
    /// authority.
    ///
    /// Unwind covers: `make_manager` init loop (3 iterations) and the
    /// capability scans in `verify_access` (at most 1 entry per process).
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_revoke_without_revoke_right_rejected() {
        let mut mgr = make_manager(3);
        let holder = ProcessId::new(1, 0);
        let revoker = ProcessId::new(2, 0);
        let endpoint = EndpointId(7);
        mgr.register_process(holder).unwrap();
        mgr.register_process(revoker).unwrap();
        mgr.grant_capability(holder, endpoint, CapabilityRights::SEND_ONLY).unwrap();

        let revoker_has_capability: bool = kani::any();
        if revoker_has_capability {
            let mut rights = any_rights();
            rights.revoke = false;
            mgr.grant_capability(revoker, endpoint, rights).unwrap();
        }

        let result = mgr.revoke(holder, endpoint, revoker);
        assert!(matches!(result, Err(CapabilityError::AccessDenied)));

        // Holder's capability is still present.
        assert!(mgr
            .verify_access(holder, endpoint, CapabilityRights::SEND_ONLY)
            .is_ok());
    }

    /// P3.13 — a process cannot revoke its own capability through this
    /// path, even when it holds the `revoke` right on the endpoint:
    /// `revoke(p, endpoint, p)` returns `Err(AccessDenied)` and the
    /// capability survives. (Self-revocation is process exit's job, via
    /// `revoke_all_for_process`.)
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_revoke_self_rejected() {
        let mut mgr = make_manager(3);
        let holder = ProcessId::new(1, 0);
        let endpoint = EndpointId(7);
        mgr.register_process(holder).unwrap();
        mgr.grant_capability(holder, endpoint, CapabilityRights::FULL).unwrap();

        let result = mgr.revoke(holder, endpoint, holder);
        assert!(matches!(result, Err(CapabilityError::AccessDenied)));

        assert!(mgr
            .verify_access(holder, endpoint, CapabilityRights::FULL)
            .is_ok());
    }

    /// P3.14 — a revoker that holds the `revoke` right on `endpoint`
    /// (its other rights symbolic) removes a different holder's
    /// capability: the call returns `Ok`, the holder's next
    /// `verify_access` is denied, and the revoker's own capability is
    /// untouched. Together with P3.12 this pins the authority rule from
    /// both sides: the `revoke` right is necessary and sufficient.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_revoke_with_revoke_right_removes_capability() {
        let mut mgr = make_manager(3);
        let holder = ProcessId::new(1, 0);
        let revoker = ProcessId::new(2, 0);
        let endpoint = EndpointId(7);
        mgr.register_process(holder).unwrap();
        mgr.register_process(revoker).unwrap();
        mgr.grant_capability(holder, endpoint, CapabilityRights::SEND_ONLY).unwrap();

        let mut revoker_rights = any_rights();
        revoker_rights.revoke = true;
        mgr.grant_capability(revoker, endpoint, revoker_rights).unwrap();

        assert!(mgr.revoke(holder, endpoint, revoker).is_ok());

        // The holder's capability is gone; the revoker's is not.
        assert!(matches!(
            mgr.verify_access(holder, endpoint, CapabilityRights::SEND_ONLY),
            Err(CapabilityError::AccessDenied)
        ));
        assert!(mgr.verify_access(revoker, endpoint, revoker_rights).is_ok());
    }

    // ========================================================================
    // Tier C — endpoint registration (`register_endpoint`)
    //
    // ADR-018: a reserved endpoint admits the AID the manifest names, an
    // unreserved one is first-come.
    // ========================================================================

    /// C-20 — an unreserved endpoint has at most one registrant. For every
    /// endpoint id below `MAX_ENDPOINTS`: once one process has registered
    /// it, a registration by another process is
    /// `Err(HeldByAnother(first))`, the other process holds no right on
    /// the endpoint, and the record and the first process's capability
    /// are as they were. The first process may register it again.
    ///
    /// Unwind covers: the `make_manager` init loop (3 iterations) and the
    /// capability scans (at most one capability each).
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_unreserved_endpoint_admits_one_registrant() {
        let mut mgr = make_manager(3);
        let first = ProcessId::new(1, 0);
        let second = ProcessId::new(2, 0);
        mgr.register_process(first).unwrap();
        mgr.register_process(second).unwrap();

        // Endpoint 0 is nobody's (`proof_endpoint_zero_is_never_registered`).
        let id: u32 = kani::any();
        kani::assume(id != 0 && (id as usize) < MAX_ENDPOINTS);
        let endpoint = EndpointId(id);

        assert!(mgr.register_endpoint(first, endpoint, None).is_ok());

        let takeover = mgr.register_endpoint(second, endpoint, None);
        assert!(matches!(takeover, Err(RegistrationError::HeldByAnother(holder)) if holder == first));
        let any_right = any_rights();
        kani::assume(any_right.send || any_right.receive || any_right.delegate || any_right.revoke);
        assert!(mgr.verify_access(second, endpoint, any_right).is_err());
        assert!(mgr.endpoint_registrant(endpoint) == EndpointRegistrant::Held(first));
        assert!(mgr.verify_access(first, endpoint, SEND_AND_RECEIVE).is_ok());

        assert!(mgr.register_endpoint(first, endpoint, None).is_ok());
        assert!(mgr.endpoint_registrant(endpoint) == EndpointRegistrant::Held(first));
    }

    /// C-20 — a process that is unregistered holds no registration
    /// afterwards, and no other process's record moves. This is the half
    /// of the `EndpointRegistrant` invariant that `unregister_process`
    /// keeps: a record never names a process that is gone, so an
    /// endpoint cannot stay held by nobody.
    ///
    /// Unwind covers: `unregister_process`'s pass over the registrant
    /// table (this crate's `MAX_ENDPOINTS` = 8 iterations).
    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_unregister_frees_every_registration() {
        let mut mgr = make_manager(3);
        let leaving = ProcessId::new(1, 0);
        let staying = ProcessId::new(2, 0);
        mgr.register_process(leaving).unwrap();
        mgr.register_process(staying).unwrap();

        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let c: u32 = kani::any();
        kani::assume(a != 0 && (a as usize) < MAX_ENDPOINTS);
        kani::assume(b != 0 && (b as usize) < MAX_ENDPOINTS);
        kani::assume(c != 0 && (c as usize) < MAX_ENDPOINTS);
        kani::assume(c != a && c != b);
        assert!(mgr.register_endpoint(leaving, EndpointId(a), None).is_ok());
        assert!(mgr.register_endpoint(leaving, EndpointId(b), None).is_ok());
        assert!(mgr.register_endpoint(staying, EndpointId(c), None).is_ok());

        // It reports exactly the endpoints it freed: the caller clears
        // those queues and no other.
        let freed = mgr.unregister_process(leaving).unwrap();
        assert!(freed.contains(EndpointId(a)) && freed.contains(EndpointId(b)));
        assert!(!freed.contains(EndpointId(c)));
        let member: u32 = kani::any();
        assert!(freed.contains(EndpointId(member)) == (member == a || member == b));

        let probe: u32 = kani::any();
        assert!(mgr.endpoint_registrant(EndpointId(probe)) != EndpointRegistrant::Held(leaving));
        assert!(mgr.endpoint_registrant(EndpointId(a)) == EndpointRegistrant::Free);
        assert!(mgr.endpoint_registrant(EndpointId(c)) == EndpointRegistrant::Held(staying));
        // Freed means first-come again.
        assert!(mgr.register_endpoint(staying, EndpointId(a), None).is_ok());
    }

    /// C-20 — a reserved endpoint admits exactly the reservation's AID.
    /// For a caller bound to one AID and every reservation AID:
    /// registration succeeds if and only if the two are equal; when it
    /// fails it is `Err(NotReservationOwner)`, the caller holds no right
    /// on the endpoint and the record is `Free`. A caller with no
    /// Principal bound is refused whatever the reservation. (The caller's
    /// AID is one fixed value: with both sides symbolic the harness took
    /// over five minutes to solve, and the comparison is symmetric.)
    ///
    /// Unwind covers: the 32-byte AID comparisons (`memcmp`, 32
    /// iterations) and the `make_manager` init loop (3 iterations).
    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_reserved_endpoint_admits_only_its_aid() {
        let mut mgr = make_manager(3);
        let caller = ProcessId::new(1, 0);
        let unbound = ProcessId::new(2, 0);
        mgr.register_process(caller).unwrap();
        mgr.register_process(unbound).unwrap();

        let caller_aid = [0x5A_u8; 32];
        assert!(mgr.bind_principal(caller, super::ipc::Principal::from_aid(caller_aid)).is_ok());
        let reserved_aid: [u8; 32] = kani::any();
        let endpoint = EndpointId(5);

        assert!(matches!(
            mgr.register_endpoint(unbound, endpoint, Some(reserved_aid)),
            Err(RegistrationError::NotReservationOwner)
        ));

        let result = mgr.register_endpoint(caller, endpoint, Some(reserved_aid));
        if caller_aid == reserved_aid {
            assert!(result.is_ok());
            assert!(mgr.endpoint_registrant(endpoint) == EndpointRegistrant::Held(caller));
            assert!(mgr.verify_access(caller, endpoint, SEND_AND_RECEIVE).is_ok());
        } else {
            assert!(matches!(result, Err(RegistrationError::NotReservationOwner)));
            assert!(mgr.endpoint_registrant(endpoint) == EndpointRegistrant::Free);
            assert!(mgr.verify_access(caller, endpoint, CapabilityRights::RECV_ONLY).is_err());
        }
    }

    /// C-20 — a registration confers send and receive and nothing else.
    /// For every endpoint id and every set of rights the caller may hold
    /// on it beforehand (none included): after a granted registration its
    /// rights are send and receive plus exactly the `delegate` and
    /// `revoke` it held before. So registering never yields the right to
    /// hand an endpoint on or to revoke another holder, and never narrows
    /// a manifest row's grant.
    ///
    /// Unwind covers: the `make_manager` init loop (2 iterations) and the
    /// capability scans (one capability).
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_registration_confers_send_and_receive_only() {
        let mut mgr = make_manager(2);
        let caller = ProcessId::new(1, 0);
        mgr.register_process(caller).unwrap();

        let id: u32 = kani::any();
        kani::assume(id != 0 && (id as usize) < MAX_ENDPOINTS);
        let endpoint = EndpointId(id);

        let held = any_rights();
        let had_capability: bool = kani::any();
        if had_capability {
            mgr.grant_capability(caller, endpoint, held).unwrap();
        }
        let delegate_before = had_capability && held.delegate;
        let revoke_before = had_capability && held.revoke;

        assert!(mgr.register_endpoint(caller, endpoint, None).is_ok());

        let after = mgr.get_capabilities(caller).unwrap().get(endpoint).unwrap().rights;
        assert!(after.send && after.receive);
        assert!(after.delegate == delegate_before);
        assert!(after.revoke == revoke_before);
    }

    /// C-20 — a queue has one reader: `verify_receive` admits a process
    /// exactly when it holds the receive right on the endpoint and is the
    /// endpoint's registrant. Two processes of one manifest row (a
    /// restarted service and its predecessor) are on any endpoint; the
    /// second holds the receive right its row gives it at spawn. The
    /// first registers the endpoint, and the second may or may not
    /// replace it as registrant. Whichever the record names is admitted
    /// and the other is refused, so the two never both read the queue,
    /// and the registration is what a row's receive grant alone lacks.
    ///
    /// The replacement enters at the effect step
    /// (`install_registrant_for_proof`): through `register_endpoint` it
    /// takes the AID comparison, whose 34-iteration bound on every loop
    /// made this harness 35 million solver variables.
    ///
    /// Unwind covers: the `make_manager` init loop (3 iterations) and
    /// the capability scans (one capability each).
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_receive_admits_only_the_registrant() {
        let mut mgr = make_manager(3);
        let old = ProcessId::new(1, 0);
        let new = ProcessId::new(2, 0);
        let id: u32 = kani::any();
        kani::assume(id != 0 && (id as usize) < MAX_ENDPOINTS);
        let endpoint = EndpointId(id);
        mgr.register_process(old).unwrap();
        mgr.register_process(new).unwrap();
        // What the manifest row gives a process at spawn.
        mgr.grant_capability(new, endpoint, CapabilityRights::RECV_ONLY).unwrap();

        // The right alone does not admit it.
        assert!(mgr.verify_receive(new, endpoint).is_err());
        assert!(mgr.verify_receive(old, endpoint).is_err());

        assert!(mgr.register_endpoint(old, endpoint, None).is_ok());
        let taken_over: bool = kani::any();
        if taken_over {
            assert!(mgr.install_registrant_for_proof(new, endpoint).is_ok());
        }

        let old_reads = mgr.verify_receive(old, endpoint).is_ok();
        let new_reads = mgr.verify_receive(new, endpoint).is_ok();
        assert!(old_reads != new_reads);
        assert!(new_reads == taken_over);
        assert!(old_reads == (mgr.endpoint_registrant(endpoint) == EndpointRegistrant::Held(old)));

        // The registrant without the right is refused too.
        let reader = if taken_over { new } else { old };
        mgr.revoke_capability(reader, endpoint).unwrap();
        assert!(mgr.verify_receive(reader, endpoint).is_err());
    }

    // ========================================================================
    // Tier D — a message's `from` (`sender_endpoint`)
    //
    // ADR-005 § 1: the kernel writes `from`, and it is one of the sender's
    // own registered endpoints or none.
    // ========================================================================

    /// C-22 — endpoint 0 is never registered. For every reservation (none,
    /// or any AID, the caller's own included) the registration is
    /// `Err(SentinelEndpoint)`, the caller holds no right on endpoint 0
    /// and the record stays `Free`. 0 is what `from` carries when a
    /// sender has no endpoint, so it must be nobody's queue.
    ///
    /// Unwind covers: the `make_manager` init loop (2 iterations); the
    /// refusal returns before any AID comparison.
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_endpoint_zero_is_never_registered() {
        let mut mgr = make_manager(2);
        let caller = ProcessId::new(1, 0);
        mgr.register_process(caller).unwrap();
        let caller_aid = [0x5A_u8; 32];
        assert!(mgr.bind_principal(caller, super::ipc::Principal::from_aid(caller_aid)).is_ok());

        let reservation: Option<[u8; 32]> = if kani::any() {
            if kani::any() { Some(caller_aid) } else { Some(kani::any()) }
        } else {
            None
        };
        assert!(matches!(
            mgr.register_endpoint(caller, EndpointId(0), reservation),
            Err(RegistrationError::SentinelEndpoint)
        ));
        assert!(mgr.endpoint_registrant(EndpointId(0)) == EndpointRegistrant::Free);
        let any_right = any_rights();
        kani::assume(any_right.send || any_right.receive || any_right.delegate || any_right.revoke);
        assert!(mgr.verify_access(caller, EndpointId(0), any_right).is_err());
    }

    /// C-22 — the `from` of a message is one of the sender's own
    /// registered endpoints, or none. Two processes each hold one
    /// endpoint (any two distinct ids); the sender also holds a
    /// capability with any rights on the other's. For every endpoint the
    /// sender may name, and for naming none:
    ///
    /// - an `Ok` answer is `NONE` or an endpoint whose registrant is the
    ///   sender, and it is never the other process's endpoint;
    /// - naming none answers the sender's own endpoint;
    /// - naming an endpoint the sender is not the registrant of is
    ///   `Err(AccessDenied)`, whatever capability it holds there;
    /// - a process that has registered nothing gets `NONE`.
    ///
    /// Unwind covers: the `make_manager` init loop (3 iterations) and
    /// the capability scans (at most two capabilities).
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_from_is_the_senders_own_endpoint_or_none() {
        let mut mgr = make_manager(4);
        let sender = ProcessId::new(1, 0);
        let other = ProcessId::new(2, 0);
        let bare = ProcessId::new(3, 0);
        mgr.register_process(sender).unwrap();
        mgr.register_process(other).unwrap();
        mgr.register_process(bare).unwrap();

        let own: u32 = kani::any();
        let theirs: u32 = kani::any();
        kani::assume(own != 0 && (own as usize) < MAX_ENDPOINTS);
        kani::assume(theirs != 0 && (theirs as usize) < MAX_ENDPOINTS);
        kani::assume(own != theirs);
        assert!(mgr.register_endpoint(sender, EndpointId(own), None).is_ok());
        assert!(mgr.register_endpoint(other, EndpointId(theirs), None).is_ok());
        // A capability on an endpoint is not a registration of it.
        mgr.grant_capability(sender, EndpointId(theirs), any_rights()).unwrap();

        // Naming none: the sender's own endpoint.
        let default = mgr.sender_endpoint(sender, None);
        assert!(matches!(default, Ok(from) if from.endpoint() == EndpointId(own)));

        // Naming any endpoint id at all.
        let named = EndpointId(kani::any());
        match mgr.sender_endpoint(sender, Some(named)) {
            Ok(from) => {
                assert!(named == EndpointId(own));
                assert!(from.endpoint() == named);
                assert!(mgr.endpoint_registrant(from.endpoint()) == EndpointRegistrant::Held(sender));
                assert!(!from.is_none());
            }
            Err(e) => {
                assert!(named != EndpointId(own));
                assert!(matches!(e, CapabilityError::AccessDenied));
            }
        }

        // A process with no endpoint has no reply path, and says so.
        let none = mgr.sender_endpoint(bare, None);
        assert!(matches!(none, Ok(from) if from.is_none() && from.endpoint() == EndpointId(0)));
    }

    // ------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------

    /// What a registration confers.
    const SEND_AND_RECEIVE: CapabilityRights = CapabilityRights {
        send: true,
        receive: true,
        delegate: false,
        revoke: false,
    };

    fn any_rights() -> CapabilityRights {
        CapabilityRights {
            send: kani::any(),
            receive: kani::any(),
            delegate: kani::any(),
            revoke: kani::any(),
        }
    }
}
