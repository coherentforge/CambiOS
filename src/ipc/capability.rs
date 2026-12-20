// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Capability-based security manager
//!
//! Enforces fine-grained access control for IPC operations.
//! Each process holds capabilities that grant rights to communicate with endpoints.

use crate::ipc::{ProcessId, EndpointId, CapabilityRights, KernelEndpoint, Principal, MAX_ENDPOINTS};
extern crate alloc;
use alloc::boxed::Box;
use core::fmt;

/// Kinds of capabilities in the CambiOS capability model.
///
/// Distinguishes between IPC endpoint capabilities (the original model)
/// and system capabilities that grant kernel-level operational rights.
/// Endpoint capabilities are stored per-slot in the endpoint capability
/// array; system capabilities are stored as flags in [`ProcessCapabilities`].
///
/// System capability kinds are defined per the ADRs that introduced
/// them: `CreateProcess` (ADR-008 § Migration Path), `CreateChannel`
/// (ADR-005), and `LegacyPortIo` / `MapFramebuffer` / `LargeChannel`
/// (ADR-011) for the graphics stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityKind {
    /// IPC endpoint access with specific rights.
    /// Stored in the per-process endpoint capability array.
    Endpoint,
    /// Right to create new processes (ADR-008 § Migration Path).
    /// Checked at process-creation call sites (handle_spawn,
    /// load_boot_modules) before invoking `ProcessTable::create_process`.
    CreateProcess,
    /// Right to create shared-memory channels (ADR-005).
    /// Checked at `SYS_CHANNEL_CREATE` before allocating channel memory.
    CreateChannel,
    /// Right to access whitelisted ISA legacy I/O ports via
    /// `SYS_PORT_IO` ([ADR-011](docs/adr/011-graphics-architecture-and-scaling.md)).
    /// Currently the whitelist is `0x60` and `0x64` (PS/2 controller). Granted
    /// only to PS/2 input driver boot modules. Without this capability, a
    /// `SYS_PORT_IO` to a non-PCI-BAR port returns `PermissionDenied`.
    /// Reserved for future input-driver landings; not yet checked anywhere.
    LegacyPortIo,
    /// Right to call `SYS_MAP_FRAMEBUFFER` and receive a per-display
    /// framebuffer mapping ([ADR-011](docs/adr/011-graphics-architecture-and-scaling.md)).
    /// Granted to the compositor (pre-GPU) and gpu-driver (post-GPU). Without
    /// this capability the syscall returns `PermissionDenied`. The kernel
    /// holds the physical framebuffer address; userspace never specifies it.
    MapFramebuffer,
    /// Right to allocate channels above the standard `MAX_CHANNEL_PAGES`
    /// envelope per-call ([ADR-011](docs/adr/011-graphics-architecture-and-scaling.md)
    /// — graphics surface buffers can run to hundreds of MiB at 4K HDR).
    /// Reserved for future tier-aware policy enforcement; not yet checked.
    /// Today every process may allocate up to `MAX_CHANNEL_PAGES` (256 MiB).
    LargeChannel,
    /// Right to call `SYS_AUDIT_EMIT_INPUT_FOCUS` (T-7 Phase A,
    /// docs/threat-model.md). Lets the holder write `InputFocusChange`
    /// events into the kernel audit ring on behalf of the input router.
    /// Granted to the compositor at spawn time; required because audit
    /// `emit()` is otherwise kernel-only.
    EmitInputAudit,
    /// Right to attach as the audit ring consumer (gates `SYS_AUDIT_ATTACH`
    /// — replaces the bootstrap-Principal-only check inherited from
    /// [ADR-007](docs/adr/007-capability-revocation-and-telemetry.md) §
    /// "Audit channel boot sequence") and to call `SYS_GET_PROCESS_PRINCIPAL`
    /// for `did:key` resolution of audit-event `subject_pid` fields. Granted
    /// to the `audit-tail` boot module; future kernelvisor / AI-watcher
    /// consumers will hold this cap.
    AuditConsumer,
    /// Right to call `SYS_SET_WALLCLOCK` and republish the kernel's
    /// Unix-seconds baseline ([ADR-022](docs/adr/022-wall-clock-time.md)).
    /// Granted at boot only to `udp-stack` (the day-1 NTP client); future
    /// signed-time / Roughtime / peer-attestation collectors will also
    /// receive it. Without this capability the syscall returns
    /// `PermissionDenied`.
    SetWallclock,
    /// Right to call `SYS_CLUSTER_CREATE` and register a service
    /// cluster ([ADR-027](../../docs/adr/027-service-clusters.md)).
    /// Granted to `init` at boot per ADR-027 § Migration Path step 6
    /// (the boot manifest is the cluster creator). The bootstrap-
    /// Principal-equivalent path also accepts cluster_create until
    /// the policy service mediates the grant.
    CreateCluster,
    /// Right to call `SYS_CLUSTER_REVOKE` against a cluster the
    /// holder is a member of ([ADR-027](../../docs/adr/027-service-clusters.md)
    /// Decision 2). Promoted at member-join time per the cluster's
    /// policy — typically only the coordinator role holds this (e.g.
    /// the compositor in the rendering limb). The cluster's creator
    /// can call `SYS_CLUSTER_REVOKE` without holding this cap; this
    /// kind covers the non-creator authority path.
    ClusterRevoke,
    /// Right to walk the full-disk-encryption unlock flow:
    /// `SYS_READ_VOLUME_HEADER` + `SYS_INSTALL_MASTER_KEY`
    /// ([ADR-032](../../docs/adr/032-full-disk-encryption-below-substrate.md)).
    /// Replaces those handlers' bootstrap-Principal-equality gates —
    /// the ADR-018 cutover gives fde-mount its own derived AID, so
    /// "caller is the operator" stops being true for the one service
    /// whose job this is (bootstrap-equality sweep, 2026-07-16; same
    /// migration shape as `AuditConsumer` replacing the bootstrap-only
    /// `SYS_AUDIT_ATTACH` check per ADR-023). Granted to `fde-mount`
    /// by name during coexistence and via the boot manifest after
    /// cutover.
    UnlockVolume,
}

/// Errors from capability operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityError {
    ProcessNotFound,
    EndpointNotFound,
    AccessDenied,
    CapabilityFull,
    InvalidOperation,
    /// `bind_principal` was given one of the two values the message sender
    /// field reserves (zero, or the kernel origin); see
    /// `cambios_abi::WireSender::is_bindable_aid`.
    ReservedPrincipal,
}

impl fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::ProcessNotFound => write!(f, "Process not found"),
            Self::EndpointNotFound => write!(f, "Endpoint not found"),
            Self::AccessDenied => write!(f, "Access denied"),
            Self::CapabilityFull => write!(f, "Process capability table full"),
            Self::InvalidOperation => write!(f, "Invalid capability operation"),
            Self::ReservedPrincipal => write!(f, "Principal value is reserved"),
        }
    }
}

/// A single capability grant: rights to an endpoint
#[derive(Debug, Clone, Copy)]
pub struct Capability {
    /// Target endpoint
    pub endpoint: EndpointId,
    /// Rights granted
    pub rights: CapabilityRights,
}

/// SCAFFOLDING: 64 capabilities per process. Bounded set for verification;
/// cache-line-friendly linear scan. Bumped 32 → 64 in lockstep with
/// `MAX_ENDPOINTS` at A-v.d.3 (the boot manifest grants one cap per
/// endpoint, so the two must match or trailing endpoints silently fail
/// their grant — the original fde-mount=32 IPC bug). Full rationale in
/// docs/ASSUMPTIONS.md.
/// Replace when: the policy service / audit consumer exhausts 64.
#[cfg(not(kani))]
pub const MAX_CAPS_PER_PROCESS: usize = 64;

/// SCAFFOLDING: 16-slot capability table under Kani, for proof tractability.
/// `verification/capability-proofs` P3.7 symbolically fills a full table, and
/// `grant`'s per-call scan makes that ~O(N²); at the production 64 the CBMC
/// formula exhausts CI-runner memory (the first Tier B run OOM'd). The proven
/// property — a full table rejects further grants — is size-independent, so 16
/// proves the same guarantee. Mirrors `frame_allocator::MAX_FRAMES`'s
/// `cfg(kani)` shrink; full rationale in docs/ASSUMPTIONS.md.
/// Replace when: never independently — tracks the `cfg(not(kani))` value above.
#[cfg(kani)]
pub const MAX_CAPS_PER_PROCESS: usize = 16;

/// Capability table for a single process. Holds up to
/// [`MAX_CAPS_PER_PROCESS`] capabilities in a fixed inline array.
#[derive(Debug, Clone, Copy)]
pub struct ProcessCapabilities {
    /// Process ID
    pub process_id: ProcessId,
    /// Capabilities held by this process
    capabilities: [Option<Capability>; MAX_CAPS_PER_PROCESS],
    /// Number of active capabilities
    count: u8,
    /// Cryptographic identity bound to this process.
    /// Set by the kernel at spawn from the manifest row (ADR-018) —
    /// there is no userspace binding syscall. Once bound, cannot be
    /// rebound without explicit unbind (prevents identity theft).
    principal: Option<Principal>,
    /// The first endpoint this process registered: the `from` of its
    /// messages when it names none (ADR-005 § 1). `None` until its first
    /// granted registration. Read only through
    /// [`CapabilityManager::sender_endpoint`], which also checks that the
    /// process is still that endpoint's registrant.
    first_endpoint: Option<EndpointId>,
    /// Reply rights (ADR-005 § 1): the endpoints this process may send to
    /// without a send grant, because each one's registrant has written to
    /// an endpoint this process holds.
    ///
    /// Invariant, kept by `CapabilityManager`: the bit for endpoint E is
    /// set only if E's current registrant has enqueued a message to an
    /// endpoint this process was the registrant of, since becoming E's
    /// registrant. [`CapabilityManager::note_user_enqueue`] is the only
    /// writer that sets a bit; every change of an endpoint's registrant
    /// clears that endpoint's bit in every process. Empty in a new table,
    /// so it is not inherited and does not survive slot reuse.
    reply_rights: EndpointSet,
    /// System capability: can this process create new processes?
    /// ADR-008 § Migration Path. Checked at process-creation call sites
    /// before invoking `ProcessTable::create_process`.
    create_process: bool,
    /// System capability: can this process create shared-memory channels?
    /// ADR-005. Checked at `SYS_CHANNEL_CREATE`.
    create_channel: bool,
    /// System capability: can this process access whitelisted ISA legacy
    /// I/O ports (PS/2 controller, etc.) via `SYS_PORT_IO`?
    /// ADR-011. Reserved for future input-driver work.
    legacy_port_io: bool,
    /// System capability: can this process map a Limine-reported
    /// framebuffer via `SYS_MAP_FRAMEBUFFER`?
    /// ADR-011. Granted to the compositor/gpu-driver.
    map_framebuffer: bool,
    /// System capability: can this process allocate channels above the
    /// standard per-call envelope?
    /// ADR-011. Reserved for future tier-aware policy.
    large_channel: bool,
    /// System capability: can this process write `InputFocusChange`
    /// events into the kernel audit ring via `SYS_AUDIT_EMIT_INPUT_FOCUS`?
    /// T-7 Phase A. Granted to the compositor (sole emitter today).
    emit_input_audit: bool,
    /// System capability: can this process attach as the audit ring
    /// consumer and resolve `subject_pid`s to Principals? Granted to the
    /// `audit-tail` boot module; gates `SYS_AUDIT_ATTACH` and
    /// `SYS_GET_PROCESS_PRINCIPAL`.
    audit_consumer: bool,
    /// System capability: can this process republish the kernel's wall-clock
    /// baseline via `SYS_SET_WALLCLOCK` ([ADR-022](docs/adr/022-wall-clock-time.md))?
    /// Granted at boot only to `udp-stack` (day-1 NTP setter). Without this
    /// capability the syscall returns `PermissionDenied`.
    set_wallclock: bool,
    /// System capability: can this process call `SYS_CLUSTER_CREATE`
    /// ([ADR-027](../../docs/adr/027-service-clusters.md))? Granted to
    /// `init` at boot per ADR-027 § Migration Path step 6.
    create_cluster: bool,
    /// System capability: can this process call `SYS_CLUSTER_REVOKE`
    /// on a cluster it is a member of? Promoted at member-join per
    /// the cluster's policy (typically only the coordinator role).
    /// Cluster creators can revoke without this cap.
    cluster_revoke: bool,
    /// System capability: can this process walk the FDE unlock flow
    /// (`SYS_READ_VOLUME_HEADER` + `SYS_INSTALL_MASTER_KEY`)?
    /// ADR-032; granted to `fde-mount` only.
    unlock_volume: bool,
}

impl ProcessCapabilities {
    /// Create a new empty capability table
    pub fn new(process_id: ProcessId) -> Self {
        ProcessCapabilities {
            process_id,
            capabilities: [None; MAX_CAPS_PER_PROCESS],
            count: 0,
            principal: None,
            first_endpoint: None,
            reply_rights: EndpointSet::EMPTY,
            create_process: false,
            create_channel: false,
            legacy_port_io: false,
            map_framebuffer: false,
            large_channel: false,
            emit_input_audit: false,
            audit_consumer: false,
            set_wallclock: false,
            create_cluster: false,
            cluster_revoke: false,
            unlock_volume: false,
        }
    }

    /// Grant a capability to this process
    pub fn grant(&mut self, endpoint: EndpointId, rights: CapabilityRights) -> Result<(), CapabilityError> {
        // Check if already has this endpoint (invariant: no duplicates in 0..count).
        // This scan MUST come before the capacity check so that updating an
        // existing endpoint's rights succeeds even when the table is full.
        for i in 0..self.count as usize {
            if let Some(cap) = self.capabilities[i] {
                if cap.endpoint == endpoint {
                    // Update existing
                    self.capabilities[i] = Some(Capability { endpoint, rights });
                    return Ok(());
                }
            }
        }

        if self.count as usize >= MAX_CAPS_PER_PROCESS {
            return Err(CapabilityError::CapabilityFull);
        }

        // Add new capability (relies on invariant: no Some exists beyond count)
        self.capabilities[self.count as usize] = Some(Capability { endpoint, rights });
        self.count += 1;
        Ok(())
    }

    /// Revoke a capability
    pub fn revoke(&mut self, endpoint: EndpointId) -> Result<(), CapabilityError> {
        for i in 0..self.count as usize {
            if let Some(cap) = self.capabilities[i] {
                if cap.endpoint == endpoint {
                    // Swap with last element and decrement (order doesn't matter for linear search)
                    if i != (self.count as usize - 1) {
                        self.capabilities[i] = self.capabilities[(self.count - 1) as usize];
                    }
                    self.capabilities[(self.count - 1) as usize] = None;
                    self.count -= 1;
                    return Ok(());
                }
            }
        }
        Err(CapabilityError::EndpointNotFound)
    }

    /// Check if process has specific rights to an endpoint
    pub fn verify_access(&self, endpoint: EndpointId, required: CapabilityRights) -> Result<(), CapabilityError> {
        for i in 0..self.count as usize {
            if let Some(cap) = self.capabilities[i] {
                if cap.endpoint == endpoint {
                    // Check all required rights are present
                    if required.send && !cap.rights.send {
                        return Err(CapabilityError::AccessDenied);
                    }
                    if required.receive && !cap.rights.receive {
                        return Err(CapabilityError::AccessDenied);
                    }
                    if required.delegate && !cap.rights.delegate {
                        return Err(CapabilityError::AccessDenied);
                    }
                    if required.revoke && !cap.rights.revoke {
                        return Err(CapabilityError::AccessDenied);
                    }
                    return Ok(());
                }
            }
        }
        Err(CapabilityError::AccessDenied)
    }

    /// Check if this process can delegate rights to an endpoint
    /// (used internally by CapabilityManager)
    fn can_delegate(&self, endpoint: EndpointId, requested_rights: CapabilityRights) -> Result<(), CapabilityError> {
        // Verify we have delegate right
        self.verify_access(endpoint, CapabilityRights {
            send: false,
            receive: false,
            delegate: true,
            revoke: false,
        })?;

        // Can't delegate more rights than we have
        for i in 0..self.count as usize {
            if let Some(cap) = self.capabilities[i] {
                if cap.endpoint == endpoint {
                    // Check delegating <= owned
                    if requested_rights.send && !cap.rights.send {
                        return Err(CapabilityError::InvalidOperation);
                    }
                    if requested_rights.receive && !cap.rights.receive {
                        return Err(CapabilityError::InvalidOperation);
                    }
                    if requested_rights.delegate && !cap.rights.delegate {
                        return Err(CapabilityError::InvalidOperation);
                    }
                    if requested_rights.revoke && !cap.rights.revoke {
                        return Err(CapabilityError::InvalidOperation);
                    }
                    return Ok(());
                }
            }
        }
        Err(CapabilityError::EndpointNotFound)
    }

    /// Get capability for an endpoint (read-only)
    pub fn get(&self, endpoint: EndpointId) -> Option<Capability> {
        for i in 0..self.count as usize {
            if let Some(cap) = self.capabilities[i] {
                if cap.endpoint == endpoint {
                    return Some(cap);
                }
            }
        }
        None
    }

    /// List all capabilities held by this process
    pub fn list(&self) -> &[Option<Capability>; MAX_CAPS_PER_PROCESS] {
        &self.capabilities
    }

    /// Count of active capabilities
    pub fn capability_count(&self) -> u8 {
        self.count
    }

    /// Grant a system capability.
    ///
    /// Endpoint capabilities use [`Self::grant`]; this method handles
    /// non-endpoint capability kinds (`CreateProcess`, `CreateChannel`,
    /// and the GUI capabilities).
    pub fn grant_system(&mut self, kind: CapabilityKind) {
        match kind {
            CapabilityKind::CreateProcess => self.create_process = true,
            CapabilityKind::CreateChannel => self.create_channel = true,
            CapabilityKind::LegacyPortIo => self.legacy_port_io = true,
            CapabilityKind::MapFramebuffer => self.map_framebuffer = true,
            CapabilityKind::LargeChannel => self.large_channel = true,
            CapabilityKind::EmitInputAudit => self.emit_input_audit = true,
            CapabilityKind::AuditConsumer => self.audit_consumer = true,
            CapabilityKind::SetWallclock => self.set_wallclock = true,
            CapabilityKind::CreateCluster => self.create_cluster = true,
            CapabilityKind::ClusterRevoke => self.cluster_revoke = true,
            CapabilityKind::UnlockVolume => self.unlock_volume = true,
            CapabilityKind::Endpoint => {}
        }
    }

    /// Check whether this process holds a system capability.
    pub fn has_system(&self, kind: CapabilityKind) -> bool {
        match kind {
            CapabilityKind::CreateProcess => self.create_process,
            CapabilityKind::CreateChannel => self.create_channel,
            CapabilityKind::LegacyPortIo => self.legacy_port_io,
            CapabilityKind::MapFramebuffer => self.map_framebuffer,
            CapabilityKind::LargeChannel => self.large_channel,
            CapabilityKind::EmitInputAudit => self.emit_input_audit,
            CapabilityKind::AuditConsumer => self.audit_consumer,
            CapabilityKind::SetWallclock => self.set_wallclock,
            CapabilityKind::CreateCluster => self.create_cluster,
            CapabilityKind::ClusterRevoke => self.cluster_revoke,
            CapabilityKind::UnlockVolume => self.unlock_volume,
            CapabilityKind::Endpoint => false,
        }
    }

    /// Revoke a system capability.
    pub fn revoke_system(&mut self, kind: CapabilityKind) {
        match kind {
            CapabilityKind::CreateProcess => self.create_process = false,
            CapabilityKind::CreateChannel => self.create_channel = false,
            CapabilityKind::LegacyPortIo => self.legacy_port_io = false,
            CapabilityKind::MapFramebuffer => self.map_framebuffer = false,
            CapabilityKind::LargeChannel => self.large_channel = false,
            CapabilityKind::EmitInputAudit => self.emit_input_audit = false,
            CapabilityKind::AuditConsumer => self.audit_consumer = false,
            CapabilityKind::SetWallclock => self.set_wallclock = false,
            CapabilityKind::CreateCluster => self.create_cluster = false,
            CapabilityKind::ClusterRevoke => self.cluster_revoke = false,
            CapabilityKind::UnlockVolume => self.unlock_volume = false,
            CapabilityKind::Endpoint => {}
        }
    }
}

/// Witness that a process has its Principal bound (ADR-018 § 5).
///
/// The only constructor is the success path of
/// [`CapabilityManager::bind_principal`], and the type is neither `Clone`
/// nor `Copy`, so holding one means that call returned `Ok` for this
/// process and the value has not been spent. `Scheduler::admit` consumes
/// it to move a task from `Created` to `Ready`, and refuses a witness
/// whose process is not the task's own. Binding is the last step of
/// `manifest::install_manifest_row` and of init's creation at boot, so a
/// witness reached through either also means the grants went in first.
///
/// The `ProcessId` carries its slot's generation: a witness for an earlier
/// occupant of a process slot does not match a later one.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "an unspent witness leaves its task Created: admit it or discard the task"]
pub struct IdentityBound {
    process_id: ProcessId,
}

impl IdentityBound {
    /// The process whose Principal was bound.
    pub fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// A witness for scheduler unit tests, which have no capability
    /// manager. Test-only: production code has no way to mint one.
    #[cfg(test)]
    pub fn for_test(process_id: ProcessId) -> Self {
        Self { process_id }
    }
}

/// Who holds an endpoint's registration.
///
/// The record behind "first-come" for an endpoint the manifest does not
/// reserve (ADR-018 § 3): while it is `Held`, a registration of that
/// endpoint by any other process is refused. For a reserved endpoint the
/// reservation decides who may register, and a later process of the same
/// AID replaces the record. Reserved or not, the process the record names
/// is the endpoint's one reader ([`CapabilityManager::verify_receive`])
/// and the only process that may name it as a message's `from`
/// ([`CapabilityManager::sender_endpoint`]).
///
/// Invariant: `Held(p)` implies `p` is registered with this manager.
/// [`CapabilityManager::register_endpoint`] is the only writer of `Held`
/// and requires it; [`CapabilityManager::unregister_process`] frees every
/// record of the process it removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointRegistrant {
    /// No process holds the registration.
    Free,
    /// This process registered the endpoint, has not exited, and has not
    /// been replaced by a later process of the same reservation.
    Held(ProcessId),
}

/// The `from` field of a message a process sends: one of the sender's own
/// registered endpoints, or none.
///
/// The field is private and the only constructor besides [`Self::NONE`]
/// is [`CapabilityManager::sender_endpoint`], which returns an endpoint
/// only when the sender is its registrant. So a message built from this
/// value never names an endpoint its sender does not hold: a receiver
/// that answers `from` reaches the sender or nobody.
///
/// Endpoint 0 is the encoding of "none" on the wire. No process can
/// register it ([`RegistrationError::SentinelEndpoint`]), so the two
/// meanings cannot collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FromEndpoint(EndpointId);

impl FromEndpoint {
    /// The sender has no endpoint to be answered on.
    pub const NONE: Self = FromEndpoint(EndpointId(0));

    /// The value written into the message.
    pub fn endpoint(self) -> EndpointId {
        self.0
    }

    /// True when there is no endpoint to answer.
    pub fn is_none(self) -> bool {
        self.0 == Self::NONE.0
    }
}

/// Why [`CapabilityManager::verify_send`] allowed a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendBasis {
    /// The sender's capability table grants send on the endpoint.
    Grant,
    /// The endpoint's registrant has written to the sender (ADR-005 § 1,
    /// the reply right).
    ReplyRight,
}

/// ARCHITECTURAL: words in an [`EndpointSet`], one bit per endpoint.
/// Derived from `MAX_ENDPOINTS`, not a bound of its own: the set grows
/// when the endpoint space does.
const ENDPOINT_SET_WORDS: usize = MAX_ENDPOINTS.div_ceil(u64::BITS as usize);

/// A set of endpoint ids below `MAX_ENDPOINTS`, one bit each.
///
/// An id that is not below `MAX_ENDPOINTS` is never a member: `insert`
/// ignores it and `contains` answers false, so no caller indexes outside
/// the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointSet([u64; ENDPOINT_SET_WORDS]);

impl EndpointSet {
    /// The set with no members.
    pub const EMPTY: Self = EndpointSet([0; ENDPOINT_SET_WORDS]);

    /// The word and the bit within it that hold `endpoint`, or `None` for
    /// an id that is not below `MAX_ENDPOINTS`.
    fn position(endpoint: EndpointId) -> Option<(usize, u64)> {
        let index = endpoint.0 as usize;
        if index >= MAX_ENDPOINTS {
            return None;
        }
        Some((index / u64::BITS as usize, 1u64 << (index % u64::BITS as usize)))
    }

    /// Add `endpoint`. An id that is not an endpoint is not added.
    pub fn insert(&mut self, endpoint: EndpointId) {
        if let Some((word, bit)) = Self::position(endpoint) {
            self.0[word] |= bit;
        }
    }

    /// Remove `endpoint`, if it is a member.
    pub fn remove(&mut self, endpoint: EndpointId) {
        if let Some((word, bit)) = Self::position(endpoint) {
            self.0[word] &= !bit;
        }
    }

    /// Whether `endpoint` is a member.
    pub fn contains(&self, endpoint: EndpointId) -> bool {
        match Self::position(endpoint) {
            Some((word, bit)) => self.0[word] & bit != 0,
            None => false,
        }
    }

    /// Whether the set has no members. Bounded by `ENDPOINT_SET_WORDS`.
    ///
    /// This and [`Self::subtract`] index the words in a counted loop.
    /// The iterator-adapter forms (`all`, `zip`) do the same work and
    /// cost the capability proofs about twice the solver state for
    /// every registration a harness performs (measured 2026-12-15).
    pub fn is_empty(&self) -> bool {
        let mut word = 0;
        while word < ENDPOINT_SET_WORDS {
            if self.0[word] != 0 {
                return false;
            }
            word += 1;
        }
        true
    }

    /// Remove every member of `other`. Bounded by `ENDPOINT_SET_WORDS`.
    pub fn subtract(&mut self, other: &EndpointSet) {
        let mut word = 0;
        while word < ENDPOINT_SET_WORDS {
            self.0[word] &= !other.0[word];
            word += 1;
        }
    }

    /// The members in ascending order. Bounded by `MAX_ENDPOINTS`.
    pub fn iter(&self) -> impl Iterator<Item = EndpointId> + '_ {
        (0..MAX_ENDPOINTS as u32)
            .map(EndpointId)
            .filter(move |endpoint| self.contains(*endpoint))
    }
}

/// Why [`CapabilityManager::register_endpoint`] refused. Every variant is
/// a denial: the caller received no capability and no record changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationError {
    /// The endpoint id is not below `MAX_ENDPOINTS`.
    EndpointOutOfRange,
    /// Endpoint 0: the value a message's `from` carries when its sender
    /// has no endpoint ([`FromEndpoint::NONE`]). Nobody may hold it, or a
    /// reply to "nobody" would be delivered to somebody.
    SentinelEndpoint,
    /// The manifest reserves the endpoint for an AID that is not the
    /// caller's (or the caller has no Principal bound).
    NotReservationOwner,
    /// The endpoint is unreserved and this other process holds it.
    HeldByAnother(ProcessId),
    /// The caller is not registered, or its capability table is full.
    Capability(CapabilityError),
}

/// Global capability manager for the system
///
/// Tracks capabilities for all processes. Central policy enforcement point.
///
/// Slot storage is a `&'static mut [Option<ProcessCapabilities>]` slice
/// backed by the kernel object table region (see
/// `memory::object_table::init`). The slice length equals
/// `config::num_slots()`, computed at boot from the active tier policy.
pub struct CapabilityManager {
    /// Capability tables for processes (process ID maps to index)
    process_caps: &'static mut [Option<ProcessCapabilities>],
    /// Number of active processes with capabilities
    process_count: u16,
    /// The registrant of each endpoint, indexed by endpoint id. Sized by
    /// `MAX_ENDPOINTS`: ARCHITECTURAL lockstep, not an independent bound
    /// (an endpoint that exists has exactly one record). Kept here so
    /// that the first-come decision, the grant and the record are one
    /// step under `CAPABILITY_MANAGER`.
    registrants: [EndpointRegistrant; MAX_ENDPOINTS],
}

impl CapabilityManager {
    /// Construct a capability manager backed by an already-initialized
    /// slice from the kernel object table region.
    ///
    /// The slice must have every slot pre-initialized to `None`
    /// (which `object_table::init` guarantees). The returned
    /// `Box<Self>` header lives on the kernel heap; the slot storage
    /// lives in the object table region.
    pub fn from_object_slice(
        process_caps: &'static mut [Option<ProcessCapabilities>],
    ) -> Option<Box<Self>> {
        Some(Box::new(CapabilityManager {
            process_caps,
            process_count: 0,
            registrants: [EndpointRegistrant::Free; MAX_ENDPOINTS],
        }))
    }

    /// Number of slots in the capability table (equal to `config::num_slots()`).
    #[inline]
    pub fn capacity(&self) -> usize {
        self.process_caps.len()
    }

    /// Test-only constructor that allocates a host-side `Vec` of the
    /// given size and leaks it into a `'static` slice. Only usable in
    /// host unit tests and fuzz harnesses; the kernel path always goes
    /// through [`from_object_slice`].
    #[cfg(any(test, fuzzing))]
    pub(crate) fn new_for_test() -> Box<Self> {
        Self::new_for_test_with_capacity(32)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn new_for_test_with_capacity(num_slots: usize) -> Box<Self> {
        let mut v: alloc::vec::Vec<Option<ProcessCapabilities>> =
            alloc::vec::Vec::with_capacity(num_slots);
        for _ in 0..num_slots {
            v.push(None);
        }
        let boxed: Box<[Option<ProcessCapabilities>]> = v.into_boxed_slice();
        let slice: &'static mut [Option<ProcessCapabilities>] = Box::leak(boxed);
        Box::new(CapabilityManager {
            process_caps: slice,
            process_count: 0,
            registrants: [EndpointRegistrant::Free; MAX_ENDPOINTS],
        })
    }

    /// Look up a process's capability table by ProcessId, with
    /// generation validation.
    ///
    /// Returns `InvalidOperation` if the slot index is out of range,
    /// `ProcessNotFound` if the slot is empty or if the caller's
    /// generation doesn't match (stale reference).
    fn lookup(&self, process_id: ProcessId) -> Result<&ProcessCapabilities, CapabilityError> {
        let slot = process_id.slot() as usize;
        if slot >= self.process_caps.len() {
            return Err(CapabilityError::InvalidOperation);
        }
        let caps = self.process_caps[slot]
            .as_ref()
            .ok_or(CapabilityError::ProcessNotFound)?;
        // Generation check: reject stale ProcessId references
        if caps.process_id != process_id {
            return Err(CapabilityError::ProcessNotFound);
        }
        Ok(caps)
    }

    /// Mutable variant of [`Self::lookup`].
    fn lookup_mut(&mut self, process_id: ProcessId) -> Result<&mut ProcessCapabilities, CapabilityError> {
        let slot = process_id.slot() as usize;
        if slot >= self.process_caps.len() {
            return Err(CapabilityError::InvalidOperation);
        }
        let caps = self.process_caps[slot]
            .as_mut()
            .ok_or(CapabilityError::ProcessNotFound)?;
        if caps.process_id != process_id {
            return Err(CapabilityError::ProcessNotFound);
        }
        Ok(caps)
    }

    /// Register a new process in the capability system
    pub fn register_process(&mut self, process_id: ProcessId) -> Result<(), CapabilityError> {
        if process_id.slot() as usize >= self.process_caps.len() {
            return Err(CapabilityError::InvalidOperation);
        }

        if self.process_caps[process_id.slot() as usize].is_some() {
            return Err(CapabilityError::InvalidOperation); // Already registered
        }

        self.process_caps[process_id.slot() as usize] = Some(ProcessCapabilities::new(process_id));
        self.process_count += 1;
        Ok(())
    }

    /// Unregister a process: drop its capability table and free every
    /// endpoint registration it holds.
    ///
    /// Returns the endpoints it freed: the ones this process was the
    /// registrant of at this moment. Their queues held messages addressed
    /// to it, and the caller clears exactly those. An endpoint this
    /// process once registered and a later process of the same manifest
    /// row has since taken over is not in the set: its queue is the later
    /// process's now.
    pub fn unregister_process(&mut self, process_id: ProcessId) -> Result<EndpointSet, CapabilityError> {
        // Verify generation before clearing the slot
        let _ = self.lookup(process_id)?;
        self.process_caps[process_id.slot() as usize] = None;
        self.process_count -= 1;
        // Keeps the `EndpointRegistrant` invariant: no record names a
        // process that is no longer registered. Bounded by MAX_ENDPOINTS.
        let mut freed = EndpointSet::EMPTY;
        for (index, record) in self.registrants.iter_mut().enumerate() {
            if *record == EndpointRegistrant::Held(process_id) {
                *record = EndpointRegistrant::Free;
                freed.insert(EndpointId(index as u32));
            }
        }
        // Each freed endpoint has lost its registrant: nobody keeps a
        // right to answer a process that is gone, so the next process to
        // register one of these numbers is not written to by services its
        // predecessor spoke to.
        self.drop_reply_rights_to(&freed);
        Ok(freed)
    }

    /// Clear, in every process, the reply right for each endpoint in
    /// `endpoints`. Called whenever those endpoints' registrant changes.
    /// One pass over the process table, bounded by its length.
    fn drop_reply_rights_to(&mut self, endpoints: &EndpointSet) {
        if endpoints.is_empty() {
            return;
        }
        let mut slot = 0;
        while slot < self.process_caps.len() {
            if let Some(caps) = self.process_caps[slot].as_mut() {
                caps.reply_rights.subtract(endpoints);
            }
            slot += 1;
        }
    }

    /// `SYS_REGISTER_ENDPOINT`'s decision and its effect, as one step.
    ///
    /// `reserved_for` is the manifest's reservation of `endpoint`
    /// (`ENDPOINT_RESERVATIONS.owner`, ADR-018): `Some(aid)` admits only
    /// a caller bound to that AID; `None` is an unreserved endpoint,
    /// which is first-come: the caller is admitted when no other
    /// registered process holds it. A process may register its own
    /// endpoint again.
    ///
    /// On `Ok` the caller is the endpoint's registrant and holds send and
    /// receive on it, added to whatever rights it already held there (a
    /// manifest row's grant is not narrowed by registering). Registration
    /// confers neither `delegate` nor `revoke`: a process that registers
    /// an endpoint may use it, and may not hand it on or take it from
    /// anyone. On `Err` nothing changed: the check runs before the grant,
    /// and the record is written only after the grant succeeded.
    ///
    /// A reserved endpoint has one registrant at a time as well. A second
    /// process bound to the reservation's AID (a restarted service whose
    /// predecessor is not reaped yet) replaces the record; the process it
    /// replaces can no longer receive on the endpoint
    /// ([`Self::verify_receive`]) or name it as its `from`
    /// ([`Self::sender_endpoint`]).
    ///
    /// Before 2026-12-14 the unreserved arm had no check, so any process
    /// could register an endpoint another live process was receiving on,
    /// gain the right to read its queue, and have that queue cleared.
    /// Before 2026-12-15 the grant was every right, `delegate` and
    /// `revoke` included, which no caller had asked for and no manifest
    /// row had declared (sandbox review R11).
    ///
    /// Deferred: an exiting process's registrations outlive its parent's wake.
    /// Why: `reap_process` drops the capability table after the wake, an
    /// order ADR-019 § Reap-path lock order fixes; no caller sees the gap.
    /// Revisit when: a process that registers an unreserved endpoint is
    /// respawned by a parent that waits on it. Such a child can be
    /// refused for the instant between the two steps. The regression
    /// probe holds the only unreserved endpoint today and is not
    /// respawned.
    pub fn register_endpoint(
        &mut self,
        process_id: ProcessId,
        endpoint: EndpointId,
        reserved_for: Option<[u8; 32]>,
    ) -> Result<(), RegistrationError> {
        self.registration_decision(process_id, endpoint, reserved_for)?;
        self.install_registrant(process_id, endpoint)
    }

    /// The decision half of [`Self::register_endpoint`]: whether
    /// `process_id` may become `endpoint`'s registrant. Reads only.
    fn registration_decision(
        &self,
        process_id: ProcessId,
        endpoint: EndpointId,
        reserved_for: Option<[u8; 32]>,
    ) -> Result<(), RegistrationError> {
        if endpoint == FromEndpoint::NONE.endpoint() {
            return Err(RegistrationError::SentinelEndpoint);
        }
        let index = endpoint.0 as usize;
        let Some(record) = self.registrants.get(index).copied() else {
            return Err(RegistrationError::EndpointOutOfRange);
        };
        let caps = self.lookup(process_id).map_err(RegistrationError::Capability)?;
        match reserved_for {
            Some(owner_aid) => {
                let caller_is_owner = caps
                    .principal
                    .map(|principal| principal.aid() == &owner_aid)
                    .unwrap_or(false);
                if !caller_is_owner {
                    return Err(RegistrationError::NotReservationOwner);
                }
            }
            None => match record {
                EndpointRegistrant::Free => {}
                EndpointRegistrant::Held(holder) if holder == process_id => {}
                EndpointRegistrant::Held(holder) => {
                    return Err(RegistrationError::HeldByAnother(holder));
                }
            },
        }
        Ok(())
    }

    /// The effect half of [`Self::register_endpoint`]: the grant, the
    /// registrant record, and what a change of registrant ends. Called
    /// only after [`Self::registration_decision`] admitted the caller. On
    /// `Err` nothing changed: the record is written after the grant.
    fn install_registrant(
        &mut self,
        process_id: ProcessId,
        endpoint: EndpointId,
    ) -> Result<(), RegistrationError> {
        let index = endpoint.0 as usize;
        let Some(record) = self.registrants.get(index).copied() else {
            return Err(RegistrationError::EndpointOutOfRange);
        };
        let caps = self.lookup_mut(process_id).map_err(RegistrationError::Capability)?;
        // `grant` replaces an existing entry's rights, so the rights the
        // caller already holds on this endpoint are carried over here.
        let held = caps
            .get(endpoint)
            .map(|capability| capability.rights)
            .unwrap_or(CapabilityRights::EMPTY);
        let rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: held.delegate,
            revoke: held.revoke,
        };
        caps.grant(endpoint, rights).map_err(RegistrationError::Capability)?;
        // The first registration names the endpoint this process is
        // answered on by default; later ones leave it alone.
        if caps.first_endpoint.is_none() {
            caps.first_endpoint = Some(endpoint);
        }
        self.registrants[index] = EndpointRegistrant::Held(process_id);

        // A change of registrant ends every reply right to this endpoint:
        // such a right says "the registrant wrote to me", and that was
        // another process (or nobody). A repeat registration by the same
        // process is not a change.
        if record != EndpointRegistrant::Held(process_id) {
            let mut changed = EndpointSet::EMPTY;
            changed.insert(endpoint);
            self.drop_reply_rights_to(&changed);
            // A replaced registrant earned its own reply rights through
            // endpoints it held, and which right came through which
            // endpoint is not recorded. It has lost one of them, so it
            // keeps none; it earns them again through what it still holds.
            if let EndpointRegistrant::Held(replaced) = record {
                if let Ok(replaced_caps) = self.lookup_mut(replaced) {
                    replaced_caps.reply_rights = EndpointSet::EMPTY;
                }
            }
        }
        Ok(())
    }

    /// Proof entry to [`Self::install_registrant`], compiled only under
    /// Kani. The one way a registrant is replaced is a second process of
    /// a reserved endpoint's AID, and reaching that through
    /// [`Self::register_endpoint`] takes the 32-byte AID comparison,
    /// whose loop bound then applies to every loop in the harness. The
    /// harnesses for what a replacement ends enter here instead; who the
    /// decision admits is proven separately
    /// (`proof_reserved_endpoint_admits_only_its_aid`), and the two halves
    /// meet in the two lines of `register_endpoint`.
    #[cfg(kani)]
    pub fn install_registrant_for_proof(
        &mut self,
        process_id: ProcessId,
        endpoint: EndpointId,
    ) -> Result<(), RegistrationError> {
        self.install_registrant(process_id, endpoint)
    }

    /// Proof entry to [`Self::registration_decision`], compiled only
    /// under Kani, for the reason [`Self::install_registrant_for_proof`]
    /// gives: the 32-byte AID comparison sets the loop bound for every
    /// loop in a harness, and the effect half's scans of the capability
    /// table and the process table, unwound to that bound, made the
    /// whole call 26 million solver variables. The decision reads only
    /// (`&self`), so a refusal changes nothing by its type, and the
    /// effect half is not given the reservation, so what it does for an
    /// admitted caller is what its own harnesses prove.
    #[cfg(kani)]
    pub fn registration_decision_for_proof(
        &self,
        process_id: ProcessId,
        endpoint: EndpointId,
        reserved_for: Option<[u8; 32]>,
    ) -> Result<(), RegistrationError> {
        self.registration_decision(process_id, endpoint, reserved_for)
    }

    /// The registrant record of `endpoint`; `Free` for an id that is not
    /// below `MAX_ENDPOINTS`.
    pub fn endpoint_registrant(&self, endpoint: EndpointId) -> EndpointRegistrant {
        self.registrants
            .get(endpoint.0 as usize)
            .copied()
            .unwrap_or(EndpointRegistrant::Free)
    }

    /// The `from` of a message `sender` is about to send.
    ///
    /// `named` is the endpoint the sender asked to be answered on
    /// (`SYS_WRITE`'s fourth argument): it is accepted only when the
    /// sender is that endpoint's registrant, and refused otherwise
    /// (`AccessDenied`), so a process cannot have replies delivered to a
    /// queue it does not hold. With `None` the answer is the first
    /// endpoint the sender registered, if it is still the registrant, and
    /// otherwise [`FromEndpoint::NONE`]: a sender with no endpoint has no
    /// reply path, and says so.
    ///
    /// Before 2026-12-15 the fallback was the sender's process slot, a
    /// number in the endpoint namespace that usually belonged to another
    /// service (sandbox review R10).
    pub fn sender_endpoint(
        &self,
        sender: ProcessId,
        named: Option<EndpointId>,
    ) -> Result<FromEndpoint, CapabilityError> {
        let caps = self.lookup(sender)?;
        let candidate = match named {
            Some(endpoint) => endpoint,
            None => match caps.first_endpoint {
                Some(endpoint) => endpoint,
                None => return Ok(FromEndpoint::NONE),
            },
        };
        let held = self.endpoint_registrant(candidate) == EndpointRegistrant::Held(sender);
        match (held, named) {
            (true, _) => Ok(FromEndpoint(candidate)),
            // The default endpoint was taken over by a later process of
            // the same manifest row: no reply path, not an error.
            (false, None) => Ok(FromEndpoint::NONE),
            (false, Some(_)) => Err(CapabilityError::AccessDenied),
        }
    }

    /// Whether `sender` may send to `endpoint`, and on what basis. This is
    /// the whole send decision the capability table makes, in order:
    ///
    /// 1. An endpoint with the kernel at one end is refused, whatever the
    ///    sender holds. Those four are decided by their own gates
    ///    (ADR-002 § Mandatory Enforcement) and are never reached by a
    ///    grant or a reply right.
    /// 2. For an ordinary endpoint: the table grants send on it
    ///    ([`SendBasis::Grant`]), or the sender's reply right for it is
    ///    set ([`SendBasis::ReplyRight`]). Neither is `AccessDenied`.
    pub fn verify_send(
        &self,
        sender: ProcessId,
        endpoint: EndpointId,
    ) -> Result<SendBasis, CapabilityError> {
        if !KernelEndpoint::of(endpoint.0).is_ordinary() {
            return Err(CapabilityError::AccessDenied);
        }
        let caps = self.lookup(sender)?;
        if caps.verify_access(endpoint, CapabilityRights::SEND_ONLY).is_ok() {
            return Ok(SendBasis::Grant);
        }
        if caps.reply_rights.contains(endpoint) {
            return Ok(SendBasis::ReplyRight);
        }
        Err(CapabilityError::AccessDenied)
    }

    /// Record that a message from `sender`, carrying `from`, was enqueued
    /// on `to` by the user send path: the registrant of `to` gains the
    /// right to send to `from`. Returns that process, or `None` when
    /// nothing was recorded.
    ///
    /// Nothing is recorded, and nothing changes, when:
    ///
    /// - `from` is none: a sender with no endpoint has no reply path;
    /// - `sender` is not the registrant of `from` (it cannot be, for a
    ///   `from` that `sender_endpoint` produced under the same lock hold;
    ///   checked here so the invariant does not rest on the caller);
    /// - `from` or `to` has the kernel at one end: no reply right is ever
    ///   held for those;
    /// - `to` has no registrant: the sender has no answer coming until
    ///   someone is there to give one.
    ///
    /// Set at enqueue, not at receive: at this moment the sender is alive
    /// and is `from`'s registrant, and any later change of that registrant
    /// clears the bit. A right set when the receiver reads the message
    /// could name a process that registered the number after the sender
    /// exited. The kernel's own sends (`send_from_kernel`) do not come
    /// through here and grant nothing.
    pub fn note_user_enqueue(
        &mut self,
        sender: ProcessId,
        from: FromEndpoint,
        to: EndpointId,
    ) -> Option<ProcessId> {
        if from.is_none() {
            return None;
        }
        let reply_to = from.endpoint();
        if self.endpoint_registrant(reply_to) != EndpointRegistrant::Held(sender) {
            return None;
        }
        if !KernelEndpoint::of(reply_to.0).is_ordinary() || !KernelEndpoint::of(to.0).is_ordinary() {
            return None;
        }
        let EndpointRegistrant::Held(receiver) = self.endpoint_registrant(to) else {
            return None;
        };
        let caps = self.lookup_mut(receiver).ok()?;
        caps.reply_rights.insert(reply_to);
        Some(receiver)
    }

    /// Whether `process`'s reply right for `endpoint` is set. `false` for
    /// a process that is not registered.
    pub fn has_reply_right(&self, process: ProcessId, endpoint: EndpointId) -> bool {
        self.lookup(process)
            .map(|caps| caps.reply_rights.contains(endpoint))
            .unwrap_or(false)
    }

    /// Whether `receiver` may take a message off `endpoint`'s queue: it
    /// holds the receive right there and it is the endpoint's registrant.
    ///
    /// The right alone is not enough. A manifest row is granted receive
    /// on its reserved endpoints at spawn, so two live processes of one
    /// row (a restarted service and a predecessor not yet reaped) both
    /// hold it; only the one the record names reads the queue. That is
    /// what "one registrant at a time" means for a reserved endpoint. An
    /// endpoint nobody has registered has no reader.
    pub fn verify_receive(
        &self,
        receiver: ProcessId,
        endpoint: EndpointId,
    ) -> Result<(), CapabilityError> {
        self.lookup(receiver)?
            .verify_access(endpoint, CapabilityRights::RECV_ONLY)?;
        if self.endpoint_registrant(endpoint) != EndpointRegistrant::Held(receiver) {
            return Err(CapabilityError::AccessDenied);
        }
        Ok(())
    }

    /// Grant a capability to a process
    pub fn grant_capability(
        &mut self,
        process_id: ProcessId,
        endpoint: EndpointId,
        rights: CapabilityRights,
    ) -> Result<(), CapabilityError> {
        self.lookup_mut(process_id)?.grant(endpoint, rights)
    }

    /// Verify a process has access to an endpoint
    pub fn verify_access(
        &self,
        process_id: ProcessId,
        endpoint: EndpointId,
        rights: CapabilityRights,
    ) -> Result<(), CapabilityError> {
        self.lookup(process_id)?.verify_access(endpoint, rights)
    }

    /// Revoke a capability
    pub fn revoke_capability(
        &mut self,
        process_id: ProcessId,
        endpoint: EndpointId,
    ) -> Result<(), CapabilityError> {
        self.lookup_mut(process_id)?.revoke(endpoint)
    }

    /// Get process capability table
    pub fn get_capabilities(&self, process_id: ProcessId) -> Result<&ProcessCapabilities, CapabilityError> {
        self.lookup(process_id)
    }

    /// Count of registered processes
    pub fn process_count(&self) -> u16 {
        self.process_count
    }

    /// Bind a Principal (cryptographic identity) to a process.
    ///
    /// Once bound, the Principal cannot be rebound without explicit unbind.
    /// This prevents identity theft — a process cannot assume another's identity.
    ///
    /// Refuses the zero value and the kernel-origin value
    /// (`ReservedPrincipal`): a process bound to either would have its
    /// messages decode as unstamped or as the kernel's (identity.md § Kernel
    /// transcribes). This is the boundary check that lets message
    /// construction trust the table without branching on the Principal in
    /// the hot path (ADR-026 § 1).
    ///
    /// Returns the [`IdentityBound`] witness for this process: the value
    /// `Scheduler::admit` requires before a created task may run (ADR-018
    /// § 5). A process is bound once, so it yields one witness.
    pub fn bind_principal(
        &mut self,
        process_id: ProcessId,
        principal: Principal,
    ) -> Result<IdentityBound, CapabilityError> {
        if !cambios_abi::WireSender::is_bindable_aid(principal.aid()) {
            return Err(CapabilityError::ReservedPrincipal);
        }
        let caps = self.lookup_mut(process_id)?;
        if caps.principal.is_some() {
            return Err(CapabilityError::InvalidOperation); // Already bound
        }
        caps.principal = Some(principal);
        Ok(IdentityBound { process_id })
    }

    /// Get the Principal bound to a process.
    pub fn get_principal(
        &self,
        process_id: ProcessId,
    ) -> Result<Principal, CapabilityError> {
        self.lookup(process_id)?.principal.ok_or(CapabilityError::ProcessNotFound)
    }

    /// Grant a system capability to a process.
    ///
    /// ADR-008 § Migration Path: `CapabilityKind::CreateProcess` is the
    /// first system capability. Granted to bootstrap-Principal processes
    /// at boot so they can invoke `ProcessTable::create_process`.
    pub fn grant_system_capability(
        &mut self,
        process_id: ProcessId,
        kind: CapabilityKind,
    ) -> Result<(), CapabilityError> {
        self.lookup_mut(process_id)?.grant_system(kind);
        Ok(())
    }

    /// Check whether a process holds a system capability.
    ///
    /// Returns `Ok(true)` if the process holds the capability,
    /// `Ok(false)` if registered but does not hold it, or an error
    /// if the process is not found / out of range.
    pub fn has_system_capability(
        &self,
        process_id: ProcessId,
        kind: CapabilityKind,
    ) -> Result<bool, CapabilityError> {
        Ok(self.lookup(process_id)?.has_system(kind))
    }

    /// Revoke a system capability from a process.
    pub fn revoke_system_capability(
        &mut self,
        process_id: ProcessId,
        kind: CapabilityKind,
    ) -> Result<(), CapabilityError> {
        self.lookup_mut(process_id)?.revoke_system(kind);
        Ok(())
    }

    /// Delegate a capability to another process.
    ///
    /// Pipeline: interceptor check → capability validation → grant.
    ///
    /// The source process must have the delegate right for the endpoint,
    /// and can only delegate rights it owns. The target process must be registered.
    ///
    /// # Example
    /// Process A has send/receive/delegate on endpoint E.
    /// Process A can delegate (send/receive) on E to Process B.
    /// Process A cannot delegate delegate right (only owned rights transfer).
    pub fn delegate_capability(
        &mut self,
        source_pid: ProcessId,
        target_pid: ProcessId,
        endpoint: EndpointId,
        rights: CapabilityRights,
    ) -> Result<(), CapabilityError> {
        self.delegate_capability_with_interceptor(source_pid, target_pid, endpoint, rights, None)
    }

    /// Delegate with optional interceptor check (defense-in-depth).
    pub fn delegate_capability_with_interceptor(
        &mut self,
        source_pid: ProcessId,
        target_pid: ProcessId,
        endpoint: EndpointId,
        rights: CapabilityRights,
        interceptor: Option<&dyn crate::ipc::interceptor::IpcInterceptor>,
    ) -> Result<(), CapabilityError> {
        if source_pid.slot() as usize >= self.process_caps.len()
            || target_pid.slot() as usize >= self.process_caps.len()
        {
            return Err(CapabilityError::InvalidOperation);
        }

        if source_pid == target_pid {
            return Err(CapabilityError::InvalidOperation); // Can't delegate to self
        }

        // Layer 1: Interceptor check (before any capability validation)
        if let Some(interceptor) = interceptor {
            use crate::ipc::interceptor::InterceptDecision;
            if let InterceptDecision::Deny(_) =
                interceptor.on_delegate(source_pid, target_pid, endpoint, rights)
            {
                return Err(CapabilityError::AccessDenied);
            }
        }

        // Layer 2: Validate the delegation is allowed (scoped to drop reference).
        // Generation-checked inline (can't use lookup/lookup_mut for both
        // source and target without two &mut borrows).
        {
            let source_caps = self.process_caps[source_pid.slot() as usize]
                .as_ref()
                .ok_or(CapabilityError::ProcessNotFound)?;
            if source_caps.process_id != source_pid {
                return Err(CapabilityError::ProcessNotFound);
            }
            source_caps.can_delegate(endpoint, rights)?;
        }

        // Then grant to target (in a separate scope after source reference is dropped)
        let target_caps = self.process_caps[target_pid.slot() as usize]
            .as_mut()
            .ok_or(CapabilityError::ProcessNotFound)?;
        if target_caps.process_id != target_pid {
            return Err(CapabilityError::ProcessNotFound);
        }
        target_caps.grant(endpoint, rights)?;

        Ok(())
    }

    /// Revoke a capability held by `holder` on `endpoint`, authorized by
    /// `revoker_principal`.
    ///
    /// This is the ADR-007 revocation primitive — the authority-checked
    /// counterpart to the low-level [`Self::revoke_capability`] table mutation.
    ///
    /// `revoker` is the calling process. The method takes no globals so
    /// it stays testable on a local manager instance.
    ///
    /// After a successful return:
    /// - The capability is removed from the holder's [`ProcessCapabilities`] table.
    /// - The holder's next attempt to use the capability will fail the
    ///   standard [`Self::verify_access`] check with [`CapabilityError::AccessDenied`],
    ///   which is the current v0 signal. (Active control-IPC notification is
    ///   deferred — see the policy-service stub below.)
    ///
    /// # Authority
    ///
    /// The revoker must itself hold a capability on `endpoint` carrying
    /// the `revoke` right — ADR-007 §"Who can revoke" path 2. The manifest
    /// grants that right (`Rights::revoke`) to whichever service is meant
    /// to police an endpoint. The original bootstrap-Principal-only gate
    /// (path 3's v0 stand-in) was retired 2026-09-15: after the ADR-018
    /// cutover no process is bootstrap-bound, so it admitted nobody. The
    /// original-grantor path (1) and the policy-service mediation of
    /// path 3 remain future work.
    /// Revisit when: the policy service (ADR-006) issues its first revoke.
    ///
    /// # Stubbed behavior (documented, not workarounds)
    ///
    /// The following ADR-007 §"How revocation interacts with channels" steps
    /// are intentionally stubbed because their prerequisites do not exist
    /// yet. Each is marked in-code so a future maintainer cannot miss them
    /// when the prerequisite lands.
    ///
    /// - **Channel-role unmap.** If the capability kind is a channel role,
    ///   unmap the shared pages from the holder's address space and issue a
    ///   TLB shootdown via `crate::arch::tlb::shootdown_range`. No channel
    ///   kind exists today — all capabilities are endpoint rights.
    /// - **Audit telemetry.** Emit an
    ///   `audit::Event::CapabilityRevoked { revoker, holder, endpoint, … }`
    ///   record to the per-CPU audit staging buffer when the audit subsystem
    ///   wires this hook in.
    /// - **Policy-service notification.** Invalidate the per-CPU policy
    ///   decision cache for the `(holder, endpoint)` key via an IPI
    ///   broadcast, and send a control-IPC `CapabilityRevoked` notification
    ///   to the holder via the kernel-initiated send primitive. Neither the
    ///   cache nor the kernel-initiated send primitive exists today.
    ///
    /// v0 honors the "atomic, immediate, structural" properties of
    /// ADR-007 §"What revocation means" — the capability is gone the moment
    /// this method returns. The *active notification* property is the part
    /// that is stubbed; the holder learns of the revocation via its next
    /// failed [`Self::verify_access`] call.
    pub fn revoke(
        &mut self,
        holder: ProcessId,
        endpoint: EndpointId,
        revoker: ProcessId,
    ) -> Result<(), CapabilityError> {
        // Authority: the revoker holds the `revoke` right on `endpoint`.
        // Any failure to establish that (unregistered revoker, no
        // capability, capability without the right) is one answer:
        // denied. A revoker may not be its own target — self-revocation
        // is `revoke_capability`'s job via process exit, not this path.
        let revoke_right = CapabilityRights { send: false, receive: false, delegate: false, revoke: true };
        if revoker == holder || self.verify_access(revoker, endpoint, revoke_right).is_err() {
            return Err(CapabilityError::AccessDenied);
        }

        // Generation-checked lookup
        self.lookup_mut(holder)?.revoke(endpoint)?;

        // TODO: if the capability kind is a channel role, unmap the shared
        // pages from the holder's address space and issue a TLB shootdown
        // via crate::arch::tlb::shootdown_range(). Channels are not in the
        // capability kind set yet — all capabilities are endpoint rights.

        // Emit audit event for revocation.
        #[cfg(not(any(test, fuzzing)))]
        crate::audit::emit(crate::audit::RawAuditEvent::capability_revoked(
            revoker, holder, endpoint,
            crate::scheduler::Timer::get_ticks(), 0,
        ));

        // TODO: invalidate the per-CPU policy decision cache for
        // (holder, endpoint) via an IPI broadcast, then send a kernel-
        // originated control IPC notification to the holder using
        // kernel_send() + Principal::KERNEL. See ADR-006 §"Caching" and
        // ADR-007 §"How revocation interacts with channels" (step 10).

        Ok(())
    }

    /// Revoke every capability held by `process_id`.
    ///
    /// This is the process-exit cleanup path referenced in ADR-007 §"What
    /// this gives us" — it is called from [`crate::reap::reap_process`] to ensure stale
    /// capabilities don't accumulate in the capability table after a process
    /// terminates.
    ///
    /// Unlike [`Self::revoke`], this method performs **no per-capability authority
    /// check**: the process is already terminating, and the kernel is the
    /// sole caller. It is crate-internal and must not be exposed via syscall.
    ///
    /// Returns the number of capabilities that were removed.
    ///
    /// # Stubbed behavior
    ///
    /// Same channel-unmap / audit-emit / policy-cache-invalidate stubs as
    /// [`Self::revoke`], applied per-capability during iteration. The audit
    /// telemetry hook will emit one `CapabilityRevoked` event per removed
    /// capability (or a single batched `ProcessTerminated` event that
    /// carries the count — that's a telemetry-design choice for whoever
    /// wires the audit hook in).
    ///
    /// Note: this removes capabilities from the process's table but does not
    /// unregister the process itself. The caller should call
    /// [`Self::unregister_process`] separately to drop the table entry when the
    /// process is fully cleaned up.
    pub fn revoke_all_for_process(
        &mut self,
        process_id: ProcessId,
    ) -> Result<usize, CapabilityError> {
        let caps = self.lookup_mut(process_id)?;

        let count = caps.capability_count() as usize;

        // Clear the table in place. We iterate defensively rather than
        // assuming the invariant "all Somes are in 0..count" — the per-process
        // grant/revoke methods maintain that invariant, but clear-all should
        // be robust against any future layout change.
        //
        // Emit a single batched event for the count rather than
        // per-capability (process is exiting — individual revoke events would
        // be noise). The ProcessTerminated event in handle_exit covers this.
        for slot in caps.capabilities.iter_mut() {
            *slot = None;
        }
        caps.count = 0;

        // Clear system capabilities (CreateProcess, CreateChannel, the
        // GUI capabilities, and EmitInputAudit). Every flag in
        // `ProcessCapabilities` must reset here — security-review
        // 2026-04-25 caught `emit_input_audit` missing on the original
        // T-7 landing. Dead today (handle_exit pairs revoke_all with
        // unregister_process which rebuilds the slot via
        // ProcessCapabilities::new) but a landmine for any future
        // "soft-revoke without unregister" path.
        caps.create_process = false;
        caps.create_channel = false;
        caps.legacy_port_io = false;
        caps.map_framebuffer = false;
        caps.large_channel = false;
        caps.emit_input_audit = false;
        caps.audit_consumer = false;
        caps.set_wallclock = false;
        caps.create_cluster = false;
        caps.cluster_revoke = false;

        // Reply rights are permission to send, like the grants above, and
        // go with them.
        caps.reply_rights = EndpointSet::EMPTY;

        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_capabilities() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));

        // Grant send/receive on endpoint 0
        let rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: false,
            revoke: false,
        };
        caps.grant(EndpointId(0), rights).unwrap();

        // Verify access
        caps.verify_access(EndpointId(0), rights).unwrap();

        // Should fail with delegate
        assert!(caps.verify_access(EndpointId(0), CapabilityRights {
            send: false,
            receive: false,
            delegate: true,
            revoke: false,
        }).is_err());
    }

    #[test]
    fn test_capability_manager() {
        let mut mgr = CapabilityManager::new_for_test();

        let proc_id = ProcessId::new(1, 0);
        let endpoint = EndpointId(10);

        // Register process
        mgr.register_process(proc_id).unwrap();

        // Grant capability
        let rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: true,
            revoke: false,
        };
        mgr.grant_capability(proc_id, endpoint, rights).unwrap();

        // Verify access
        mgr.verify_access(proc_id, endpoint, CapabilityRights {
            send: true,
            receive: false,
            delegate: false,
            revoke: false,
        }).unwrap();

        // Revoke
        mgr.revoke_capability(proc_id, endpoint).unwrap();

        // Should fail now
        assert!(mgr.verify_access(proc_id, endpoint, CapabilityRights {
            send: true,
            receive: false,
            delegate: false,
            revoke: false,
        }).is_err());
    }

    #[test]
    fn test_delegation() {
        let mut mgr = CapabilityManager::new_for_test();

        let proc_a = ProcessId::new(1, 0);
        let proc_b = ProcessId::new(2, 0);
        let endpoint = EndpointId(10);

        // Register both processes
        mgr.register_process(proc_a).unwrap();
        mgr.register_process(proc_b).unwrap();

        // Grant A full rights including delegate
        let full_rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: true,
            revoke: false,
        };
        mgr.grant_capability(proc_a, endpoint, full_rights).unwrap();

        // A delegates (send/receive only) to B
        let delegated_rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: false,
            revoke: false,
        };
        mgr.delegate_capability(proc_a, proc_b, endpoint, delegated_rights).unwrap();

        // B now has send/receive on endpoint
        mgr.verify_access(proc_b, endpoint, delegated_rights).unwrap();

        // B should NOT have delegate right
        assert!(mgr.verify_access(proc_b, endpoint, CapabilityRights {
            send: false,
            receive: false,
            delegate: true,
            revoke: false,
        }).is_err());
    }

    #[test]
    fn test_delegation_requires_delegate_right() {
        let mut mgr = CapabilityManager::new_for_test();

        let proc_a = ProcessId::new(1, 0);
        let proc_b = ProcessId::new(2, 0);
        let endpoint = EndpointId(10);

        mgr.register_process(proc_a).unwrap();
        mgr.register_process(proc_b).unwrap();

        // Grant A only send/receive (no delegate right)
        let limited_rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: false,
            revoke: false,
        };
        mgr.grant_capability(proc_a, endpoint, limited_rights).unwrap();

        // A cannot delegate (no delegate right)
        assert!(mgr.delegate_capability(proc_a, proc_b, endpoint, limited_rights).is_err());
    }

    #[test]
    fn test_delegation_cannot_escalate_rights() {
        let mut mgr = CapabilityManager::new_for_test();

        let proc_a = ProcessId::new(1, 0);
        let proc_b = ProcessId::new(2, 0);
        let endpoint = EndpointId(10);

        mgr.register_process(proc_a).unwrap();
        mgr.register_process(proc_b).unwrap();

        // Grant A only send (no receive, but has delegate)
        let limited_rights = CapabilityRights {
            send: true,
            receive: false,
            delegate: true,
            revoke: false,
        };
        mgr.grant_capability(proc_a, endpoint, limited_rights).unwrap();

        // A cannot delegate receive right (doesn't own it)
        assert!(mgr.delegate_capability(
            proc_a,
            proc_b,
            endpoint,
            CapabilityRights {
                send: true,
                receive: true,
                delegate: false,
                revoke: false,
            }
        ).is_err());
    }

    #[test]
    fn test_capability_limit() {
        let mut caps = ProcessCapabilities::new(ProcessId::new(1, 0));

        // Grant the full table (MAX_CAPS_PER_PROCESS capabilities)
        for i in 0..MAX_CAPS_PER_PROCESS as u32 {
            let rights = CapabilityRights {
                send: true,
                receive: false,
                delegate: false,
                revoke: false,
            };
            caps.grant(EndpointId(i), rights).unwrap();
        }

        // One past the limit should fail
        assert!(caps.grant(
            EndpointId(MAX_CAPS_PER_PROCESS as u32),
            CapabilityRights {
                send: true,
                receive: false,
                delegate: false,
                revoke: false,
            }
        ).is_err());
    }

    // ========================================================================
    // Principal binding tests
    // ========================================================================

    #[test]
    fn test_bind_and_get_principal() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        let principal = Principal::from_public_key([0xAA; 32]);

        mgr.register_process(proc_id).unwrap();
        let _bound = mgr.bind_principal(proc_id, principal).unwrap();

        let retrieved = mgr.get_principal(proc_id).unwrap();
        assert_eq!(retrieved, principal);
    }

    #[test]
    fn test_bind_principal_refuses_reserved_values() {
        // identity.md § Kernel transcribes: no process may be bound to the
        // zero value or the kernel-origin value, so no process's messages
        // can decode as unstamped or as the kernel's.
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();
        for reserved in [[0u8; 32], cambios_abi::KERNEL_ORIGIN_SENDER] {
            assert_eq!(
                mgr.bind_principal(proc_id, Principal::from_aid(reserved)),
                Err(CapabilityError::ReservedPrincipal),
            );
            assert!(mgr.get_principal(proc_id).is_err(), "nothing was bound");
        }
        // A real AID still binds afterwards.
        let _bound = mgr.bind_principal(proc_id, Principal::from_aid([0x42; 32])).unwrap();
    }

    #[test]
    fn test_bind_principal_rejects_double_bind() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        let p1 = Principal::from_public_key([0xAA; 32]);
        let p2 = Principal::from_public_key([0xBB; 32]);

        mgr.register_process(proc_id).unwrap();
        let _bound = mgr.bind_principal(proc_id, p1).unwrap();

        // Second bind should fail — prevents identity theft
        assert!(mgr.bind_principal(proc_id, p2).is_err());

        // Original Principal is preserved
        assert_eq!(mgr.get_principal(proc_id).unwrap(), p1);
    }

    #[test]
    fn test_get_principal_unregistered_process() {
        let mgr = CapabilityManager::new_for_test();
        assert!(mgr.get_principal(ProcessId::new(99, 0)).is_err());
    }

    #[test]
    fn test_get_principal_no_principal_bound() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Registered but no Principal bound yet
        assert!(mgr.get_principal(proc_id).is_err());
    }

    #[test]
    fn test_bind_principal_unregistered_process() {
        let mut mgr = CapabilityManager::new_for_test();
        let principal = Principal::from_public_key([0xAA; 32]);

        // Not registered — should fail
        assert!(mgr.bind_principal(ProcessId::new(99, 0), principal).is_err());
    }

    // ========================================================================
    // Revocation tests — CapabilityManager::revoke() and
    // revoke_all_for_process(). See ADR-007 for the design.
    // ========================================================================

    /// Holds the `revoke` right and nothing else.
    const REVOKE_RIGHT: CapabilityRights =
        CapabilityRights { send: false, receive: false, delegate: false, revoke: true };

    /// Helper: a holder process with one granted endpoint capability and
    /// a distinct "policing" process holding the `revoke` right on that
    /// endpoint. Returns (manager, holder_pid, endpoint, revoker_pid).
    fn revoke_test_fixture() -> (Box<CapabilityManager>, ProcessId, EndpointId, ProcessId) {
        let mut mgr = CapabilityManager::new_for_test();
        let holder = ProcessId::new(1, 0);
        let revoker = ProcessId::new(2, 0);
        let endpoint = EndpointId(10);

        mgr.register_process(holder).unwrap();
        mgr.grant_capability(
            holder,
            endpoint,
            CapabilityRights {
                send: true,
                receive: true,
                delegate: false,
                revoke: false,
            },
        )
        .unwrap();
        mgr.register_process(revoker).unwrap();
        mgr.grant_capability(revoker, endpoint, REVOKE_RIGHT).unwrap();

        (mgr, holder, endpoint, revoker)
    }

    #[test]
    fn test_revoke_by_revoke_right_holder_succeeds() {
        let (mut mgr, holder, endpoint, revoker) = revoke_test_fixture();

        // The revoke-right holder revokes the capability.
        mgr.revoke(holder, endpoint, revoker).unwrap();

        // Holder's next verify_access fails.
        let check = CapabilityRights {
            send: true,
            receive: false,
            delegate: false,
            revoke: false,
        };
        assert_eq!(
            mgr.verify_access(holder, endpoint, check),
            Err(CapabilityError::AccessDenied)
        );
    }

    #[test]
    fn test_revoke_without_revoke_right_rejected() {
        let (mut mgr, holder, endpoint, _revoker) = revoke_test_fixture();

        // A process with send/receive/delegate on the endpoint but no
        // `revoke` bit — rejected.
        let attacker = ProcessId::new(3, 0);
        mgr.register_process(attacker).unwrap();
        mgr.grant_capability(
            attacker,
            endpoint,
            CapabilityRights { send: true, receive: true, delegate: true, revoke: false },
        )
        .unwrap();
        assert_eq!(
            mgr.revoke(holder, endpoint, attacker),
            Err(CapabilityError::AccessDenied)
        );
        // An unregistered process — rejected the same way (no leak of
        // registration state through the error).
        assert_eq!(
            mgr.revoke(holder, endpoint, ProcessId::new(7, 0)),
            Err(CapabilityError::AccessDenied)
        );
        // The revoke right on a DIFFERENT endpoint does not carry over.
        let elsewhere = ProcessId::new(4, 0);
        mgr.register_process(elsewhere).unwrap();
        mgr.grant_capability(elsewhere, EndpointId(11), REVOKE_RIGHT).unwrap();
        assert_eq!(
            mgr.revoke(holder, endpoint, elsewhere),
            Err(CapabilityError::AccessDenied)
        );
        // Self-revocation is not this path.
        assert_eq!(
            mgr.revoke(holder, endpoint, holder),
            Err(CapabilityError::AccessDenied)
        );

        // Capability is still present.
        mgr.verify_access(
            holder,
            endpoint,
            CapabilityRights {
                send: true,
                receive: true,
                delegate: false,
                revoke: false,
            },
        )
        .unwrap();
    }

    #[test]
    fn test_revoke_nonexistent_endpoint_returns_endpoint_not_found() {
        let (mut mgr, holder, _endpoint, revoker) = revoke_test_fixture();
        let other = EndpointId(99);
        mgr.grant_capability(revoker, other, REVOKE_RIGHT).unwrap();

        assert_eq!(
            mgr.revoke(holder, other, revoker),
            Err(CapabilityError::EndpointNotFound)
        );
    }

    #[test]
    fn test_revoke_unregistered_process_returns_process_not_found() {
        let (mut mgr, _holder, endpoint, revoker) = revoke_test_fixture();
        // In-range ProcessId but not registered (fixture registers PIDs 1, 2).
        let ghost = ProcessId::new(5, 0);

        assert_eq!(
            mgr.revoke(ghost, endpoint, revoker),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_revoke_out_of_range_pid_returns_invalid_operation() {
        let (mut mgr, _holder, endpoint, revoker) = revoke_test_fixture();
        // Beyond the manager's capacity — distinct code path from ProcessNotFound.
        let out_of_range = ProcessId::new(mgr.capacity() as u32, 0);

        assert_eq!(
            mgr.revoke(out_of_range, endpoint, revoker),
            Err(CapabilityError::InvalidOperation)
        );
    }

    #[test]
    fn test_revoke_is_idempotent_failure() {
        let (mut mgr, holder, endpoint, revoker) = revoke_test_fixture();

        // First revoke succeeds.
        mgr.revoke(holder, endpoint, revoker).unwrap();

        // Second revoke returns EndpointNotFound — the capability is gone,
        // there is nothing to revoke. Intentional failure, not silent success.
        assert_eq!(
            mgr.revoke(holder, endpoint, revoker),
            Err(CapabilityError::EndpointNotFound)
        );
    }

    #[test]
    fn test_revoke_all_for_process_returns_count() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Grant 5 capabilities.
        for i in 0..5u32 {
            mgr.grant_capability(
                proc_id,
                EndpointId(i),
                CapabilityRights {
                    send: true,
                    receive: false,
                    delegate: false,
                    revoke: false,
                },
            )
            .unwrap();
        }

        // Reclaim them all.
        let count = mgr.revoke_all_for_process(proc_id).unwrap();
        assert_eq!(count, 5);

        // Every capability is gone.
        for i in 0..5u32 {
            assert_eq!(
                mgr.verify_access(
                    proc_id,
                    EndpointId(i),
                    CapabilityRights {
                        send: true,
                        receive: false,
                        delegate: false,
                        revoke: false,
                    }
                ),
                Err(CapabilityError::AccessDenied)
            );
        }

        // And the process entry is still registered (revoke_all is scoped to
        // caps, not the table entry — unregister_process is the separate path).
        assert!(mgr.get_capabilities(proc_id).is_ok());
    }

    #[test]
    fn test_revoke_all_clears_every_system_capability() {
        // Regression for security-review 2026-04-25 (F2): every variant of
        // CapabilityKind that is_system() must be cleared by
        // revoke_all_for_process. Originally `emit_input_audit` was missing
        // from the reset block — dead today (handle_exit pairs revoke_all
        // with unregister_process which rebuilds the slot fresh) but a
        // landmine for any future soft-revoke path. Walk every variant
        // exhaustively to catch the next time someone adds a system cap
        // and forgets the reset.
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        let system_kinds = [
            CapabilityKind::CreateProcess,
            CapabilityKind::CreateChannel,
            CapabilityKind::LegacyPortIo,
            CapabilityKind::MapFramebuffer,
            CapabilityKind::LargeChannel,
            CapabilityKind::EmitInputAudit,
            CapabilityKind::AuditConsumer,
            CapabilityKind::SetWallclock,
        ];

        for kind in system_kinds {
            mgr.grant_system_capability(proc_id, kind).unwrap();
            assert_eq!(
                mgr.has_system_capability(proc_id, kind).unwrap(),
                true,
                "grant did not stick for {:?}",
                kind,
            );
        }

        mgr.revoke_all_for_process(proc_id).unwrap();

        for kind in system_kinds {
            assert_eq!(
                mgr.has_system_capability(proc_id, kind).unwrap(),
                false,
                "revoke_all left {:?} set",
                kind,
            );
        }
    }

    #[test]
    fn test_revoke_all_for_process_empty_table_returns_zero() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Registered but no capabilities granted.
        assert_eq!(mgr.revoke_all_for_process(proc_id).unwrap(), 0);
    }

    #[test]
    fn test_revoke_all_for_process_unregistered_returns_error() {
        let mut mgr = CapabilityManager::new_for_test();
        // In-range but not registered.
        assert_eq!(
            mgr.revoke_all_for_process(ProcessId::new(5, 0)),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_revoke_all_for_process_out_of_range_returns_invalid_operation() {
        let mut mgr = CapabilityManager::new_for_test();
        assert_eq!(
            mgr.revoke_all_for_process(ProcessId::new(mgr.capacity() as u32, 0)),
            Err(CapabilityError::InvalidOperation)
        );
    }

    #[test]
    fn test_revoke_all_for_process_preserves_other_processes() {
        let mut mgr = CapabilityManager::new_for_test();
        let victim = ProcessId::new(1, 0);
        let bystander = ProcessId::new(2, 0);
        let endpoint = EndpointId(10);
        let rights = CapabilityRights {
            send: true,
            receive: true,
            delegate: false,
            revoke: false,
        };

        mgr.register_process(victim).unwrap();
        mgr.register_process(bystander).unwrap();
        mgr.grant_capability(victim, endpoint, rights).unwrap();
        mgr.grant_capability(bystander, endpoint, rights).unwrap();

        // Reclaim victim's caps.
        mgr.revoke_all_for_process(victim).unwrap();

        // Bystander's capability is untouched.
        mgr.verify_access(bystander, endpoint, rights).unwrap();
    }

    // ========================================================================
    // CreateProcess capability tests. See ADR-008 § Migration Path.
    // ========================================================================

    #[test]
    fn test_grant_and_check_create_process() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Not granted yet.
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), false);

        // Grant it.
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();

        // Now present.
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), true);
    }

    #[test]
    fn test_revoke_create_process() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        mgr.grant_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), true);

        mgr.revoke_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), false);
    }

    #[test]
    fn test_create_process_unregistered_returns_error() {
        let mgr = CapabilityManager::new_for_test();
        // In-range but not registered.
        assert_eq!(
            mgr.has_system_capability(ProcessId::new(5, 0), CapabilityKind::CreateProcess),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_create_process_out_of_range_returns_invalid_operation() {
        let mgr = CapabilityManager::new_for_test();
        assert_eq!(
            mgr.has_system_capability(ProcessId::new(mgr.capacity() as u32, 0), CapabilityKind::CreateProcess),
            Err(CapabilityError::InvalidOperation)
        );
    }

    #[test]
    fn test_revoke_all_clears_create_process() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Grant CreateProcess plus an endpoint capability.
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();
        mgr.grant_capability(proc_id, EndpointId(10), CapabilityRights::SEND_ONLY).unwrap();

        // revoke_all_for_process clears everything.
        let count = mgr.revoke_all_for_process(proc_id).unwrap();
        assert_eq!(count, 1); // 1 endpoint capability removed

        // CreateProcess is also gone.
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), false);
    }

    #[test]
    fn test_create_process_independent_per_process() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_a = ProcessId::new(1, 0);
        let proc_b = ProcessId::new(2, 0);
        mgr.register_process(proc_a).unwrap();
        mgr.register_process(proc_b).unwrap();

        // Grant only to A.
        mgr.grant_system_capability(proc_a, CapabilityKind::CreateProcess).unwrap();

        // A has it, B does not.
        assert_eq!(mgr.has_system_capability(proc_a, CapabilityKind::CreateProcess).unwrap(), true);
        assert_eq!(mgr.has_system_capability(proc_b, CapabilityKind::CreateProcess).unwrap(), false);
    }

    #[test]
    fn test_grant_create_process_is_idempotent() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Double-grant is fine — idempotent.
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();

        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), true);
    }

    // ========================================================================
    // CreateChannel capability tests. See ADR-005.
    // ========================================================================

    #[test]
    fn test_grant_and_check_create_channel() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap(), false);
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap();
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap(), true);
    }

    #[test]
    fn test_revoke_create_channel() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        mgr.grant_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap();
        mgr.revoke_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap();
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap(), false);
    }

    #[test]
    fn test_revoke_all_clears_create_channel() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        mgr.grant_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap();
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap();
        mgr.revoke_all_for_process(proc_id).unwrap();

        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap(), false);
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), false);
    }

    #[test]
    fn test_create_channel_independent_of_create_process() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Grant CreateChannel but not CreateProcess.
        mgr.grant_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap();

        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateChannel).unwrap(), true);
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), false);
    }

    // ========================================================================
    // AuditConsumer system capability tests. The cap is added in this commit;
    // the syscalls it gates (SYS_AUDIT_ATTACH cap-check + SYS_GET_PROCESS_PRINCIPAL)
    // land in the next commit of this chain.
    // ========================================================================

    #[test]
    fn test_grant_and_check_audit_consumer() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap(), false);
        mgr.grant_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap();
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap(), true);
    }

    #[test]
    fn test_revoke_audit_consumer() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        mgr.grant_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap();
        mgr.revoke_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap();
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap(), false);
    }

    #[test]
    fn test_audit_consumer_independent_of_other_system_caps() {
        let mut mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        mgr.register_process(proc_id).unwrap();

        // Grant AuditConsumer alone.
        mgr.grant_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap();

        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::AuditConsumer).unwrap(), true);
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::EmitInputAudit).unwrap(), false);
        assert_eq!(mgr.has_system_capability(proc_id, CapabilityKind::CreateProcess).unwrap(), false);
    }

    // ========================================================================
    // Generation counter tests — ProcessId generation validation.
    // See ADR-008 § Open Problem 9.
    // ========================================================================

    #[test]
    fn test_stale_process_id_rejected_by_verify_access() {
        let mut mgr = CapabilityManager::new_for_test();
        let gen0 = ProcessId::new(1, 0);
        let gen1 = ProcessId::new(1, 1); // same slot, different generation

        mgr.register_process(gen0).unwrap();
        mgr.grant_capability(gen0, EndpointId(10), CapabilityRights::SEND_ONLY).unwrap();

        // Correct generation succeeds.
        mgr.verify_access(gen0, EndpointId(10), CapabilityRights::SEND_ONLY).unwrap();

        // Stale generation (gen1) targeting the same slot is rejected.
        assert_eq!(
            mgr.verify_access(gen1, EndpointId(10), CapabilityRights::SEND_ONLY),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_stale_process_id_rejected_by_grant() {
        let mut mgr = CapabilityManager::new_for_test();
        let gen0 = ProcessId::new(1, 0);
        let stale = ProcessId::new(1, 42);

        mgr.register_process(gen0).unwrap();

        // Grant via stale id is rejected.
        assert_eq!(
            mgr.grant_capability(stale, EndpointId(10), CapabilityRights::SEND_ONLY),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_stale_process_id_rejected_by_bind_principal() {
        let mut mgr = CapabilityManager::new_for_test();
        let gen0 = ProcessId::new(1, 0);
        let stale = ProcessId::new(1, 1);
        let principal = Principal::from_public_key([0xCC; 32]);

        mgr.register_process(gen0).unwrap();

        assert_eq!(
            mgr.bind_principal(stale, principal),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_stale_process_id_rejected_by_revoke() {
        let mut mgr = CapabilityManager::new_for_test();
        let gen0 = ProcessId::new(1, 0);
        let stale = ProcessId::new(1, 1);
        let revoker = ProcessId::new(2, 0);

        mgr.register_process(gen0).unwrap();
        mgr.grant_capability(gen0, EndpointId(10), CapabilityRights::SEND_ONLY).unwrap();
        mgr.register_process(revoker).unwrap();
        mgr.grant_capability(revoker, EndpointId(10), REVOKE_RIGHT).unwrap();

        // Revoke via stale id is rejected even with valid authority.
        assert_eq!(
            mgr.revoke(stale, EndpointId(10), revoker),
            Err(CapabilityError::ProcessNotFound)
        );

        // Original capability still intact.
        mgr.verify_access(gen0, EndpointId(10), CapabilityRights::SEND_ONLY).unwrap();
    }

    #[test]
    fn test_stale_process_id_rejected_by_system_capability() {
        let mut mgr = CapabilityManager::new_for_test();
        let gen0 = ProcessId::new(1, 0);
        let stale = ProcessId::new(1, 1);

        mgr.register_process(gen0).unwrap();
        mgr.grant_system_capability(gen0, CapabilityKind::CreateProcess).unwrap();

        // Stale generation can't query or revoke system caps.
        assert_eq!(
            mgr.has_system_capability(stale, CapabilityKind::CreateProcess),
            Err(CapabilityError::ProcessNotFound)
        );
        assert_eq!(
            mgr.revoke_system_capability(stale, CapabilityKind::CreateProcess),
            Err(CapabilityError::ProcessNotFound)
        );
    }

    #[test]
    fn test_process_id_slot_and_generation_encoding() {
        let pid = ProcessId::new(42, 7);
        assert_eq!(pid.slot(), 42);
        assert_eq!(pid.generation(), 7);

        // Round-trip through raw u64
        let raw = pid.as_raw();
        let restored = ProcessId::from_raw(raw);
        assert_eq!(restored, pid);
        assert_eq!(restored.slot(), 42);
        assert_eq!(restored.generation(), 7);
    }

    #[test]
    fn test_process_id_generation_zero_is_default() {
        let pid = ProcessId::new(5, 0);
        assert_eq!(pid.slot(), 5);
        assert_eq!(pid.generation(), 0);
    }

    // ========================================================================
    // Endpoint registration — CapabilityManager::register_endpoint().
    // ADR-018: a reserved endpoint admits its AID, an unreserved one is
    // first-come.
    // ========================================================================

    /// Two registered processes with distinct Principals.
    fn registration_fixture() -> (Box<CapabilityManager>, ProcessId, ProcessId) {
        let mut mgr = CapabilityManager::new_for_test();
        let first = ProcessId::new(1, 0);
        let second = ProcessId::new(2, 0);
        mgr.register_process(first).unwrap();
        mgr.register_process(second).unwrap();
        let _ = mgr.bind_principal(first, Principal::from_public_key([0x11; 32])).unwrap();
        let _ = mgr.bind_principal(second, Principal::from_public_key([0x22; 32])).unwrap();
        (mgr, first, second)
    }

    #[test]
    fn test_register_unreserved_endpoint_is_first_come() {
        let (mut mgr, first, second) = registration_fixture();
        let endpoint = EndpointId(40);

        assert_eq!(mgr.register_endpoint(first, endpoint, None), Ok(()));
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Held(first));
        assert!(mgr.verify_access(first, endpoint, CapabilityRights::SEND_ONLY).is_ok());
        assert!(mgr.verify_receive(first, endpoint).is_ok());

        // The takeover: a second process registering the same endpoint.
        assert_eq!(
            mgr.register_endpoint(second, endpoint, None),
            Err(RegistrationError::HeldByAnother(first)),
        );
        // It gained nothing and the record did not move.
        assert!(mgr.verify_access(second, endpoint, CapabilityRights::RECV_ONLY).is_err());
        assert_eq!(mgr.get_capabilities(second).unwrap().capability_count(), 0);
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Held(first));
    }

    #[test]
    fn test_register_own_endpoint_again_succeeds() {
        let (mut mgr, first, _second) = registration_fixture();
        let endpoint = EndpointId(40);
        assert_eq!(mgr.register_endpoint(first, endpoint, None), Ok(()));
        assert_eq!(mgr.register_endpoint(first, endpoint, None), Ok(()));
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Held(first));
        assert_eq!(mgr.get_capabilities(first).unwrap().capability_count(), 1);
    }

    #[test]
    fn test_unregister_process_frees_its_registrations() {
        let (mut mgr, first, second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        assert_eq!(mgr.register_endpoint(first, EndpointId(41), None), Ok(()));
        assert_eq!(mgr.register_endpoint(second, EndpointId(42), None), Ok(()));

        mgr.unregister_process(first).unwrap();

        assert_eq!(mgr.endpoint_registrant(EndpointId(40)), EndpointRegistrant::Free);
        assert_eq!(mgr.endpoint_registrant(EndpointId(41)), EndpointRegistrant::Free);
        // Another process's registration is untouched.
        assert_eq!(mgr.endpoint_registrant(EndpointId(42)), EndpointRegistrant::Held(second));
        // The freed endpoint is first-come again.
        assert_eq!(mgr.register_endpoint(second, EndpointId(40), None), Ok(()));
        assert_eq!(mgr.endpoint_registrant(EndpointId(40)), EndpointRegistrant::Held(second));
    }

    #[test]
    fn test_register_reserved_endpoint_admits_only_its_aid() {
        let (mut mgr, first, second) = registration_fixture();
        let endpoint = EndpointId(16);
        let reservation = Some([0x11; 32]);

        assert_eq!(
            mgr.register_endpoint(second, endpoint, reservation),
            Err(RegistrationError::NotReservationOwner),
        );
        assert!(mgr.verify_access(second, endpoint, CapabilityRights::RECV_ONLY).is_err());
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Free);

        assert_eq!(mgr.register_endpoint(first, endpoint, reservation), Ok(()));
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Held(first));
    }

    #[test]
    fn test_register_reserved_endpoint_refuses_an_unbound_caller() {
        let mut mgr = CapabilityManager::new_for_test();
        let unbound = ProcessId::new(3, 0);
        mgr.register_process(unbound).unwrap();
        assert_eq!(
            mgr.register_endpoint(unbound, EndpointId(16), Some([0x11; 32])),
            Err(RegistrationError::NotReservationOwner),
        );
    }

    #[test]
    fn test_register_reserved_endpoint_follows_the_aid_not_the_record() {
        // A restarted service binds the same manifest AID and registers the
        // same endpoint (ADR-018 § Endpoint reservation check): the
        // reservation decides, whatever the record says.
        let mut mgr = CapabilityManager::new_for_test();
        let old = ProcessId::new(1, 0);
        let new = ProcessId::new(2, 0);
        let aid = [0x33; 32];
        for pid in [old, new] {
            mgr.register_process(pid).unwrap();
            let _ = mgr.bind_principal(pid, Principal::from_public_key(aid)).unwrap();
        }
        let endpoint = EndpointId(16);
        assert_eq!(mgr.register_endpoint(old, endpoint, Some(aid)), Ok(()));
        assert_eq!(mgr.register_endpoint(new, endpoint, Some(aid)), Ok(()));
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Held(new));
        // The old process leaving does not free the new one's record.
        mgr.unregister_process(old).unwrap();
        assert_eq!(mgr.endpoint_registrant(endpoint), EndpointRegistrant::Held(new));
    }

    #[test]
    fn test_register_refusals_change_nothing() {
        let (mut mgr, first, _second) = registration_fixture();
        // Out of range.
        assert_eq!(
            mgr.register_endpoint(first, EndpointId(MAX_ENDPOINTS as u32), None),
            Err(RegistrationError::EndpointOutOfRange),
        );
        // Unregistered caller.
        let ghost = ProcessId::new(9, 0);
        assert_eq!(
            mgr.register_endpoint(ghost, EndpointId(40), None),
            Err(RegistrationError::Capability(CapabilityError::ProcessNotFound)),
        );
        assert_eq!(mgr.endpoint_registrant(EndpointId(40)), EndpointRegistrant::Free);
        // A full capability table: the grant fails, so no record is written.
        for ep in 0..MAX_CAPS_PER_PROCESS as u32 {
            mgr.grant_capability(first, EndpointId(1000 + ep), CapabilityRights::SEND_ONLY).unwrap();
        }
        assert_eq!(
            mgr.register_endpoint(first, EndpointId(40), None),
            Err(RegistrationError::Capability(CapabilityError::CapabilityFull)),
        );
        assert_eq!(mgr.endpoint_registrant(EndpointId(40)), EndpointRegistrant::Free);
    }

    #[test]
    fn test_register_endpoint_zero_is_refused() {
        // Endpoint 0 is what `from` carries when the sender has no
        // endpoint. If a process could hold it, an answer to "nobody"
        // would land in that process's queue.
        let (mut mgr, first, _second) = registration_fixture();
        assert_eq!(
            mgr.register_endpoint(first, EndpointId(0), None),
            Err(RegistrationError::SentinelEndpoint),
        );
        // A reservation does not change that.
        assert_eq!(
            mgr.register_endpoint(first, EndpointId(0), Some([0x11; 32])),
            Err(RegistrationError::SentinelEndpoint),
        );
        assert_eq!(mgr.endpoint_registrant(EndpointId(0)), EndpointRegistrant::Free);
        assert_eq!(mgr.get_capabilities(first).unwrap().capability_count(), 0);
        assert_eq!(mgr.sender_endpoint(first, None), Ok(FromEndpoint::NONE));
    }

    // ========================================================================
    // What a registration grants, and who may read a queue.
    // ========================================================================

    const DELEGATE_ONLY: CapabilityRights =
        CapabilityRights { send: false, receive: false, delegate: true, revoke: false };
    const REVOKE_ONLY: CapabilityRights =
        CapabilityRights { send: false, receive: false, delegate: false, revoke: true };

    #[test]
    fn test_registration_grants_send_and_receive_only() {
        // It used to grant every right: a process that registered an
        // endpoint could delegate it to any other process and revoke
        // other holders' capabilities on it, with no manifest row saying so.
        let (mut mgr, first, second) = registration_fixture();
        let endpoint = EndpointId(40);
        assert_eq!(mgr.register_endpoint(first, endpoint, None), Ok(()));

        assert!(mgr.verify_access(first, endpoint, CapabilityRights::SEND_ONLY).is_ok());
        assert!(mgr.verify_access(first, endpoint, CapabilityRights::RECV_ONLY).is_ok());
        assert!(mgr.verify_access(first, endpoint, DELEGATE_ONLY).is_err());
        assert!(mgr.verify_access(first, endpoint, REVOKE_ONLY).is_err());
        assert!(mgr.verify_access(first, endpoint, CapabilityRights::FULL).is_err());

        // What the missing rights were for: neither works now.
        assert!(mgr
            .delegate_capability(first, second, endpoint, CapabilityRights::SEND_ONLY)
            .is_err());
        assert!(mgr.verify_access(second, endpoint, CapabilityRights::SEND_ONLY).is_err());
        mgr.grant_capability(second, endpoint, CapabilityRights::SEND_ONLY).unwrap();
        assert!(mgr.revoke(second, endpoint, first).is_err());
        assert!(mgr.verify_access(second, endpoint, CapabilityRights::SEND_ONLY).is_ok());
    }

    #[test]
    fn test_registration_keeps_rights_already_held() {
        // A manifest row's grants are installed at spawn, before the
        // process registers anything. Registering must add to them, not
        // replace them: `grant` overwrites an entry's rights.
        let (mut mgr, first, _second) = registration_fixture();

        // Receive only (a reserved endpoint's row grant): send is added.
        mgr.grant_capability(first, EndpointId(40), CapabilityRights::RECV_ONLY).unwrap();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        assert!(mgr.verify_access(first, EndpointId(40), CapabilityRights::SEND_ONLY).is_ok());
        assert!(mgr.verify_access(first, EndpointId(40), CapabilityRights::RECV_ONLY).is_ok());
        assert!(mgr.verify_access(first, EndpointId(40), DELEGATE_ONLY).is_err());
        assert!(mgr.verify_access(first, EndpointId(40), REVOKE_ONLY).is_err());

        // A row that declares revoke keeps it; registration adds no delegate.
        mgr.grant_capability(first, EndpointId(41), REVOKE_ONLY).unwrap();
        assert_eq!(mgr.register_endpoint(first, EndpointId(41), None), Ok(()));
        assert!(mgr.verify_access(first, EndpointId(41), REVOKE_ONLY).is_ok());
        assert!(mgr.verify_access(first, EndpointId(41), CapabilityRights::SEND_ONLY).is_ok());
        assert!(mgr.verify_access(first, EndpointId(41), CapabilityRights::RECV_ONLY).is_ok());
        assert!(mgr.verify_access(first, EndpointId(41), DELEGATE_ONLY).is_err());

        // Every right held stays held, and registering twice changes nothing.
        mgr.grant_capability(first, EndpointId(42), CapabilityRights::FULL).unwrap();
        assert_eq!(mgr.register_endpoint(first, EndpointId(42), None), Ok(()));
        assert_eq!(mgr.register_endpoint(first, EndpointId(42), None), Ok(()));
        assert!(mgr.verify_access(first, EndpointId(42), CapabilityRights::FULL).is_ok());
        assert_eq!(mgr.get_capabilities(first).unwrap().capability_count(), 3);
    }

    #[test]
    fn test_receive_needs_the_right_and_the_registration() {
        let (mut mgr, first, second) = registration_fixture();
        let endpoint = EndpointId(40);

        // The right without the registration: a row's receive grant on an
        // endpoint the process has not registered. Nobody reads that queue.
        mgr.grant_capability(first, endpoint, CapabilityRights::RECV_ONLY).unwrap();
        assert_eq!(mgr.verify_receive(first, endpoint), Err(CapabilityError::AccessDenied));

        assert_eq!(mgr.register_endpoint(first, endpoint, None), Ok(()));
        assert_eq!(mgr.verify_receive(first, endpoint), Ok(()));

        // Another process handed the receive right is still not the reader.
        mgr.grant_capability(second, endpoint, CapabilityRights::FULL).unwrap();
        assert_eq!(mgr.verify_receive(second, endpoint), Err(CapabilityError::AccessDenied));

        // The registration without the right (the capability revoked
        // after registering): refused as well.
        mgr.revoke_capability(first, endpoint).unwrap();
        assert_eq!(mgr.verify_receive(first, endpoint), Err(CapabilityError::AccessDenied));

        // No capability at all, an id that is not an endpoint, a process
        // that is not registered.
        assert_eq!(mgr.verify_receive(second, EndpointId(41)), Err(CapabilityError::AccessDenied));
        assert_eq!(
            mgr.verify_receive(first, EndpointId(MAX_ENDPOINTS as u32)),
            Err(CapabilityError::AccessDenied),
        );
        assert_eq!(
            mgr.verify_receive(ProcessId::new(9, 0), endpoint),
            Err(CapabilityError::ProcessNotFound),
        );
    }

    #[test]
    fn test_reserved_endpoint_has_one_reader_at_a_time() {
        // Two live processes of one manifest row: a restarted service and
        // a predecessor that is not reaped yet. Both hold the row's
        // receive grant. Before this rule both could drain the queue.
        let mut mgr = CapabilityManager::new_for_test();
        let old = ProcessId::new(1, 0);
        let new = ProcessId::new(2, 0);
        let aid = [0x33; 32];
        let endpoint = EndpointId(16);
        for pid in [old, new] {
            mgr.register_process(pid).unwrap();
            let _ = mgr.bind_principal(pid, Principal::from_public_key(aid)).unwrap();
            mgr.grant_capability(pid, endpoint, CapabilityRights::RECV_ONLY).unwrap();
        }

        assert_eq!(mgr.register_endpoint(old, endpoint, Some(aid)), Ok(()));
        assert_eq!(mgr.verify_receive(old, endpoint), Ok(()));
        assert_eq!(mgr.verify_receive(new, endpoint), Err(CapabilityError::AccessDenied));

        assert_eq!(mgr.register_endpoint(new, endpoint, Some(aid)), Ok(()));
        assert_eq!(mgr.verify_receive(new, endpoint), Ok(()));
        assert_eq!(mgr.verify_receive(old, endpoint), Err(CapabilityError::AccessDenied));

        // The predecessor's exit frees nothing of the successor's.
        let freed = mgr.unregister_process(old).unwrap();
        assert!(freed.is_empty());
        assert_eq!(mgr.verify_receive(new, endpoint), Ok(()));
    }

    #[test]
    fn test_unregister_process_returns_the_endpoints_it_freed() {
        let (mut mgr, first, second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        assert_eq!(mgr.register_endpoint(first, EndpointId(63), None), Ok(()));
        assert_eq!(mgr.register_endpoint(second, EndpointId(42), None), Ok(()));
        // A capability on an endpoint is not a registration of it.
        mgr.grant_capability(first, EndpointId(43), CapabilityRights::FULL).unwrap();

        let freed = mgr.unregister_process(first).unwrap();
        let mut members = freed.iter();
        assert_eq!(members.next(), Some(EndpointId(40)));
        assert_eq!(members.next(), Some(EndpointId(63)));
        assert_eq!(members.next(), None);
        assert!(!freed.contains(EndpointId(42)));
        assert!(!freed.contains(EndpointId(43)));

        // A process that registered nothing frees nothing.
        let third = ProcessId::new(3, 0);
        mgr.register_process(third).unwrap();
        assert!(mgr.unregister_process(third).unwrap().is_empty());
    }

    #[test]
    fn test_endpoint_set_membership() {
        let mut set = EndpointSet::EMPTY;
        assert!(set.is_empty());
        assert_eq!(set.iter().next(), None);

        let last = EndpointId(MAX_ENDPOINTS as u32 - 1);
        set.insert(EndpointId(0));
        set.insert(EndpointId(5));
        set.insert(last);
        set.insert(EndpointId(5));
        assert!(!set.is_empty());
        assert!(set.contains(EndpointId(0)));
        assert!(set.contains(EndpointId(5)));
        assert!(set.contains(last));
        assert!(!set.contains(EndpointId(4)));
        assert_eq!(set.iter().count(), 3);

        // An id that is not an endpoint is never a member, in or out.
        let beyond = EndpointId(MAX_ENDPOINTS as u32);
        set.insert(beyond);
        set.insert(EndpointId(u32::MAX));
        assert!(!set.contains(beyond));
        assert!(!set.contains(EndpointId(u32::MAX)));
        set.remove(beyond);
        assert_eq!(set.iter().count(), 3);

        set.remove(EndpointId(5));
        set.remove(EndpointId(5));
        assert!(!set.contains(EndpointId(5)));
        set.remove(EndpointId(0));
        set.remove(last);
        assert!(set.is_empty());
        assert_eq!(set, EndpointSet::EMPTY);
    }

    // ========================================================================
    // A message's `from` — CapabilityManager::sender_endpoint().
    // ADR-005 § 1: the sender's own endpoint, or none.
    // ========================================================================

    #[test]
    fn test_sender_with_no_endpoint_sends_from_none() {
        // The process slot used to stand in here. Slot 1 and endpoint 1
        // are different things: endpoint 1 is another process's queue.
        let (mut mgr, first, second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(second, EndpointId(1), None), Ok(()));

        let from = mgr.sender_endpoint(first, None).unwrap();
        assert!(from.is_none());
        assert_eq!(from.endpoint(), EndpointId(0));
        assert_ne!(from.endpoint().0, first.slot());
    }

    #[test]
    fn test_sender_default_is_its_first_registered_endpoint() {
        let (mut mgr, first, _second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        assert_eq!(mgr.register_endpoint(first, EndpointId(41), None), Ok(()));
        // Registering the first one again does not move the default.
        assert_eq!(mgr.register_endpoint(first, EndpointId(41), None), Ok(()));

        let from = mgr.sender_endpoint(first, None).unwrap();
        assert!(!from.is_none());
        assert_eq!(from.endpoint(), EndpointId(40));
    }

    #[test]
    fn test_sender_may_name_any_endpoint_it_holds() {
        let (mut mgr, first, _second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        assert_eq!(mgr.register_endpoint(first, EndpointId(41), None), Ok(()));

        let from = mgr.sender_endpoint(first, Some(EndpointId(41))).unwrap();
        assert_eq!(from.endpoint(), EndpointId(41));
        let from = mgr.sender_endpoint(first, Some(EndpointId(40))).unwrap();
        assert_eq!(from.endpoint(), EndpointId(40));
    }

    #[test]
    fn test_sender_may_not_name_an_endpoint_it_does_not_hold() {
        let (mut mgr, first, second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        assert_eq!(mgr.register_endpoint(second, EndpointId(42), None), Ok(()));

        // Another process's endpoint: replies would land in its queue.
        assert_eq!(
            mgr.sender_endpoint(first, Some(EndpointId(42))),
            Err(CapabilityError::AccessDenied),
        );
        // An endpoint nobody holds.
        assert_eq!(
            mgr.sender_endpoint(first, Some(EndpointId(43))),
            Err(CapabilityError::AccessDenied),
        );
        // A capability on the endpoint is not a registration of it.
        mgr.grant_capability(first, EndpointId(42), CapabilityRights::FULL).unwrap();
        assert_eq!(
            mgr.sender_endpoint(first, Some(EndpointId(42))),
            Err(CapabilityError::AccessDenied),
        );
        // Out of range, and the sentinel named outright.
        assert_eq!(
            mgr.sender_endpoint(first, Some(EndpointId(MAX_ENDPOINTS as u32))),
            Err(CapabilityError::AccessDenied),
        );
        assert_eq!(
            mgr.sender_endpoint(first, Some(EndpointId(0))),
            Err(CapabilityError::AccessDenied),
        );
    }

    #[test]
    fn test_sender_default_is_none_once_its_endpoint_is_taken_over() {
        // A restarted service registers the reserved endpoint its
        // predecessor still names as its default. The predecessor's
        // messages must stop claiming that queue.
        let mut mgr = CapabilityManager::new_for_test();
        let old = ProcessId::new(1, 0);
        let new = ProcessId::new(2, 0);
        let aid = [0x33; 32];
        for pid in [old, new] {
            mgr.register_process(pid).unwrap();
            let _ = mgr.bind_principal(pid, Principal::from_public_key(aid)).unwrap();
        }
        let endpoint = EndpointId(16);
        assert_eq!(mgr.register_endpoint(old, endpoint, Some(aid)), Ok(()));
        assert_eq!(mgr.sender_endpoint(old, None).unwrap().endpoint(), endpoint);

        assert_eq!(mgr.register_endpoint(new, endpoint, Some(aid)), Ok(()));
        assert_eq!(mgr.sender_endpoint(old, None), Ok(FromEndpoint::NONE));
        assert_eq!(mgr.sender_endpoint(new, None).unwrap().endpoint(), endpoint);
        assert_eq!(
            mgr.sender_endpoint(old, Some(endpoint)),
            Err(CapabilityError::AccessDenied),
        );
    }

    #[test]
    fn test_sender_endpoint_does_not_survive_slot_reuse() {
        // The default lives in the capability table, which is dropped
        // with the process: the next occupant of the slot starts with
        // none, whatever its predecessor registered.
        let (mut mgr, first, _second) = registration_fixture();
        assert_eq!(mgr.register_endpoint(first, EndpointId(40), None), Ok(()));
        mgr.unregister_process(first).unwrap();

        let reborn = ProcessId::new(first.slot(), first.generation() + 1);
        mgr.register_process(reborn).unwrap();
        assert_eq!(mgr.sender_endpoint(reborn, None), Ok(FromEndpoint::NONE));
        // The stale id resolves to nothing.
        assert_eq!(
            mgr.sender_endpoint(first, None),
            Err(CapabilityError::ProcessNotFound),
        );
    }

    // ========================================================================
    // The reply right — verify_send(), note_user_enqueue().
    // ADR-005 § 1: a process may answer the registrant that wrote to it.
    // ========================================================================

    const CLIENT_ENDPOINT: EndpointId = EndpointId(40);
    const SERVICE_ENDPOINT: EndpointId = EndpointId(41);

    /// A client holding `CLIENT_ENDPOINT` and send on `SERVICE_ENDPOINT`,
    /// and a service holding `SERVICE_ENDPOINT` and nothing on the
    /// client's endpoint: the shape every request/reply pair has once
    /// manifest rows stop granting send on every endpoint.
    fn reply_fixture() -> (Box<CapabilityManager>, ProcessId, ProcessId) {
        let (mut mgr, client, service) = registration_fixture();
        assert_eq!(mgr.register_endpoint(client, CLIENT_ENDPOINT, None), Ok(()));
        assert_eq!(mgr.register_endpoint(service, SERVICE_ENDPOINT, None), Ok(()));
        mgr.grant_capability(client, SERVICE_ENDPOINT, CapabilityRights::SEND_ONLY).unwrap();
        (mgr, client, service)
    }

    /// The client's default `from`, as `SYS_WRITE` would compute it.
    fn client_from(mgr: &CapabilityManager, client: ProcessId) -> FromEndpoint {
        mgr.sender_endpoint(client, None).unwrap()
    }

    #[test]
    fn test_reply_right_is_earned_by_a_message_from_the_registrant() {
        let (mut mgr, client, service) = reply_fixture();

        // Before the client writes, the service may not write to it.
        assert_eq!(mgr.verify_send(service, CLIENT_ENDPOINT), Err(CapabilityError::AccessDenied));
        assert!(!mgr.has_reply_right(service, CLIENT_ENDPOINT));

        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));

        assert_eq!(mgr.verify_send(service, CLIENT_ENDPOINT), Ok(SendBasis::ReplyRight));
        assert!(mgr.has_reply_right(service, CLIENT_ENDPOINT));
        // The right is for that endpoint and that process only.
        assert_eq!(mgr.verify_send(service, EndpointId(42)), Err(CapabilityError::AccessDenied));
        assert!(!mgr.has_reply_right(client, CLIENT_ENDPOINT));
        assert!(!mgr.has_reply_right(client, SERVICE_ENDPOINT));
        // The client sends on its grant, as before.
        assert_eq!(mgr.verify_send(client, SERVICE_ENDPOINT), Ok(SendBasis::Grant));
    }

    #[test]
    fn test_reply_right_is_not_a_capability() {
        // It admits a send and nothing else: it is not in the table, so
        // it cannot be delegated, it confers no receive, and a table
        // check for send does not see it.
        let (mut mgr, client, service) = reply_fixture();
        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));

        assert!(mgr.verify_access(service, CLIENT_ENDPOINT, CapabilityRights::SEND_ONLY).is_err());
        assert!(mgr.verify_receive(service, CLIENT_ENDPOINT).is_err());
        assert!(mgr
            .delegate_capability(service, client, CLIENT_ENDPOINT, CapabilityRights::SEND_ONLY)
            .is_err());
    }

    #[test]
    fn test_send_reports_the_grant_when_both_hold() {
        let (mut mgr, client, service) = reply_fixture();
        mgr.grant_capability(service, CLIENT_ENDPOINT, CapabilityRights::SEND_ONLY).unwrap();
        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));
        assert_eq!(mgr.verify_send(service, CLIENT_ENDPOINT), Ok(SendBasis::Grant));
    }

    #[test]
    fn test_no_reply_right_without_a_from() {
        let (mut mgr, client, service) = reply_fixture();
        assert_eq!(mgr.note_user_enqueue(client, FromEndpoint::NONE, SERVICE_ENDPOINT), None);
        assert_eq!(
            mgr.process_caps[service.slot() as usize].as_ref().unwrap().reply_rights,
            EndpointSet::EMPTY,
        );
    }

    #[test]
    fn test_no_reply_right_for_an_endpoint_the_sender_does_not_hold() {
        // `sender_endpoint` never produces such a `from`; the recording
        // step refuses it anyway.
        let (mut mgr, client, service) = reply_fixture();
        // The service's own endpoint, and one nobody holds.
        for forged in [SERVICE_ENDPOINT, EndpointId(42)] {
            assert_eq!(mgr.note_user_enqueue(client, FromEndpoint(forged), SERVICE_ENDPOINT), None);
        }
        assert_eq!(
            mgr.process_caps[service.slot() as usize].as_ref().unwrap().reply_rights,
            EndpointSet::EMPTY,
        );
    }

    #[test]
    fn test_no_reply_right_when_nobody_holds_the_destination() {
        let (mut mgr, client, service) = reply_fixture();
        let from = client_from(&mgr, client);
        let unheld = EndpointId(42);
        assert_eq!(mgr.note_user_enqueue(client, from, unheld), None);
        assert!(!mgr.has_reply_right(service, CLIENT_ENDPOINT));

        // Whoever registers the number afterwards did not receive the
        // message (a granted registration clears the queue) and has no
        // right to answer it.
        let late = ProcessId::new(3, 0);
        mgr.register_process(late).unwrap();
        assert_eq!(mgr.register_endpoint(late, unheld, None), Ok(()));
        assert!(!mgr.has_reply_right(late, CLIENT_ENDPOINT));
    }

    #[test]
    fn test_no_reply_right_through_a_kernel_endpoint() {
        // The four endpoints with the kernel at one end are outside the
        // rule in both directions.
        let ids = crate::ipc::KERNEL_ENDPOINT_IDS;
        for kernel_endpoint in [ids.policy_query, ids.policy_reply, ids.block_command, ids.block_reply] {
            let kernel_endpoint = EndpointId(kernel_endpoint);

            // A service that holds one (the policy service's 22) and
            // names it as its `from` gives nobody a right to write there.
            let (mut mgr, client, service) = reply_fixture();
            assert_eq!(mgr.register_endpoint(service, kernel_endpoint, None), Ok(()));
            assert_eq!(
                mgr.note_user_enqueue(service, FromEndpoint(kernel_endpoint), CLIENT_ENDPOINT),
                None,
            );
            assert!(!mgr.has_reply_right(client, kernel_endpoint));

            // And a message enqueued on one gives its holder no right.
            let from = client_from(&mgr, client);
            assert_eq!(mgr.note_user_enqueue(client, from, kernel_endpoint), None);
            assert!(!mgr.has_reply_right(service, CLIENT_ENDPOINT));
        }
    }

    #[test]
    fn test_send_to_a_kernel_endpoint_is_refused_whatever_is_held() {
        let ids = crate::ipc::KERNEL_ENDPOINT_IDS;
        for kernel_endpoint in [ids.policy_query, ids.policy_reply, ids.block_command, ids.block_reply] {
            let kernel_endpoint = EndpointId(kernel_endpoint);
            let (mut mgr, client, _service) = reply_fixture();
            mgr.grant_capability(client, kernel_endpoint, CapabilityRights::FULL).unwrap();
            // A bit that the recording step would never set.
            mgr.process_caps[client.slot() as usize]
                .as_mut()
                .unwrap()
                .reply_rights
                .insert(kernel_endpoint);
            assert_eq!(
                mgr.verify_send(client, kernel_endpoint),
                Err(CapabilityError::AccessDenied),
                "endpoint {}",
                kernel_endpoint.0,
            );
        }
    }

    #[test]
    fn test_reply_right_ends_when_the_registrant_exits() {
        let (mut mgr, client, service) = reply_fixture();
        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));

        mgr.unregister_process(client).unwrap();
        assert!(!mgr.has_reply_right(service, CLIENT_ENDPOINT));
        assert_eq!(mgr.verify_send(service, CLIENT_ENDPOINT), Err(CapabilityError::AccessDenied));

        // The next process to register the number is not written to by
        // a service its predecessor spoke to.
        let next = ProcessId::new(3, 0);
        mgr.register_process(next).unwrap();
        assert_eq!(mgr.register_endpoint(next, CLIENT_ENDPOINT, None), Ok(()));
        assert_eq!(mgr.verify_send(service, CLIENT_ENDPOINT), Err(CapabilityError::AccessDenied));
    }

    #[test]
    fn test_reply_right_ends_when_the_registrant_is_replaced() {
        // A reserved endpoint taken over by a second process of its AID:
        // a change of registrant.
        let mut mgr = CapabilityManager::new_for_test();
        let old = ProcessId::new(1, 0);
        let new = ProcessId::new(2, 0);
        let service = ProcessId::new(3, 0);
        let aid = [0x33; 32];
        for pid in [old, new] {
            mgr.register_process(pid).unwrap();
            let _ = mgr.bind_principal(pid, Principal::from_public_key(aid)).unwrap();
        }
        mgr.register_process(service).unwrap();
        let reserved = EndpointId(16);
        assert_eq!(mgr.register_endpoint(old, reserved, Some(aid)), Ok(()));
        assert_eq!(mgr.register_endpoint(service, SERVICE_ENDPOINT, None), Ok(()));

        // Each writes to the other: the service may answer 16, and the
        // old process may answer the service.
        let from = mgr.sender_endpoint(old, None).unwrap();
        assert_eq!(mgr.note_user_enqueue(old, from, SERVICE_ENDPOINT), Some(service));
        let from = mgr.sender_endpoint(service, None).unwrap();
        assert_eq!(mgr.note_user_enqueue(service, from, reserved), Some(old));
        assert!(mgr.has_reply_right(service, reserved));
        assert!(mgr.has_reply_right(old, SERVICE_ENDPOINT));

        assert_eq!(mgr.register_endpoint(new, reserved, Some(aid)), Ok(()));

        // The service's right named the old registrant: gone.
        assert!(!mgr.has_reply_right(service, reserved));
        // The old process earned its right through the endpoint it lost.
        assert!(!mgr.has_reply_right(old, SERVICE_ENDPOINT));
        // The new registrant starts with none and earns its own.
        assert!(!mgr.has_reply_right(new, SERVICE_ENDPOINT));
        let from = mgr.sender_endpoint(new, None).unwrap();
        assert_eq!(mgr.note_user_enqueue(new, from, SERVICE_ENDPOINT), Some(service));
        assert!(mgr.has_reply_right(service, reserved));
    }

    #[test]
    fn test_repeat_registration_keeps_reply_rights() {
        // A process registering its own endpoint again is not a change
        // of registrant.
        let (mut mgr, client, service) = reply_fixture();
        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));
        let from = mgr.sender_endpoint(service, None).unwrap();
        assert_eq!(mgr.note_user_enqueue(service, from, CLIENT_ENDPOINT), Some(client));

        assert_eq!(mgr.register_endpoint(client, CLIENT_ENDPOINT, None), Ok(()));
        assert!(mgr.has_reply_right(service, CLIENT_ENDPOINT));
        assert!(mgr.has_reply_right(client, SERVICE_ENDPOINT));
    }

    #[test]
    fn test_reply_rights_do_not_survive_slot_reuse() {
        let (mut mgr, client, service) = reply_fixture();
        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));

        mgr.unregister_process(service).unwrap();
        let reborn = ProcessId::new(service.slot(), service.generation() + 1);
        mgr.register_process(reborn).unwrap();
        assert!(!mgr.has_reply_right(reborn, CLIENT_ENDPOINT));
        assert_eq!(mgr.verify_send(reborn, CLIENT_ENDPOINT), Err(CapabilityError::AccessDenied));
        // The stale id holds nothing.
        assert!(!mgr.has_reply_right(service, CLIENT_ENDPOINT));
        assert_eq!(mgr.verify_send(service, CLIENT_ENDPOINT), Err(CapabilityError::ProcessNotFound));
    }

    #[test]
    fn test_revoke_all_clears_reply_rights() {
        let (mut mgr, client, service) = reply_fixture();
        let from = client_from(&mgr, client);
        assert_eq!(mgr.note_user_enqueue(client, from, SERVICE_ENDPOINT), Some(service));

        mgr.revoke_all_for_process(service).unwrap();
        assert!(!mgr.has_reply_right(service, CLIENT_ENDPOINT));
    }

    #[test]
    fn test_endpoint_set_subtract() {
        let mut set = EndpointSet::EMPTY;
        let last = EndpointId(MAX_ENDPOINTS as u32 - 1);
        for endpoint in [EndpointId(1), EndpointId(5), last] {
            set.insert(endpoint);
        }
        let mut gone = EndpointSet::EMPTY;
        gone.insert(EndpointId(5));
        gone.insert(EndpointId(7));
        gone.insert(last);

        set.subtract(&gone);
        assert!(set.contains(EndpointId(1)));
        assert!(!set.contains(EndpointId(5)));
        assert!(!set.contains(last));
        assert_eq!(set.iter().count(), 1);

        set.subtract(&EndpointSet::EMPTY);
        assert_eq!(set.iter().count(), 1);
    }
}
