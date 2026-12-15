// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Userspace process loader with verify-before-execute security gate
//!
//! Loads ELF binaries into isolated per-process address spaces. Every binary
//! passes through a `BinaryVerifier` before any memory is allocated or mapped.
//!
//! Pipeline: parse ELF → collect segments → **verify** → allocate + map → create task

pub mod elf;

use crate::ipc::ProcessId;
use crate::memory::frame_allocator::{FrameAllocator, PAGE_SIZE};
use crate::memory::paging;
use crate::process::ProcessTable;
use crate::scheduler::{Priority, Scheduler, TaskId};
use elf::{ElfBinary, ElfError, SegmentLoad};

extern crate alloc;
use alloc::alloc::{alloc, Layout};
use core::mem::size_of;

// ============================================================================
// Constants
// ============================================================================

/// SCAFFOLDING: per-task kernel stack size (8 KiB).
/// Why: small because syscall handlers are currently shallow. Linux uses 16 KiB.
/// Replace when: first deep call chain — recursive ELF verifier, signed-object
///      validator with stack-allocated context, channel teardown that walks
///      process tables. Watch for stack-overflow double-faults landing on IST1.
///      See docs/ASSUMPTIONS.md.
/// SCAFFOLDING: per-task kernel stack size.
/// Why: the original 8 KiB was an unconscious bound — never sized for the
/// real frame budget. Real kernel paths in this build push past it
/// (debug `blake3::avx2::hash8` alone wants ~272 KiB; even fixed paths
/// like channel revoke briefly held arrays in the tens of KiB). Adjacent
/// kstacks are heap-allocated contiguously with no guard pages, so an
/// overflow corrupts the next task's saved context and produces a GPF
/// or silent reschedule death. 32 KiB gives ~4× headroom over current
/// observed usage and costs MAX_TASKS × 32 KiB ≈ 8 MiB of kernel memory.
/// Replace when: per-kstack guard-page mapping lands (then this becomes a
/// HARDWARE-bounded value driven by the page-fault report, not a guess).
///
/// `pub` so `reaper::free_kernel_stack` can reconstruct the exact `Layout`
/// when freeing a terminated task's stack (ADR-034 Phase A) — the deferred
/// free must use the same size this allocation used.
pub const KERNEL_STACK_SIZE: usize = 32 * 1024;

/// SCAFFOLDING: default user stack 16 pages (64 KiB).
/// Why: conservative default that fits all current services.
/// Replace when: per-service decision; should become a process descriptor field
///      rather than a constant once different services have different needs.
///      See docs/ASSUMPTIONS.md.
const DEFAULT_STACK_PAGES: usize = 16;

/// Default user stack top virtual address
const DEFAULT_STACK_TOP: u64 = 0x80_0000;

/// SCAFFOLDING: maximum total memory for a single process (256 MiB).
/// Why: ELF verifier hard cap; prevents OOM via crafted binaries.
/// Replace when: a legitimate user-space service needs > 256 MiB. Fine for now.
///      See docs/ASSUMPTIONS.md.
const MAX_PROCESS_MEMORY: u64 = 256 * 1024 * 1024;

/// Canonical user-space boundary (x86-64 lower half)
const USER_SPACE_END: u64 = 0x0000_8000_0000_0000;

// ============================================================================
// Errors
// ============================================================================

/// Errors that can occur during process loading
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderError {
    /// ELF parsing or validation failed
    Elf(ElfError),
    /// Binary was rejected by the verifier
    Denied(DenyReason),
    /// Frame allocator out of memory
    FrameAllocationFailed,
    /// Page table operation failed
    PagingFailed,
    /// Failed to create process in process table
    ProcessCreationFailed,
    /// Scheduler has no free task slots
    SchedulerFull,
    /// Failed to allocate kernel stack
    KernelStackAllocationFailed,
}

impl core::fmt::Display for LoaderError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::Elf(e) => write!(f, "ELF error: {}", e),
            Self::Denied(r) => write!(f, "Verification denied: {:?}", r),
            Self::FrameAllocationFailed => write!(f, "Frame allocation failed"),
            Self::PagingFailed => write!(f, "Page table operation failed"),
            Self::ProcessCreationFailed => write!(f, "Process creation failed"),
            Self::SchedulerFull => write!(f, "Scheduler full"),
            Self::KernelStackAllocationFailed => write!(f, "Kernel stack allocation failed"),
        }
    }
}

// ============================================================================
// Verify-before-execute security gate
// ============================================================================

/// Reason a binary was denied execution
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// Entry point is not within any loadable segment
    EntryPointOutOfRange,
    /// A segment maps into kernel address space
    SegmentInKernelSpace,
    /// A segment is both writable and executable (W^X violation)
    WritableAndExecutable,
    /// Two LOAD segments overlap in virtual memory
    OverlappingSegments,
    /// Two LOAD segments share a 4 KiB page in virtual memory but disagree
    /// on permissions (e.g. one RX and one RW). The first segment's perms
    /// would silently win at map time, producing a W^X violation that
    /// survives signature verification. T-5 in docs/threat-model.md.
    PagePermConflict,
    /// Total memory footprint exceeds allowed limit
    ExcessiveMemory,
    /// Custom policy rejection (for extended verifiers)
    PolicyViolation,
    /// Binary is not signed (signature trailer missing)
    MissingSignature,
    /// Ed25519 signature verification failed
    InvalidSignature,
    /// `ARCSIG` trailer is present but its (version, algo) tuple is not
    /// supported by this kernel build (e.g. a v2 trailer or ML-DSA-65
    /// signature loaded by a kernel that only knows v1 Ed25519). Distinct
    /// from `MissingSignature` so the audit trail can tell a downgrade
    /// attempt from an unsigned binary.
    UnsupportedSignatureFormat,
}

/// Result of binary verification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyResult {
    /// Binary is allowed to execute
    Allow,
    /// Binary is denied execution
    Deny(DenyReason),
}

/// Pre-execution binary verification trait.
///
/// Implementations inspect parsed ELF metadata **before** any memory is
/// allocated or mapped. This is the zero-trust "verify before execute" gate.
///
/// The verifier receives:
/// - `binary`: raw ELF bytes (for hash/signature checks)
/// - `metadata`: parsed ELF overview (entry point, load range)
/// - `segments`: all PT_LOAD segments with permissions
pub trait BinaryVerifier {
    fn verify(
        &self,
        binary: &[u8],
        metadata: &ElfBinary,
        segments: &[SegmentLoad],
    ) -> VerifyResult;
}

/// Default verifier enforcing zero-trust security policies.
///
/// Checks:
/// 1. Entry point falls within a LOAD segment
/// 2. All segments are in user space (below canonical hole)
/// 3. W^X: no segment is both writable and executable
/// 4. No overlapping segments (byte-level intersection)
///    - No page-level permission conflict between two segments
///      sharing a 4 KiB page with different perms (4a; T-5 in
///      docs/threat-model.md)
/// 5. Total memory footprint within limit
pub struct DefaultVerifier {
    /// Maximum allowed total memory (bytes)
    pub max_memory: u64,
}

impl Default for DefaultVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultVerifier {
    pub fn new() -> Self {
        Self {
            max_memory: MAX_PROCESS_MEMORY,
        }
    }
}

impl BinaryVerifier for DefaultVerifier {
    fn verify(
        &self,
        _binary: &[u8],
        metadata: &ElfBinary,
        segments: &[SegmentLoad],
    ) -> VerifyResult {
        // 1. Entry point must be within a LOAD segment
        let entry = metadata.entry_point;
        let entry_in_segment = segments.iter().any(|seg| {
            let seg_end = seg.vaddr.saturating_add(seg.memsz);
            entry >= seg.vaddr && entry < seg_end
        });
        if !entry_in_segment {
            return VerifyResult::Deny(DenyReason::EntryPointOutOfRange);
        }

        let mut total_memory: u64 = 0;

        for seg in segments {
            // 2. All segments must be in user space
            let seg_end = seg.vaddr.saturating_add(seg.memsz);
            if seg.vaddr >= USER_SPACE_END || seg_end > USER_SPACE_END {
                return VerifyResult::Deny(DenyReason::SegmentInKernelSpace);
            }

            // 3. W^X enforcement: no segment may be both writable and executable
            if seg.writable && seg.executable {
                return VerifyResult::Deny(DenyReason::WritableAndExecutable);
            }

            total_memory = total_memory.saturating_add(seg.memsz);
        }

        // 4. No overlapping segments (byte-level intersection — catches
        //    duplicate / aliased mappings).
        for i in 0..segments.len() {
            for j in (i + 1)..segments.len() {
                let a = &segments[i];
                let b = &segments[j];
                let a_end = a.vaddr.saturating_add(a.memsz);
                let b_end = b.vaddr.saturating_add(b.memsz);
                if a.vaddr < b_end && b.vaddr < a_end {
                    return VerifyResult::Deny(DenyReason::OverlappingSegments);
                }
            }
        }

        // 4a. T-5 (docs/threat-model.md): no page-level permission conflict.
        //     Distinct from #4 — two segments may not byte-overlap but still
        //     share a 4 KiB page (e.g. .text RX ending at vaddr+0x800 plus
        //     .data RW starting at vaddr+0x800; same page 0x000 with
        //     conflicting perms). The mapping path picks the first segment's
        //     perms for the shared page, silently downgrading W^X. Reject
        //     loud rather than recovering quietly — first-party linker
        //     scripts already use ALIGN(4096) before .data; this turns the
        //     discipline into a structural invariant signed binaries can't
        //     bypass.
        for i in 0..segments.len() {
            for j in (i + 1)..segments.len() {
                let a = &segments[i];
                let b = &segments[j];
                let a_end = a.vaddr.saturating_add(a.memsz);
                let b_end = b.vaddr.saturating_add(b.memsz);
                let a_page_start = a.vaddr & !(PAGE_SIZE - 1);
                let a_page_end = a_end.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                let b_page_start = b.vaddr & !(PAGE_SIZE - 1);
                let b_page_end = b_end.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                let pages_overlap = a_page_start < b_page_end && b_page_start < a_page_end;
                let perms_differ =
                    a.writable != b.writable || a.executable != b.executable;
                if pages_overlap && perms_differ {
                    return VerifyResult::Deny(DenyReason::PagePermConflict);
                }
            }
        }

        // 5. Total memory within limit
        if total_memory > self.max_memory {
            return VerifyResult::Deny(DenyReason::ExcessiveMemory);
        }

        VerifyResult::Allow
    }
}

// ============================================================================
// Signed binary verification
// ============================================================================

/// Signature trailer appended to ELF binaries by the host-side signing tool.
///
/// Format (v1 + Ed25519, 72 bytes total):
/// `[original ELF bytes][sig: 64 bytes]["ARCSIG"][version: u8 = 1][algo: u8 = 0]`
///
/// The 8-byte trailer header has two independent dispatch axes:
/// - **byte [N-2]** = trailer-format-version (1 today; bumped only when the
///   *layout* changes for non-crypto reasons, e.g. embedding a key-id).
/// - **byte [N-1]** = signature algorithm (0 = Ed25519; matches the
///   `SignatureAlgorithm` u8 values that will be lifted into `src/crypto/`
///   alongside the future `crypto::verify` dispatch boundary).
///
/// The signature covers `blake3(elf_bytes)`, not raw bytes, so YubiKey signing
/// only feeds a 32-byte hash through the smart-card interface.
pub const SIGNATURE_TRAILER_PREFIX: &[u8; 6] = b"ARCSIG";
/// Length of the fixed-shape trailer header: prefix(6) + version(1) + algo(1).
pub const SIGNATURE_TRAILER_HEADER_LEN: usize = 8;
/// v1 trailer-format-version.
pub const TRAILER_VERSION_V1: u8 = 1;
/// Ed25519 algorithm tag — matches the v1.5 `SignatureAlgorithm::Ed25519` u8.
pub const TRAILER_ALGO_ED25519: u8 = 0;
/// Total trailer size for the (v1, Ed25519) shape: 64-byte signature + 8-byte header.
pub const SIGNATURE_TRAILER_V1_ED25519_SIZE: usize = 64 + SIGNATURE_TRAILER_HEADER_LEN;

/// Backward-compat alias for tests that emit v1 Ed25519 trailers.
/// New code should construct trailers via the (version, algo) bytes directly.
pub const SIGNATURE_TRAILER_MAGIC: &[u8; 8] = b"ARCSIG\x01\x00";
/// Backward-compat alias. Equal to `SIGNATURE_TRAILER_V1_ED25519_SIZE`; kept
/// because existing tests use the legacy constant name.
pub const SIGNATURE_TRAILER_SIZE: usize = SIGNATURE_TRAILER_V1_ED25519_SIZE;

/// Result of inspecting an ELF binary for an `ARCSIG` signature trailer.
#[derive(Debug, Clone, Copy)]
pub enum TrailerStatus<'a> {
    /// No `ARCSIG` trailer detected — the binary is unsigned.
    Absent,
    /// `ARCSIG` trailer is present, but its (version, algo) tuple is not
    /// supported by this kernel build (e.g. a future v2 / ML-DSA trailer
    /// loaded by an old kernel). Recorded explicitly so the verifier can
    /// distinguish "unsigned" from "signed but I don't speak this version."
    Unsupported { version: u8, algo: u8 },
    /// A v1 trailer with an Ed25519 signature.
    V1Ed25519 { elf: &'a [u8], sig: [u8; 64] },
}

/// Inspect a binary for an `ARCSIG` signature trailer and dispatch on its
/// (version, algo) tuple.
///
/// Backward compat: a binary with the legacy magic suffix `ARCSIG\x01\x00` is
/// interpreted as `(version=1, algo=0)` — i.e. v1 + Ed25519 — and parses as
/// [`TrailerStatus::V1Ed25519`]. Existing signed binaries continue to verify
/// without modification.
pub fn parse_signature_trailer(binary: &[u8]) -> TrailerStatus<'_> {
    if binary.len() < SIGNATURE_TRAILER_HEADER_LEN {
        return TrailerStatus::Absent;
    }
    let header_start = binary.len() - SIGNATURE_TRAILER_HEADER_LEN;
    if &binary[header_start..header_start + 6] != SIGNATURE_TRAILER_PREFIX {
        return TrailerStatus::Absent;
    }
    let version = binary[header_start + 6];
    let algo = binary[header_start + 7];

    match (version, algo) {
        (TRAILER_VERSION_V1, TRAILER_ALGO_ED25519) => {
            if binary.len() < SIGNATURE_TRAILER_V1_ED25519_SIZE {
                return TrailerStatus::Unsupported { version, algo };
            }
            let sig_start = binary.len() - SIGNATURE_TRAILER_V1_ED25519_SIZE;
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&binary[sig_start..header_start]);
            TrailerStatus::V1Ed25519 {
                elf: &binary[..sig_start],
                sig,
            }
        }
        _ => TrailerStatus::Unsupported { version, algo },
    }
}

/// Strip the signature trailer from a signed binary.
///
/// Returns `Some((elf_bytes, signature_bytes))` only for v1 + Ed25519 trailers
/// (the only shape known today). Other shapes return `None` and are
/// indistinguishable here from "unsigned"; callers that need to distinguish
/// "unsigned" from "signed-but-unsupported-format" should use
/// [`parse_signature_trailer`] instead.
pub fn strip_signature_trailer(binary: &[u8]) -> Option<(&[u8], [u8; 64])> {
    match parse_signature_trailer(binary) {
        TrailerStatus::V1Ed25519 { elf, sig } => Some((elf, sig)),
        _ => None,
    }
}

/// SCAFFOLDING: maximum number of trusted ELF signing keys.
/// Why: bootstrap + a few rotation keys was enough for early development.
/// Replace when: first time we have CI builder + your YubiKey + backup key +
///      rotation key, the budget is gone with zero room for new signers. Coming
///      up faster than other PKI items because CI signing is on the early v1 path.
///      See docs/ASSUMPTIONS.md.
const MAX_TRUSTED_KEYS: usize = 4;

/// Verifier that requires Ed25519 signature verification before executing.
///
/// Wraps `DefaultVerifier` — runs all standard security checks AND requires
/// a valid signature trailer signed by one of the trusted public keys.
///
/// The binary must have an `ARCSIG\x01\x00` trailer containing a 64-byte
/// Ed25519 signature over the Blake3 hash of the original ELF bytes.
/// The signature must verify against at least one of the configured trusted keys.
pub struct SignedBinaryVerifier {
    /// Trusted public keys (Ed25519, 32 bytes each).
    /// At least one must have signed the binary.
    trusted_keys: [[u8; 32]; MAX_TRUSTED_KEYS],
    /// Number of active trusted keys.
    key_count: usize,
    /// Inner verifier for structural checks.
    inner: DefaultVerifier,
}

impl SignedBinaryVerifier {
    /// Create a verifier with a single trusted key.
    pub fn with_key(key: [u8; 32]) -> Self {
        let mut keys = [[0u8; 32]; MAX_TRUSTED_KEYS];
        keys[0] = key;
        Self {
            trusted_keys: keys,
            key_count: 1,
            inner: DefaultVerifier::new(),
        }
    }
}

impl BinaryVerifier for SignedBinaryVerifier {
    fn verify(
        &self,
        binary: &[u8],
        metadata: &ElfBinary,
        segments: &[SegmentLoad],
    ) -> VerifyResult {
        // 1. Inspect the trailer and dispatch on (version, algo).
        let (elf_bytes, sig_bytes) = match parse_signature_trailer(binary) {
            TrailerStatus::V1Ed25519 { elf, sig } => (elf, sig),
            TrailerStatus::Absent => {
                return VerifyResult::Deny(DenyReason::MissingSignature);
            }
            TrailerStatus::Unsupported { .. } => {
                // Trailer present but kernel doesn't know this (version, algo).
                // Audit trail can distinguish this from MissingSignature.
                return VerifyResult::Deny(DenyReason::UnsupportedSignatureFormat);
            }
        };

        // 2. Verify signature against at least one trusted key via the
        //    kernel-wide crypto::verify boundary (Step 4 / Change A).
        //    The signature covers blake3(elf_bytes), not the raw bytes —
        //    YubiKey signing only feeds a 32-byte hash through the smart card.
        let elf_hash = crate::fs::content_hash(elf_bytes);
        let sig_valid = self.trusted_keys[..self.key_count].iter().any(|pk| {
            crate::crypto::verify(
                crate::crypto::SignatureAlgo::Ed25519,
                crate::crypto::PublicKeyRef::Ed25519(pk),
                &elf_hash,
                crate::crypto::SignatureRef::Ed25519(&sig_bytes),
            )
        });
        if !sig_valid {
            return VerifyResult::Deny(DenyReason::InvalidSignature);
        }

        // 3. Run all standard structural checks (on the original ELF, not trailer)
        self.inner.verify(elf_bytes, metadata, segments)
    }
}

// ============================================================================
// Process loading result
// ============================================================================

/// Successful process load result
#[derive(Debug, Clone, Copy)]
pub struct LoadedProcess {
    pub process_id: ProcessId,
    pub task_id: TaskId,
    pub page_table_root: u64,
    pub entry_point: u64,
}

// ============================================================================
// Production ELF loader
// ============================================================================
//
// Loading is three steps, each under the locks it needs and no others:
//
// 1. `verify_image`: parse, collect LOAD segments, run the verifier
//    (the hash and signature check). No lock. Returns a `VerifiedImage`.
// 2. `build_process`: create the process, map its segments and user
//    stack, allocate its kernel stack. PROCESS_TABLE(7) →
//    FRAME_ALLOCATOR(8). Takes a `VerifiedImage`, returns a
//    `BuiltProcess`; on any failure it frees what it built.
// 3. `place_task`: put the task in a scheduler, `Created`. That
//    scheduler's lock, SCHEDULER(1), alone. Takes the `BuiltProcess`; on
//    failure it hands it back for `discard_built_process`.
//
// The order is carried by the types. `build_process` cannot be called
// without a `VerifiedImage`, and only `verify_image` makes one, so no
// frame is allocated for a binary that was not verified (ADR-004: a
// binary that fails verification causes zero side effects). `place_task`
// cannot be called without a `BuiltProcess`.
//
// The task `place_task` creates is `Created`: it cannot run until the
// caller binds the process's identity and calls `Scheduler::admit`
// (ADR-018 § 5). A caller that cannot do so discards the task and the
// process (`reap::discard_created_process`).

/// A binary that passed verification: parsed, its LOAD segments
/// collected, and allowed by the verifier it was checked with.
///
/// The fields are private and [`verify_image`] is the only constructor,
/// so holding one is the evidence that the check ran and said yes.
/// [`build_process`] takes nothing else.
pub struct VerifiedImage<'a> {
    binary: &'a [u8],
    metadata: ElfBinary,
    segments: [SegmentLoad; elf::MAX_LOAD_SEGMENTS],
    seg_count: usize,
}

impl VerifiedImage<'_> {
    /// The LOAD segments, in program-header order.
    fn segments(&self) -> &[SegmentLoad] {
        // `seg_count` is the count `collect_load_segments` returned with
        // this array, so the range is in bounds; `get` keeps that a
        // checked fact, not an indexing panic.
        self.segments.get(..self.seg_count).unwrap_or(&[])
    }

    /// The entry point the ELF header names.
    pub fn entry_point(&self) -> u64 {
        self.metadata.entry_point
    }
}

/// Step 1: verify before execute. Holds no lock and allocates nothing.
///
/// Parses the ELF, collects its LOAD segments and asks `verifier`, then
/// applies the loader's own W^X check to the answer. Emits the
/// `binary_loaded` or `binary_rejected` audit event. This is the slow
/// step (a hash over the image and a signature verification), which is
/// why it runs before any lock is taken.
///
/// The verifier is a type parameter, not a trait object: the kernel's
/// verifiers are concrete types known at each call site.
pub fn verify_image<'a, V: BinaryVerifier>(
    binary: &'a [u8],
    verifier: &V,
) -> Result<VerifiedImage<'a>, LoaderError> {
    // --- Parse ELF ---
    let metadata = elf::analyze_binary(binary).map_err(LoaderError::Elf)?;

    // --- Collect LOAD segments ---
    let (segment_table, seg_count) =
        elf::collect_load_segments(binary).map_err(LoaderError::Elf)?;
    let segments = &segment_table[..seg_count];

    // --- Verify before execute ---
    match enforce_wx(verifier.verify(binary, &metadata, segments), segments) {
        VerifyResult::Allow => {
            // Emit BinaryLoaded audit event.
            let hash_prefix = {
                let mut buf = [0u8; 24];
                let len = binary.len().min(24);
                buf[..len].copy_from_slice(&binary[..len]);
                buf
            };
            crate::audit::emit(crate::audit::RawAuditEvent::binary_loaded(
                binary.len(), hash_prefix, crate::audit::now(), 0,
            ));
        }
        VerifyResult::Deny(reason) => {
            let reason_code = match reason {
                DenyReason::EntryPointOutOfRange => 0,
                DenyReason::SegmentInKernelSpace => 1,
                DenyReason::WritableAndExecutable => 2,
                DenyReason::OverlappingSegments => 3,
                DenyReason::ExcessiveMemory => 4,
                DenyReason::PolicyViolation => 5,
                DenyReason::MissingSignature => 6,
                DenyReason::InvalidSignature => 7,
                DenyReason::PagePermConflict => 8,
                DenyReason::UnsupportedSignatureFormat => 9,
            };
            crate::audit::emit(crate::audit::RawAuditEvent::binary_rejected(
                reason_code, crate::audit::now(), 0,
            ));
            return Err(LoaderError::Denied(reason));
        }
    }

    Ok(VerifiedImage {
        binary,
        metadata,
        segments: segment_table,
        seg_count,
    })
}

/// A process with its address space and kernel stack built, and no task
/// yet. [`build_process`] is the only constructor.
///
/// Neither `Clone` nor `Copy`: it stands for resources that are freed
/// once. It ends in one of two ways. [`place_task`] turns it into a task,
/// which then owns the kernel stack. [`discard_built_process`] frees it.
/// Dropping it does neither and leaks the process, so every path that
/// receives one must end in one of those calls.
#[must_use = "a built process is placed with place_task or freed with discard_built_process"]
#[derive(Debug)]
pub struct BuiltProcess {
    process_id: ProcessId,
    page_table_root: u64,
    entry_point: u64,
    saved_ctx_addr: u64,
    kstack_top: u64,
}

impl BuiltProcess {
    pub fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// Physical address of the process's page-table root.
    pub fn page_table_root(&self) -> u64 {
        self.page_table_root
    }
}

/// Step 2: build the process. Caller holds PROCESS_TABLE(7) →
/// FRAME_ALLOCATOR(8) (or, at boot, owns both outright).
///
/// Creates the process and its page table, maps the LOAD segments and
/// the user stack, and allocates the kernel stack with the first
/// `SavedContext` on it. Nothing here touches a scheduler: the process
/// has no task until [`place_task`].
///
/// On an `Err` nothing is left behind: the process slot, its heap, its
/// page tables, every frame mapped so far and the kernel stack are
/// freed before the error is returned.
pub fn build_process(
    verified: &VerifiedImage<'_>,
    process_table: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
) -> Result<BuiltProcess, LoaderError> {
    // Process table allocates the slot and stamps the generation
    // counter into the returned ProcessId. A failure inside
    // `create_process` is its own to clean up; from here on the process
    // exists and every failure goes through `destroy_unrun_process`.
    let process_id = process_table
        .create_process(frame_alloc, /* create_page_table = */ true)
        .map_err(|_| LoaderError::ProcessCreationFailed)?;

    let page_table_root = process_table.get_page_table_root(process_id);
    if page_table_root == 0 {
        destroy_unrun_process(process_id, process_table, frame_alloc);
        return Err(LoaderError::ProcessCreationFailed);
    }

    if let Err(e) = map_user_image(verified, process_id, page_table_root, process_table, frame_alloc) {
        destroy_unrun_process(process_id, process_table, frame_alloc);
        return Err(e);
    }

    let entry_point = verified.entry_point();
    let (kstack_top, saved_ctx_addr) = match alloc_kernel_stack(entry_point) {
        Ok(stack) => stack,
        Err(e) => {
            destroy_unrun_process(process_id, process_table, frame_alloc);
            return Err(e);
        }
    };

    Ok(BuiltProcess {
        process_id,
        page_table_root,
        entry_point,
        saved_ctx_addr,
        kstack_top,
    })
}

/// Map a verified binary's LOAD segments and the user stack into the
/// address space rooted at `page_table_root`, recording each region in the process's
/// VMA tracker. On an `Err` the caller destroys the process, which frees
/// every page recorded here.
fn map_user_image(
    verified: &VerifiedImage<'_>,
    process_id: ProcessId,
    page_table_root: u64,
    process_table: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
) -> Result<(), LoaderError> {
    // --- Map LOAD segments ---
    let hhdm = crate::hhdm_offset();

    for seg in verified.segments() {
        let page_aligned_vaddr = seg.vaddr & !(PAGE_SIZE - 1);
        let offset_in_first_page = seg.vaddr - page_aligned_vaddr;
        let total_bytes = offset_in_first_page + seg.memsz;
        let num_pages = total_bytes.div_ceil(PAGE_SIZE) as usize;

        let flags = match segment_perm(seg.writable, seg.executable)? {
            SegmentPerm::Code => paging::flags::user_rx(),
            SegmentPerm::ReadOnlyData => paging::flags::user_ro(),
            SegmentPerm::WritableData => paging::flags::user_rw(),
        };

        // Record the segment's virtual range in the process VMA tracker so
        // `reclaim_user_vmas` can free the leaf frames on exit (and, on
        // architectures with remote-shootdown, drive the natural TLB
        // invalidation traffic). MAX_LOAD_SEGMENTS (16) << MAX_VMAS (256);
        // failure here is an invariant break, not a user-facing condition.
        //
        // Recorded before the first page is mapped: if a later page fails,
        // the teardown in `build_process` walks this region and frees the
        // pages that did get mapped (an unmapped page in a recorded region
        // is skipped). Recorded after, as it used to be, those pages were
        // in no region and leaked.
        let vma = process_table
            .vma_mut(process_id)
            .ok_or(LoaderError::ProcessCreationFailed)?;
        if !vma.register_region(page_aligned_vaddr, num_pages as u32) {
            return Err(LoaderError::ProcessCreationFailed);
        }

        for page_idx in 0..num_pages {
            let page_vaddr = page_aligned_vaddr + (page_idx as u64 * PAGE_SIZE);

            // Check if this page was already mapped by a prior segment (e.g.,
            // .text and .rodata sharing the same 4 KiB page). If so, reuse
            // the existing frame instead of allocating and re-mapping.
            // SAFETY: page_table_root is a valid PML4/L0 physical address allocated by
            // create_process. page_table_from_root creates a temporary reference
            // via the HHDM. translate performs a read-only walk.
            let frame_phys = unsafe {
                let pt = paging::page_table_from_root(page_table_root);
                paging::translate(&pt, page_vaddr)
            };

            let frame_addr = if let Some(existing_phys) = frame_phys {
                // Page already mapped — reuse the existing frame
                existing_phys
            } else {
                // Allocate a new frame
                let frame = frame_alloc
                    .allocate()
                    .map_err(|_| LoaderError::FrameAllocationFailed)?;

                // Zero the frame via HHDM before copying data
                // SAFETY: frame.addr is a freshly allocated physical frame. HHDM maps
                // it to a valid kernel-accessible virtual address. We zero the full page.
                unsafe {
                    core::ptr::write_bytes((frame.addr + hhdm) as *mut u8, 0, PAGE_SIZE as usize);
                }

                // SAFETY: page_table_root is a valid PML4 from create_process_page_table(). The
                // frame is freshly allocated and zeroed.
                let mapped = unsafe {
                    let mut pt = paging::page_table_from_root(page_table_root);
                    paging::map_page(&mut pt, page_vaddr, frame.addr, flags, frame_alloc)
                };
                if mapped.is_err() {
                    // The frame is in no page table, so the region walk in
                    // the teardown cannot find it: free it here.
                    let _ = frame_alloc.free(frame);
                    return Err(LoaderError::PagingFailed);
                }

                frame.addr
            };

            // Copy file data into this page (if any falls within this page)
            let page_start_in_segment = if page_idx == 0 {
                0u64
            } else {
                page_idx as u64 * PAGE_SIZE - offset_in_first_page
            };

            if page_start_in_segment < seg.filesz {
                let copy_offset_in_page = if page_idx == 0 {
                    offset_in_first_page
                } else {
                    0
                };
                let bytes_available = seg.filesz - page_start_in_segment;
                let bytes_in_page = PAGE_SIZE - copy_offset_in_page;
                let copy_len = core::cmp::min(bytes_available, bytes_in_page) as usize;

                let src_offset = seg.file_offset + page_start_in_segment;

                // SAFETY: src_offset is within binary.len() (validated by collect_load_segments).
                let src = unsafe { verified.binary.as_ptr().add(src_offset as usize) };
                let dst = (frame_addr + hhdm + copy_offset_in_page) as *mut u8;
                // SAFETY: src is within binary bounds, dst is an HHDM-mapped frame
                // (writable), regions don't overlap, copy_len is bounded.
                unsafe { core::ptr::copy_nonoverlapping(src, dst, copy_len) };
            }
            // BSS (memsz > filesz) is already zeroed from the write_bytes above
        }

    }

    // --- Allocate and map user stack ---
    let stack_base = DEFAULT_STACK_TOP - (DEFAULT_STACK_PAGES as u64 * PAGE_SIZE);
    // Record the user stack in the VMA tracker first (for the reason given at the segment loop).
    let vma = process_table
        .vma_mut(process_id)
        .ok_or(LoaderError::ProcessCreationFailed)?;
    if !vma.register_region(stack_base, DEFAULT_STACK_PAGES as u32) {
        return Err(LoaderError::ProcessCreationFailed);
    }

    for i in 0..DEFAULT_STACK_PAGES {
        let frame = frame_alloc
            .allocate()
            .map_err(|_| LoaderError::FrameAllocationFailed)?;

        // Zero the stack frame
        // SAFETY: Freshly allocated frame, HHDM-mapped.
        unsafe {
            core::ptr::write_bytes((frame.addr + hhdm) as *mut u8, 0, PAGE_SIZE as usize);
        }

        // SAFETY: page_table_root is valid, frame is freshly allocated. user_rw grants
        // read/write/user-accessible permission for the stack.
        let mapped = unsafe {
            let mut pt = paging::page_table_from_root(page_table_root);
            paging::map_page(
                &mut pt,
                stack_base + (i as u64 * PAGE_SIZE),
                frame.addr,
                paging::flags::user_rw(),
                frame_alloc,
            )
        };
        if mapped.is_err() {
            // In no page table yet: the teardown cannot find it.
            let _ = frame_alloc.free(frame);
            return Err(LoaderError::PagingFailed);
        }
    }

    Ok(())
}

/// Allocate a task's kernel stack and write its first `SavedContext` at
/// the top, so the first switch to the task returns to `entry_point` in
/// user mode on the default user stack.
///
/// Returns `(kernel_stack_top, saved_context_address)`. The block is
/// freed by `reaper::free_kernel_stack(kernel_stack_top)`.
fn alloc_kernel_stack(entry_point: u64) -> Result<(u64, u64), LoaderError> {
    // --- Allocate kernel stack + SavedContext ---
    let kstack_layout = Layout::from_size_align(KERNEL_STACK_SIZE, 16)
        .map_err(|_| LoaderError::KernelStackAllocationFailed)?;

    // SAFETY: Layout is valid (KERNEL_STACK_SIZE=32768, align=16).
    let kstack_base = unsafe { alloc(kstack_layout) };
    if kstack_base.is_null() {
        return Err(LoaderError::KernelStackAllocationFailed);
    }
    let kstack_top = kstack_base as u64 + KERNEL_STACK_SIZE as u64;

    // Set up SavedContext at the top of the kernel stack.
    // On AArch64, the timer ISR stub uses a 288-byte frame (272-byte SavedContext
    // rounded up to 16-byte alignment). The task's `saved_sp` must match so that
    // `add sp, sp, #288` on restore gives the exact kernel stack top.
    #[cfg(target_arch = "aarch64")]
    const ISR_FRAME_SIZE: u64 = 288;
    #[cfg(target_arch = "x86_64")]
    const ISR_FRAME_SIZE: u64 = size_of::<crate::arch::SavedContext>() as u64;
    #[cfg(target_arch = "riscv64")]
    const ISR_FRAME_SIZE: u64 = crate::arch::riscv64::ISR_FRAME_SIZE;
    let saved_ctx_addr = kstack_top - ISR_FRAME_SIZE;
    let saved_ctx = saved_ctx_addr as *mut crate::arch::SavedContext;

    // SAFETY: saved_ctx points within the freshly allocated kernel stack.
    // The SavedContext is fully initialized with the ELF entry point and
    // user stack top. On x86_64 iretq pops this to ring 3; on AArch64 eret
    // returns to EL0 using elr_el1/spsr_el1.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::ptr::write(
            saved_ctx,
            crate::arch::SavedContext {
                r15: 0, r14: 0, r13: 0, r12: 0, r11: 0, r10: 0,
                r9: 0, r8: 0, rbp: 0, rdi: 0, rsi: 0, rdx: 0,
                rcx: 0, rbx: 0, rax: 0,
                vector: crate::arch::SavedContext::NO_VECTOR,
                error_code: 0,
                rip: entry_point,
                cs: crate::arch::gdt::USER_CS as u64,
                rflags: 0x202, // IF set (interrupts enabled)
                rsp: DEFAULT_STACK_TOP,
                ss: crate::arch::gdt::USER_SS as u64,
            },
        );
        #[cfg(target_arch = "aarch64")]
        {
            let ctx = crate::arch::SavedContext {
                gpr: [0u64; 31],
                elr_el1: entry_point,
                // SPSR_EL1 = EL0t (bits[3:0]=0b0000), DAIF clear = interrupts enabled
                spsr_el1: 0x0,
                sp_el0: DEFAULT_STACK_TOP,
            };
            // x29 (FP) and x30 (LR) are zero — first entry has no caller
            core::ptr::write(saved_ctx, ctx);
        }
        #[cfg(target_arch = "riscv64")]
        {
            // RISC-V U-mode task entry. On sret, the hart restores:
            //   PC ← sepc (entry_point)
            //   privilege ← SPP (must be 0 for U-mode)
            //   SIE ← SPIE (1 so interrupts are enabled after sret)
            // sp lives in gpr[2] (x2 = sp per RISC-V ABI).
            let mut gpr = [0u64; 32];
            gpr[2] = DEFAULT_STACK_TOP; // x2 = sp
            let ctx = crate::arch::SavedContext {
                gpr,
                sepc: entry_point,
                // sstatus: SPP=0 (previous mode was U), SPIE=1 (SIE restored
                // to 1 after sret), SIE stays 0 in S-mode until sret.
                // Bit 5 (SPIE) = 0x20.
                sstatus: 0x20,
            };
            core::ptr::write(saved_ctx, ctx);
        }
    }

    Ok((kstack_top, saved_ctx_addr))
}

/// Free a process that has never had a task run: destroy it and free its
/// page-table root in the same `FRAME_ALLOCATOR` hold.
///
/// `destroy_process` hands the root back instead of freeing it because on
/// the exit path that root is the caller's active one. A process that was
/// never run is loaded on no CPU, and the caller's own root is a
/// different one, so the root is freed here (ADR-034 § 1: logically
/// dead, zero occupancy; the allocator hold is what excludes a walker by
/// physical address). A stale or unknown `process_id` frees nothing.
///
/// Caller holds PROCESS_TABLE(7) → FRAME_ALLOCATOR(8). The kernel stack
/// is not the process table's and is not freed here.
pub fn destroy_unrun_process(
    process_id: ProcessId,
    process_table: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
) {
    if let Some(root) = process_table.destroy_process(process_id, frame_alloc) {
        paging::reclaim_process_page_tables(root, frame_alloc);
    }
}

/// Free a [`BuiltProcess`] that will not be placed: the process, its
/// page tables and its kernel stack. Caller holds PROCESS_TABLE(7) →
/// FRAME_ALLOCATOR(8).
///
/// The kernel stack goes back to the heap under those two locks, which is
/// where `build_process` took it from the heap: the heap allocator is its
/// own lock domain and takes no hierarchy lock. Taking the value is what
/// makes the free single: there is no second `BuiltProcess` for the same
/// stack.
pub fn discard_built_process(
    built: BuiltProcess,
    process_table: &mut ProcessTable,
    frame_alloc: &mut FrameAllocator,
) {
    destroy_unrun_process(built.process_id, process_table, frame_alloc);
    #[cfg(not(test))]
    crate::reaper::free_kernel_stack(built.kstack_top);
}

/// Why [`place_task`] failed, with the process it could not place. The
/// caller drops the scheduler lock, takes PROCESS_TABLE(7) →
/// FRAME_ALLOCATOR(8) and passes `built` to [`discard_built_process`].
#[derive(Debug)]
pub struct PlaceError {
    pub error: LoaderError,
    pub built: BuiltProcess,
}

/// Step 3: place the task. Caller holds `scheduler`'s lock, SCHEDULER(1),
/// and no other hierarchy lock.
///
/// Claims a global task slot and stores the task in `scheduler`,
/// `Created`: in no ready queue, selected by no scheduling decision. It
/// becomes runnable only at `Scheduler::admit`, which takes the witness
/// that the process has its identity (ADR-018 § 5).
///
/// On success the task owns the kernel stack and the `BuiltProcess` is
/// spent. On failure nothing was added to the scheduler and the
/// `BuiltProcess` comes back in the error.
pub fn place_task(
    built: BuiltProcess,
    priority: Priority,
    scheduler: &mut Scheduler,
) -> Result<LoadedProcess, PlaceError> {
    // Claim a globally-arbitrated slot first. The slot namespace is shared
    // across all CPUs (TASK_CPU_MAP / TASK_GENERATION / ADR-034 (slot, gen)
    // identity), so only a global claim guarantees two concurrent spawns on
    // different CPUs never get the same slot. Release it on an insert
    // failure that left the slot empty, so a failed spawn doesn't leak it.
    let Some(slot) = crate::claim_task_slot() else {
        return Err(PlaceError { error: LoaderError::SchedulerFull, built });
    };
    match place_at_slot(built, slot, priority, scheduler) {
        Ok(loaded) => Ok(loaded),
        Err((e, ClaimedSlot::StaysClaimed)) => Err(e),
        Err((e, ClaimedSlot::Release)) => {
            crate::release_task_slot(slot);
            Err(e)
        }
    }
}

/// What [`place_task`] does with the global slot bit it claimed when the
/// insert at that slot fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimedSlot {
    /// The scheduler's slot holds a live task: a "should never happen"
    /// state (the reaper releases a bit only after clearing the local
    /// entry, so a claimed-free bit implies an empty local slot). The bit
    /// stays set to match the occupant; releasing it would hand an in-use
    /// slot to another CPU.
    StaysClaimed,
    /// The slot was left empty (the scheduler refused the slot number,
    /// which `claim_task_slot` never produces: it returns only
    /// `[1, MAX_TASKS)`). The bit goes back to the global pool.
    Release,
}

/// The part of [`place_task`] that touches only the scheduler it is
/// given: insert the task at an already-claimed `slot` and tie it to its
/// process. No global state, so it is what the host tests drive.
fn place_at_slot(
    built: BuiltProcess,
    slot: usize,
    priority: Priority,
    scheduler: &mut Scheduler,
) -> Result<LoadedProcess, (PlaceError, ClaimedSlot)> {
    let task_id = match scheduler.create_isr_task(
        slot,
        built.saved_ctx_addr,
        built.kstack_top,
        priority,
    ) {
        Ok(id) => id,
        Err(crate::scheduler::ScheduleError::SlotOccupied) => {
            return Err((
                PlaceError { error: LoaderError::SchedulerFull, built },
                ClaimedSlot::StaysClaimed,
            ));
        }
        Err(_) => {
            return Err((
                PlaceError { error: LoaderError::SchedulerFull, built },
                ClaimedSlot::Release,
            ));
        }
    };

    // Set process_id and CR3 on the task
    if let Some(task) = scheduler.get_task_mut_pub(task_id) {
        task.process_id = Some(built.process_id);
        task.page_table_root = built.page_table_root;
    }

    Ok(LoadedProcess {
        process_id: built.process_id,
        task_id,
        page_table_root: built.page_table_root,
        entry_point: built.entry_point,
    })
}

// ============================================================================
// ELF construction from raw code
// ============================================================================

/// Construct a minimal valid ELF64 binary from raw machine code bytes.
///
/// Creates a single PT_LOAD segment (RX) at the given virtual address.
/// Used during boot to wrap inline assembly into an ELF for the loader pipeline.
///
/// The resulting ELF passes `DefaultVerifier`: entry is within the segment,
/// segment is in user space, and it's read-execute only (no W^X violation).
pub fn build_boot_elf(code: &[u8], entry_vaddr: u64) -> alloc::vec::Vec<u8> {
    use elf::{Elf64Header, Elf64ProgramHeader, phdr_type, phdr_flags};

    let ehdr_size = size_of::<Elf64Header>();
    let phdr_size = size_of::<Elf64ProgramHeader>();
    let headers_size = ehdr_size + phdr_size;

    let mut binary = alloc::vec![0u8; headers_size];

    // Append the raw code bytes after headers
    binary.extend_from_slice(code);

    // Build the single LOAD program header
    let phdr = Elf64ProgramHeader {
        p_type: phdr_type::PT_LOAD,
        p_flags: phdr_flags::PF_R | phdr_flags::PF_X,
        p_offset: headers_size as u64,
        p_vaddr: entry_vaddr,
        p_paddr: entry_vaddr,
        p_filesz: code.len() as u64,
        p_memsz: code.len() as u64,
        p_align: 0x1000,
    };

    // Build ELF header
    let header = Elf64Header {
        magic: *b"\x7fELF",
        class: 2,  // 64-bit
        data: 1,   // little-endian
        version: 1,
        os_abi: 0,
        abi_version: 0,
        _padding: [0; 7],
        e_type: 2,  // ET_EXEC
        e_machine: elf::ELF_MACHINE_CURRENT,
        e_version: 1,
        e_entry: entry_vaddr,
        e_phoff: ehdr_size as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: phdr_size as u16,
        e_phnum: 1,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };

    // SAFETY: Elf64Header is repr(C), POD. Reinterpreting as bytes is valid.
    let header_bytes = unsafe {
        core::slice::from_raw_parts(
            &header as *const Elf64Header as *const u8,
            ehdr_size,
        )
    };
    binary[..ehdr_size].copy_from_slice(header_bytes);

    // SAFETY: Elf64ProgramHeader is repr(C), POD. Reinterpreting as bytes is valid.
    let phdr_bytes = unsafe {
        core::slice::from_raw_parts(
            &phdr as *const Elf64ProgramHeader as *const u8,
            phdr_size,
        )
    };
    binary[ehdr_size..ehdr_size + phdr_size].copy_from_slice(phdr_bytes);

    binary
}

// ============================================================================
// Segment permissions
// ============================================================================

/// What the pages of one LOAD segment may do in user mode. Code is the
/// only executable mapping; read-only data (`.rodata`) and writable data
/// never are. There is no writable-and-executable variant: past
/// [`segment_perm`] W^X is unrepresentable, so the mapping step's match
/// has no arm that could map one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentPerm {
    /// PF_X without PF_W: `paging::flags::user_rx()`.
    Code,
    /// Neither PF_W nor PF_X: `paging::flags::user_ro()`.
    ReadOnlyData,
    /// PF_W without PF_X: `paging::flags::user_rw()`.
    WritableData,
}

/// Choose a segment's page permissions from its ELF flags (PF_W, PF_X).
/// Pure. A writable and executable segment is a typed error, never a
/// fallback to another permission.
fn segment_perm(writable: bool, executable: bool) -> Result<SegmentPerm, LoaderError> {
    match (writable, executable) {
        (false, true) => Ok(SegmentPerm::Code),
        (false, false) => Ok(SegmentPerm::ReadOnlyData),
        (true, false) => Ok(SegmentPerm::WritableData),
        (true, true) => Err(LoaderError::Denied(DenyReason::WritableAndExecutable)),
    }
}

/// Narrow a verifier's verdict by the loader's own W^X check. Pure.
/// `DefaultVerifier` and `SignedBinaryVerifier` deny a writable and
/// executable segment themselves, but [`BinaryVerifier`] is a trait, and
/// the mapping step must not depend on every implementation carrying that
/// check. An `Allow` for a binary with such a segment becomes
/// `Deny(WritableAndExecutable)`, so it is refused and audited on the
/// verifier's path, before the process exists. A `Deny` passes through
/// with its own reason. Bounded by the segment count.
fn enforce_wx(verdict: VerifyResult, segments: &[SegmentLoad]) -> VerifyResult {
    match verdict {
        VerifyResult::Deny(reason) => VerifyResult::Deny(reason),
        VerifyResult::Allow => {
            if segments.iter().any(|seg| segment_perm(seg.writable, seg.executable).is_err()) {
                VerifyResult::Deny(DenyReason::WritableAndExecutable)
            } else {
                VerifyResult::Allow
            }
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use super::elf::*;

    // --- Test ELF builder ---

    /// Build a minimal valid x86-64 ELF binary with the given LOAD segments.
    fn build_test_elf(entry: u64, segments: &[(u64, u64, u64, u32)]) -> alloc::vec::Vec<u8> {
        use core::mem::size_of;

        let ehdr_size = size_of::<Elf64Header>();
        let phdr_size = size_of::<Elf64ProgramHeader>();
        let headers_size = ehdr_size + segments.len() * phdr_size;

        // Each segment's file data follows the headers
        let mut data_offset = headers_size;
        let mut binary = alloc::vec![0u8; headers_size];

        // Build program headers and append segment data
        let mut phdrs = alloc::vec::Vec::new();
        for &(vaddr, filesz, memsz, flags) in segments {
            let phdr = Elf64ProgramHeader {
                p_type: phdr_type::PT_LOAD,
                p_flags: flags,
                p_offset: data_offset as u64,
                p_vaddr: vaddr,
                p_paddr: vaddr,
                p_filesz: filesz,
                p_memsz: memsz,
                p_align: 0x1000,
            };
            phdrs.push(phdr);
            // Append file data (filled with 0xCC as a marker)
            binary.extend(core::iter::repeat(0xCC).take(filesz as usize));
            data_offset += filesz as usize;
        }

        // Build ELF header
        let header = Elf64Header {
            magic: *b"\x7fELF",
            class: 2,  // 64-bit
            data: 1,   // little-endian
            version: 1,
            os_abi: 0,
            abi_version: 0,
            _padding: [0; 7],
            e_type: 2,  // ET_EXEC
            e_machine: elf::ELF_MACHINE_CURRENT,
            e_version: 1,
            e_entry: entry,
            e_phoff: ehdr_size as u64,
            e_shoff: 0,
            e_flags: 0,
            e_ehsize: ehdr_size as u16,
            e_phentsize: phdr_size as u16,
            e_phnum: segments.len() as u16,
            e_shentsize: 0,
            e_shnum: 0,
            e_shstrndx: 0,
        };

        // SAFETY: Elf64Header and Elf64ProgramHeader are #[repr(C)] structs.
        // Reinterpreting them as byte slices is safe for memcpy into the
        // test binary buffer. The slices don't outlive the struct references.
        // Write header
        let header_bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(
                &header as *const Elf64Header as *const u8,
                ehdr_size,
            )
        };
        binary[..ehdr_size].copy_from_slice(header_bytes);

        // Write program headers
        for (i, phdr) in phdrs.iter().enumerate() {
            let offset = ehdr_size + i * phdr_size;
            let phdr_bytes: &[u8] = unsafe {
                core::slice::from_raw_parts(
                    phdr as *const Elf64ProgramHeader as *const u8,
                    phdr_size,
                )
            };
            binary[offset..offset + phdr_size].copy_from_slice(phdr_bytes);
        }

        binary
    }

    // --- Verifier tests ---

    #[test]
    fn test_default_verifier_allows_valid_binary() {
        let verifier = DefaultVerifier::new();
        // Single code segment: RX at 0x400000
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    #[test]
    fn test_verifier_denies_entry_outside_segment() {
        let verifier = DefaultVerifier::new();
        // Entry at 0x500000 but segment at 0x400000
        let binary = build_test_elf(0x500000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::EntryPointOutOfRange),
        );
    }

    #[test]
    fn test_verifier_denies_kernel_space_segment() {
        let verifier = DefaultVerifier::new();
        // Segment in kernel space
        let binary = build_test_elf(
            0xFFFF_8000_0000_0000,
            &[(0xFFFF_8000_0000_0000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X)],
        );

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::SegmentInKernelSpace),
        );
    }

    #[test]
    fn test_verifier_denies_writable_executable() {
        let verifier = DefaultVerifier::new();
        // W+X segment
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::WritableAndExecutable),
        );
    }

    #[test]
    fn test_segment_perm_truth_table() {
        assert_eq!(segment_perm(false, true), Ok(SegmentPerm::Code));
        assert_eq!(segment_perm(false, false), Ok(SegmentPerm::ReadOnlyData));
        assert_eq!(segment_perm(true, false), Ok(SegmentPerm::WritableData));
    }

    #[test]
    fn test_segment_perm_refuses_writable_executable() {
        // The typed refusal, not a fallback to another permission.
        assert_eq!(
            segment_perm(true, true),
            Err(LoaderError::Denied(DenyReason::WritableAndExecutable)),
        );
    }

    #[test]
    fn test_enforce_wx_denies_what_a_lax_verifier_allowed() {
        // A verifier without a W^X check says Allow; the loader's own
        // check turns that into the typed denial.
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W | phdr_flags::PF_X),
        ]);
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();
        assert_eq!(
            enforce_wx(VerifyResult::Allow, &segs[..count]),
            VerifyResult::Deny(DenyReason::WritableAndExecutable),
        );
    }

    #[test]
    fn test_enforce_wx_passes_other_verdicts_through() {
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x401000, 0x1000, 0x1000, phdr_flags::PF_R),
            (0x402000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();
        assert_eq!(enforce_wx(VerifyResult::Allow, &segs[..count]), VerifyResult::Allow);
        // A denial keeps its own reason.
        assert_eq!(
            enforce_wx(VerifyResult::Deny(DenyReason::PolicyViolation), &segs[..count]),
            VerifyResult::Deny(DenyReason::PolicyViolation),
        );
    }

    #[test]
    fn test_segment_perm_follows_elf_flags() {
        // .text (R+X), .rodata (R) and .data (R+W) as the user link
        // scripts lay them out: only the first is code.
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x401000, 0x1000, 0x1000, phdr_flags::PF_R),
            (0x402000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();
        assert_eq!(count, 3);
        let perms = [
            segment_perm(segs[0].writable, segs[0].executable),
            segment_perm(segs[1].writable, segs[1].executable),
            segment_perm(segs[2].writable, segs[2].executable),
        ];
        assert_eq!(
            perms,
            [
                Ok(SegmentPerm::Code),
                Ok(SegmentPerm::ReadOnlyData),
                Ok(SegmentPerm::WritableData),
            ],
        );
    }

    #[test]
    fn test_verifier_denies_overlapping_segments() {
        let verifier = DefaultVerifier::new();
        // Two segments that overlap: 0x400000..0x402000 and 0x401000..0x403000
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x2000, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x401000, 0x1000, 0x2000, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::OverlappingSegments),
        );
    }

    #[test]
    fn test_verifier_denies_page_perm_conflict_tail_share() {
        let verifier = DefaultVerifier::new();
        // T-5: two adjacent segments, each fully within page 0x400000,
        // with different perms. No byte-overlap (existing check passes),
        // but they share page 0x400000 — first segment's RX would silently
        // win at map time, downgrading the W^X invariant the second
        // segment expected.
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x800, 0x800, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x400800, 0x800, 0x800, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::PagePermConflict),
        );
    }

    #[test]
    fn test_verifier_denies_page_perm_conflict_cross_page() {
        let verifier = DefaultVerifier::new();
        // T-5 variant: .text spans 0x400000..0x401800 (RX, two pages),
        // .data spans 0x401800..0x402000 (RW, tail of page 0x401000).
        // Page 0x401000 is shared with conflicting perms.
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1800, 0x1800, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x401800, 0x800, 0x800, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::PagePermConflict),
        );
    }

    #[test]
    fn test_verifier_allows_same_perm_page_share() {
        let verifier = DefaultVerifier::new();
        // Two segments sharing a page IS allowed when perms match — this
        // is the harmless case (toolchain quirk, not a security issue).
        // The byte-overlap check still covers literal byte aliasing.
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x800, 0x800, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x400800, 0x800, 0x800, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    #[test]
    fn test_verifier_denies_excessive_memory() {
        let mut verifier = DefaultVerifier::new();
        verifier.max_memory = 0x1000; // Limit to 4KB

        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x2000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::ExcessiveMemory),
        );
    }

    #[test]
    fn test_verifier_allows_code_plus_data_segments() {
        let verifier = DefaultVerifier::new();
        // Typical layout: RX code + RW data, non-overlapping
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x2000, 0x2000, phdr_flags::PF_R | phdr_flags::PF_X), // .text
            (0x600000, 0x1000, 0x2000, phdr_flags::PF_R | phdr_flags::PF_W), // .data+.bss
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    #[test]
    fn test_verifier_entry_at_segment_boundary() {
        let verifier = DefaultVerifier::new();
        // Entry point at the very start of the segment (edge case)
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x100, 0x100, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    #[test]
    fn test_verifier_entry_at_last_byte() {
        let verifier = DefaultVerifier::new();
        // Entry point at the last valid byte of the segment
        let binary = build_test_elf(0x400FFF, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    #[test]
    fn test_verifier_entry_one_past_end() {
        let verifier = DefaultVerifier::new();
        // Entry point one byte past the segment — should be denied
        let binary = build_test_elf(0x401000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::EntryPointOutOfRange),
        );
    }

    #[test]
    fn test_verifier_adjacent_segments_allowed() {
        let verifier = DefaultVerifier::new();
        // Two adjacent (non-overlapping) segments
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x401000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    // --- ELF parser integration tests ---

    #[test]
    fn test_collect_segments_valid() {
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x600000, 0x500, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);

        let (segs, count) = elf::collect_load_segments(&binary).unwrap();
        assert_eq!(count, 2);
        assert_eq!(segs[0].vaddr, 0x400000);
        assert!(segs[0].executable);
        assert!(!segs[0].writable);
        assert_eq!(segs[1].vaddr, 0x600000);
        assert!(segs[1].writable);
        assert!(!segs[1].executable);
        assert_eq!(segs[1].filesz, 0x500);
        assert_eq!(segs[1].memsz, 0x1000);
    }

    #[test]
    fn test_elf_roundtrip_parse() {
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x2000, 0x2000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        assert_eq!(metadata.entry_point, 0x400000);
        assert_eq!(metadata.load_base, 0x400000);
        assert_eq!(metadata.load_size, 0x2000);
    }

    // --- Custom verifier tests ---

    #[test]
    fn test_custom_verifier() {
        /// A verifier that denies everything
        struct DenyAll;
        impl BinaryVerifier for DenyAll {
            fn verify(
                &self,
                _binary: &[u8],
                _metadata: &ElfBinary,
                _segments: &[SegmentLoad],
            ) -> VerifyResult {
                VerifyResult::Deny(DenyReason::PolicyViolation)
            }
        }

        let verifier = DenyAll;
        let binary = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let metadata = elf::analyze_binary(&binary).unwrap();
        let (segs, count) = elf::collect_load_segments(&binary).unwrap();

        assert_eq!(
            verifier.verify(&binary, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::PolicyViolation),
        );
    }

    // --- Signature trailer tests ---

    /// Helper: sign a binary and append the ARCSIG trailer.
    /// Signs blake3(binary), not the raw binary — matches the verifier.
    fn sign_binary(binary: &[u8], sk_bytes: &[u8; 64]) -> alloc::vec::Vec<u8> {
        let hash = crate::fs::content_hash(binary);
        let sig = crate::fs::sign_content(sk_bytes, &hash);
        let mut signed = binary.to_vec();
        signed.extend_from_slice(&sig.data);
        signed.extend_from_slice(SIGNATURE_TRAILER_MAGIC);
        signed
    }

    #[test]
    fn test_strip_signature_trailer_present() {
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        let seed = [1u8; 32];
        let (_, sk) = crate::fs::keypair_from_seed(&seed);
        let signed = sign_binary(&elf, &sk);

        let (stripped, sig) = strip_signature_trailer(&signed).expect("trailer should be found");
        assert_eq!(stripped, &elf[..]);
        assert_ne!(sig, [0u8; 64]);
    }

    #[test]
    fn test_strip_signature_trailer_missing() {
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        assert!(strip_signature_trailer(&elf).is_none());
    }

    #[test]
    fn test_strip_signature_trailer_too_short() {
        let short = [0u8; 10];
        assert!(strip_signature_trailer(&short).is_none());
    }

    /// Confirm the typed parser surfaces a v1 + Ed25519 trailer as
    /// `TrailerStatus::V1Ed25519` — the load-bearing happy path.
    #[test]
    fn test_parse_signature_trailer_v1_ed25519() {
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        let seed = [1u8; 32];
        let (_, sk) = crate::fs::keypair_from_seed(&seed);
        let signed = sign_binary(&elf, &sk);

        match parse_signature_trailer(&signed) {
            TrailerStatus::V1Ed25519 { elf: stripped, sig } => {
                assert_eq!(stripped, &elf[..]);
                assert_ne!(sig, [0u8; 64]);
            }
            other => panic!("expected V1Ed25519, got {:?}", other),
        }
    }

    /// A trailer with the `ARCSIG` prefix but an unknown (version, algo)
    /// tuple must surface as `Unsupported` — distinct from `Absent` so the
    /// audit trail can tell signed-but-unknown-version from unsigned.
    #[test]
    fn test_parse_signature_trailer_unsupported_version() {
        let mut signed = [0u8; SIGNATURE_TRAILER_V1_ED25519_SIZE].to_vec();
        let header_start = signed.len() - SIGNATURE_TRAILER_HEADER_LEN;
        signed[header_start..header_start + 6].copy_from_slice(SIGNATURE_TRAILER_PREFIX);
        signed[header_start + 6] = 99; // unknown version
        signed[header_start + 7] = TRAILER_ALGO_ED25519;

        match parse_signature_trailer(&signed) {
            TrailerStatus::Unsupported { version, algo } => {
                assert_eq!(version, 99);
                assert_eq!(algo, TRAILER_ALGO_ED25519);
            }
            other => panic!("expected Unsupported, got {:?}", other),
        }
    }

    /// v1 trailer with a non-Ed25519 algo (e.g. ML-DSA-65 = 1) is also
    /// surfaced as `Unsupported` — the kernel today only knows Ed25519.
    /// At v1.5 this case becomes the live path for ML-DSA-65 binaries.
    #[test]
    fn test_parse_signature_trailer_unsupported_algo() {
        let mut signed = [0u8; SIGNATURE_TRAILER_V1_ED25519_SIZE].to_vec();
        let header_start = signed.len() - SIGNATURE_TRAILER_HEADER_LEN;
        signed[header_start..header_start + 6].copy_from_slice(SIGNATURE_TRAILER_PREFIX);
        signed[header_start + 6] = TRAILER_VERSION_V1;
        signed[header_start + 7] = 1; // ML-DSA-65 reserved tag

        match parse_signature_trailer(&signed) {
            TrailerStatus::Unsupported { version, algo } => {
                assert_eq!(version, TRAILER_VERSION_V1);
                assert_eq!(algo, 1);
            }
            other => panic!("expected Unsupported, got {:?}", other),
        }
    }

    /// `parse_signature_trailer` on a binary without an `ARCSIG` prefix
    /// returns `Absent`, distinguishing unsigned binaries from signed-but-
    /// unsupported ones at the audit layer.
    #[test]
    fn test_parse_signature_trailer_absent() {
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        match parse_signature_trailer(&elf) {
            TrailerStatus::Absent => {}
            other => panic!("expected Absent, got {:?}", other),
        }
    }

    #[test]
    fn test_signed_verifier_allows_valid_signature() {
        let seed = [1u8; 32];
        let (pk, sk) = crate::fs::keypair_from_seed(&seed);
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        let signed = sign_binary(&elf, &sk);

        let verifier = SignedBinaryVerifier::with_key(pk);

        // Parse from the signed binary (ELF parser ignores trailing data)
        let metadata = elf::analyze_binary(&signed).unwrap();
        let (segs, count) = elf::collect_load_segments(&signed).unwrap();

        assert_eq!(
            verifier.verify(&signed, &metadata, &segs[..count]),
            VerifyResult::Allow,
        );
    }

    #[test]
    fn test_signed_verifier_denies_unsigned() {
        let seed = [1u8; 32];
        let (pk, _) = crate::fs::keypair_from_seed(&seed);
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);

        let verifier = SignedBinaryVerifier::with_key(pk);
        let metadata = elf::analyze_binary(&elf).unwrap();
        let (segs, count) = elf::collect_load_segments(&elf).unwrap();

        assert_eq!(
            verifier.verify(&elf, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::MissingSignature),
        );
    }

    #[test]
    fn test_signed_verifier_denies_wrong_key() {
        let (_, sk) = crate::fs::keypair_from_seed(&[1u8; 32]);
        let (wrong_pk, _) = crate::fs::keypair_from_seed(&[2u8; 32]);

        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        let signed = sign_binary(&elf, &sk);

        let verifier = SignedBinaryVerifier::with_key(wrong_pk);
        let metadata = elf::analyze_binary(&signed).unwrap();
        let (segs, count) = elf::collect_load_segments(&signed).unwrap();

        assert_eq!(
            verifier.verify(&signed, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::InvalidSignature),
        );
    }

    #[test]
    fn test_signed_verifier_denies_tampered_binary() {
        let seed = [1u8; 32];
        let (pk, sk) = crate::fs::keypair_from_seed(&seed);
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        let mut signed = sign_binary(&elf, &sk);

        // Tamper with a byte in the segment data (offset 200 is in the code
        // section, past the ELF header + program header at offset 120)
        if signed.len() > 200 {
            signed[200] ^= 0xFF;
        }

        let verifier = SignedBinaryVerifier::with_key(pk);
        let metadata = elf::analyze_binary(&signed).unwrap();
        let (segs, count) = elf::collect_load_segments(&signed).unwrap();

        assert_eq!(
            verifier.verify(&signed, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::InvalidSignature),
        );
    }

    #[test]
    fn test_signed_verifier_still_checks_wxe() {
        // Valid signature but W^X violation — should still be denied
        let seed = [1u8; 32];
        let (pk, sk) = crate::fs::keypair_from_seed(&seed);
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W | phdr_flags::PF_X),
        ]);
        let signed = sign_binary(&elf, &sk);

        let verifier = SignedBinaryVerifier::with_key(pk);
        let metadata = elf::analyze_binary(&signed).unwrap();
        let (segs, count) = elf::collect_load_segments(&signed).unwrap();

        assert_eq!(
            verifier.verify(&signed, &metadata, &segs[..count]),
            VerifyResult::Deny(DenyReason::WritableAndExecutable),
        );
    }

    // --- The three load steps: verify_image and place_at_slot ---
    //
    // `build_process` maps frames through the direct map and is exercised
    // by every boot; these cover the two steps that run on the host.

    /// A verifier that allows everything, standing in for an
    /// implementation that carries no checks of its own.
    struct AllowAll;
    impl BinaryVerifier for AllowAll {
        fn verify(
            &self,
            _binary: &[u8],
            _metadata: &ElfBinary,
            _segments: &[SegmentLoad],
        ) -> VerifyResult {
            VerifyResult::Allow
        }
    }

    #[test]
    fn test_verify_image_returns_the_verified_image() {
        let seed = [7u8; 32];
        let (pk, sk) = crate::fs::keypair_from_seed(&seed);
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
            (0x401000, 0x800, 0x2000, phdr_flags::PF_R | phdr_flags::PF_W),
        ]);
        let signed = sign_binary(&elf, &sk);

        let verified = verify_image(&signed, &SignedBinaryVerifier::with_key(pk))
            .expect("a correctly signed binary verifies");
        assert_eq!(verified.entry_point(), 0x400000);
        let segs = verified.segments();
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].vaddr, 0x400000);
        assert!(segs[0].executable && !segs[0].writable);
        assert_eq!(segs[1].vaddr, 0x401000);
        assert!(segs[1].writable && !segs[1].executable);
        assert_eq!(segs[1].memsz, 0x2000);
    }

    #[test]
    fn test_verify_image_refuses_what_the_verifier_refuses() {
        let (pk, _) = crate::fs::keypair_from_seed(&[1u8; 32]);
        let (_, other_sk) = crate::fs::keypair_from_seed(&[2u8; 32]);
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_X),
        ]);
        let verifier = SignedBinaryVerifier::with_key(pk);

        // No signature at all.
        assert_eq!(
            verify_image(&elf, &verifier).err(),
            Some(LoaderError::Denied(DenyReason::MissingSignature)),
        );
        // Signed by a key the verifier does not trust.
        let wrong = sign_binary(&elf, &other_sk);
        assert_eq!(
            verify_image(&wrong, &verifier).err(),
            Some(LoaderError::Denied(DenyReason::InvalidSignature)),
        );
    }

    #[test]
    fn test_verify_image_applies_wx_whatever_the_verifier_says() {
        // The only way to a `VerifiedImage` is through the loader's own
        // W^X check, so `build_process` never sees a writable and
        // executable segment even from a verifier that allows everything.
        let elf = build_test_elf(0x400000, &[
            (0x400000, 0x1000, 0x1000, phdr_flags::PF_R | phdr_flags::PF_W | phdr_flags::PF_X),
        ]);
        assert_eq!(
            verify_image(&elf, &AllowAll).err(),
            Some(LoaderError::Denied(DenyReason::WritableAndExecutable)),
        );
    }

    #[test]
    fn test_verify_image_refuses_a_malformed_image() {
        assert!(matches!(
            verify_image(&[0u8; 16], &AllowAll).err(),
            Some(LoaderError::Elf(_)),
        ));
    }

    /// A `BuiltProcess` for the placement tests. The addresses are never
    /// dereferenced: `place_at_slot` only records them in the task.
    fn built_for_test(process_slot: u32) -> BuiltProcess {
        BuiltProcess {
            process_id: ProcessId::new(process_slot, 3),
            page_table_root: 0x1234_5000,
            entry_point: 0x400000,
            saved_ctx_addr: 0xFFFF_8000_0010_7F00,
            kstack_top: 0xFFFF_8000_0010_8000,
        }
    }

    #[test]
    fn test_place_at_slot_leaves_a_created_task_tied_to_its_process() {
        use crate::scheduler::TaskState;
        let mut sched = Scheduler::new();
        let before = sched.task_count();

        let loaded = place_at_slot(built_for_test(9), 5, Priority::NORMAL, &mut sched)
            .expect("an empty slot takes the task");
        assert_eq!(loaded.task_id.slot(), 5);
        assert_eq!(loaded.process_id, ProcessId::new(9, 3));
        assert_eq!(loaded.page_table_root, 0x1234_5000);
        assert_eq!(loaded.entry_point, 0x400000);
        assert_eq!(sched.task_count(), before + 1);

        let task = sched.get_task_pub(loaded.task_id).expect("the task is in its slot");
        // Created, not Ready: nothing can run it until `admit`.
        assert_eq!(task.state(), TaskState::Created);
        assert!(!task.in_ready_queue);
        assert_eq!(task.process_id, Some(ProcessId::new(9, 3)));
        assert_eq!(task.page_table_root, 0x1234_5000);
        assert_eq!(task.kernel_stack_top, 0xFFFF_8000_0010_8000);
    }

    #[test]
    fn test_place_at_slot_hands_the_process_back_when_the_slot_is_occupied() {
        let mut sched = Scheduler::new();
        let first = place_at_slot(built_for_test(9), 5, Priority::NORMAL, &mut sched)
            .expect("an empty slot takes the task");
        let count = sched.task_count();

        let (err, slot_bit) = place_at_slot(built_for_test(10), 5, Priority::NORMAL, &mut sched)
            .expect_err("an occupied slot takes no second task");
        assert_eq!(err.error, LoaderError::SchedulerFull);
        // The caller gets the whole process back to free.
        assert_eq!(err.built.process_id(), ProcessId::new(10, 3));
        assert_eq!(err.built.kstack_top, 0xFFFF_8000_0010_8000);
        // The slot has a live occupant: its global bit must stay set.
        assert_eq!(slot_bit, ClaimedSlot::StaysClaimed);
        // The occupant is untouched.
        assert_eq!(sched.task_count(), count);
        let occupant = sched.get_task_pub(first.task_id).expect("the first task is still there");
        assert_eq!(occupant.process_id, Some(ProcessId::new(9, 3)));
    }

    #[test]
    fn test_place_at_slot_releases_the_bit_for_a_slot_the_scheduler_refuses() {
        let mut sched = Scheduler::new();
        let count = sched.task_count();
        for bad_slot in [0usize, crate::MAX_TASKS, crate::MAX_TASKS + 7] {
            let (err, slot_bit) =
                place_at_slot(built_for_test(11), bad_slot, Priority::NORMAL, &mut sched)
                    .expect_err("slot 0 is the idle task's and the rest are out of range");
            assert_eq!(err.error, LoaderError::SchedulerFull);
            assert_eq!(err.built.process_id(), ProcessId::new(11, 3));
            assert_eq!(slot_bit, ClaimedSlot::Release);
        }
        assert_eq!(sched.task_count(), count);
    }
}
