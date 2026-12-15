// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Inter-Process Communication (IPC) for microkernel
//!
//! Defines message-passing primitives for communication between microkernel,
//! drivers, and services running in userspace. Designed for verification and
//! formal property proof.

pub mod capability;
pub mod channel;
pub mod cluster;
pub mod cluster_policy;
pub mod endpoint_reservation;
pub mod interceptor;
pub mod kernel_endpoint;

pub use kernel_endpoint::KernelEndpoint;

extern crate alloc;
use alloc::boxed::Box;
use core::fmt;
// Bring the IpcInterceptor trait into scope so calls like `interceptor.on_send(...)`
// on `&IpcInterceptorBackend` resolve via its trait impl (ADR-002 § Divergence).
// Previously implicit when the field was `Box<dyn IpcInterceptor>`; now required
// because dispatch is monomorphized through the enum.
use interceptor::IpcInterceptor as _;

/// SCAFFOLDING: maximum number of IPC endpoints in the system. Bumped 32 → 64
/// at A-v.d.3 — `fde-mount` claims endpoint 32 and `register_endpoint(32)`
/// failed at the prior 32-exclusive bound, blocking the stream A FDE unlock.
/// One endpoint per service in the simple case; sharded IPC has one shard per
/// endpoint and the per-shard message queues are sized from this. Historically
/// matched `MAX_PROCESSES = 32`; `MAX_PROCESSES` is now runtime-computed via
/// `config::num_slots()`, but `MAX_ENDPOINTS` stays a fixed cap.
/// Replace when: a service needs more than 64 endpoints, or the IPC shard
/// array becomes a contention point at higher process counts; eventually this
/// should track `config::num_slots()` the same way. See docs/ASSUMPTIONS.md.
pub const MAX_ENDPOINTS: usize = 64;

/// ARCHITECTURAL: the four endpoints with the kernel at one end (ADR-002
/// § Mandatory Enforcement), each id taken from the module that owns it:
/// the policy pair from `crate::policy`, the block pair from
/// `cambios-blk-proto`, which the drivers share. Not numbers of this
/// module's choosing; [`KernelEndpoint::of`] classifies against them.
pub const KERNEL_ENDPOINT_IDS: kernel_endpoint::KernelEndpointIds =
    kernel_endpoint::KernelEndpointIds {
        policy_query: crate::policy::POLICY_QUERY_ENDPOINT,
        policy_reply: crate::policy::POLICY_RESP_ENDPOINT,
        block_command: cambios_blk_proto::BLK_KERNEL_CMD_ENDPOINT,
        block_reply: cambios_blk_proto::BLK_KERNEL_RESP_ENDPOINT,
    };

// Four distinct endpoint ids, none of them 0: a clash would give one
// endpoint two gates and leave another with none.
const _: () = assert!(KERNEL_ENDPOINT_IDS.well_formed(MAX_ENDPOINTS));

/// Message endpoint identifier
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EndpointId(pub u32);

/// Process identifier with generation counter (ADR-008).
///
/// Encodes `(slot_index: u32, generation: u32)` in a single `u64`.
/// The slot index is the array position in the process table and
/// capability table. The generation counter is incremented each time
/// a slot is freed and reused, preventing stale references from
/// silently targeting the wrong process.
///
/// # Layout
///
/// - Bits  0..31: `slot_index` (low 32 bits)
/// - Bits 32..63: `generation` (high 32 bits)
///
/// # Invariants (for formal verification)
///
/// - `slot_index < num_slots()` for every live ProcessId.
/// - Two ProcessIds are equal iff both slot and generation match.
/// - A ProcessId whose generation does not match the current slot
///   generation is *stale* and must be rejected by every lookup.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessId(u64);

impl ProcessId {
    /// Create a ProcessId from slot index and generation counter.
    #[inline]
    pub const fn new(slot: u32, generation: u32) -> Self {
        ProcessId((slot as u64) | ((generation as u64) << 32))
    }

    /// Slot index (array index into process/capability tables).
    #[inline]
    pub const fn slot(&self) -> u32 {
        self.0 as u32
    }

    /// Generation counter (incremented on slot reuse).
    #[inline]
    pub const fn generation(&self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Raw u64 for syscall wire format.
    #[inline]
    pub const fn as_raw(&self) -> u64 {
        self.0
    }

    /// Reconstruct from raw u64 (syscall boundary).
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        ProcessId(raw)
    }
}

impl fmt::Debug for ProcessId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ProcessId(slot={}, gen={})", self.slot(), self.generation())
    }
}

// ============================================================================
// Principal — cryptographic identity primitive
// ============================================================================

/// A 32-byte AID (Autonomic Identifier) identifying a CambiOS principal.
///
/// In v1, the AID bytes coincide with an Ed25519 public key (no key event
/// log yet). In v1.5+, the AID is `blake3(key_event_log_inception_block)` and
/// the actual signing key is resolved via the keystore service. The 32-byte
/// size is architectural — it is the identifier, not the key.
///
/// Field access goes through [`Principal::aid`] (identity comparison, IPC
/// stamping, lookup) or [`Principal::current_key_bytes`] (signature verify).
/// Both look identical today; at v1.5 only `current_key_bytes()` changes — its
/// body becomes a keystore lookup. That split is the cheap insurance policy
/// that turns the v1.5 migration into a one-function change instead of a
/// five-site refactor.
///
/// Equality is the full 32-byte AID. See [ADR-025](../../docs/adr/025-principal-as-aid.md)
/// and [docs/identity.md](../../docs/identity.md).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Principal {
    pub(crate) aid: [u8; 32],
}

impl Principal {
    /// Create a Principal from a 32-byte AID.
    ///
    /// In v1, the AID bytes are the Ed25519 public key bytes (no separate
    /// key event log). In v1.5+, callers should derive the AID from the
    /// inception event log instead of passing key bytes directly.
    pub const fn from_aid(aid: [u8; 32]) -> Self {
        Principal { aid }
    }

    /// Backward-compat alias for [`Principal::from_aid`]. In v1, the AID
    /// bytes are the public key bytes — same construction either way. New
    /// code should prefer `from_aid` to make the AID semantics explicit.
    pub const fn from_public_key(key: [u8; 32]) -> Self {
        Principal { aid: key }
    }

    /// The zero Principal — sentinel / "no identity" marker.
    pub const ZERO: Self = Principal { aid: [0u8; 32] };

    /// Check if this is the zero (unset) Principal.
    pub fn is_zero(&self) -> bool {
        self.aid == [0u8; 32]
    }

    /// The AID — 32-byte identity tag. Used for equality, IPC stamping, and
    /// capability/process-table lookup. **Stable across key rotations** — at
    /// v1.5+ this never changes when the underlying signing key changes.
    pub fn aid(&self) -> &[u8; 32] {
        &self.aid
    }

    /// The current signing key bytes for this Principal.
    ///
    /// In v1: returns the AID bytes directly (AID and key coincide).
    ///
    /// In v1.5+: this function's body becomes a keystore lookup (`AID →
    /// current key`). All verifier sites already call through here, so the
    /// migration is a one-function change rather than a five-site refactor.
    /// Callers that need *identity* (not the verify input) should use
    /// [`Self::aid`] instead.
    ///
    /// Revisit when: keystore service ADR lands.
    pub fn current_key_bytes(&self) -> &[u8; 32] {
        &self.aid
    }
}

impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // First 8 bytes of the AID, in hex.
        write!(f, "Principal(")?;
        for byte in &self.aid[..8] {
            write!(f, "{:02x}", byte)?;
        }
        write!(f, "...)")
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for byte in &self.aid[..8] {
            write!(f, "{:02x}", byte)?;
        }
        write!(f, "…")
    }
}

/// Who sent a message. Every message has exactly one sender from the moment
/// it is constructed; there is no anonymous or unstamped message
/// (identity.md § Kernel transcribes; never interprets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// The kernel itself (a policy query, a block-driver command). The
    /// kernel is not a Principal; on the wire this is
    /// `cambios_abi::KERNEL_ORIGIN_SENDER`.
    Kernel,
    /// A process, identified by its bound Principal. The Principal comes
    /// from the capability table, whose `bind_principal` refuses the two
    /// values the wire field reserves, so it never encodes as anything but
    /// itself. Message construction does not re-check it: that would be a
    /// hot-path branch on a Principal value (ADR-026 § 1).
    Process(Principal),
}

impl Sender {
    /// The 32-byte sender field a receiver sees (`[sender:32]` of the
    /// receive header).
    pub fn wire(&self) -> [u8; 32] {
        match self {
            Self::Kernel => cambios_abi::KERNEL_ORIGIN_SENDER,
            Self::Process(p) => *p.aid(),
        }
    }
}

/// A single IPC message with verification-friendly structure.
///
/// # Invariants (for formal verification)
///
/// - `payload_len <= 256` (enforced by `set_payload()`).
/// - `sender` is fixed at construction and has no setter. A `Sender::Kernel`
///   message can be constructed only inside `crate::ipc` (the private
///   `from_kernel`), and the one caller is
///   [`ShardedIpcManager::send_from_kernel`]; the public constructor takes
///   a Principal. User code never supplies the sender.
/// - `from` and `to` are valid `EndpointId` values (< `MAX_ENDPOINTS`).
#[derive(Debug, Clone)]
pub struct Message {
    pub from: EndpointId,
    pub to: EndpointId,
    /// ARCHITECTURAL: 256-byte fixed-size control payload. The kernel reads
    /// every byte of every control-IPC message; bulk data takes a separate path
    /// (channels — see docs/adr/005-ipc-primitives-control-and-bulk.md).
    pub payload: [u8; 256],
    pub payload_len: usize,
    /// Stamped by the kernel at construction; private so nothing outside
    /// this module can make a message claim kernel origin.
    sender: Sender,
}

impl Message {
    /// A message from a process, stamped with its bound Principal.
    pub fn new(from: EndpointId, to: EndpointId, sender: Principal) -> Self {
        Message {
            from,
            to,
            payload: [0u8; 256],
            payload_len: 0,
            sender: Sender::Process(sender),
        }
    }

    /// A message from the kernel. Private, so callable only from
    /// `crate::ipc` and its submodules; the one caller is
    /// [`ShardedIpcManager::send_from_kernel`] (plus this module's tests).
    fn from_kernel(from: EndpointId, to: EndpointId) -> Self {
        Message {
            from,
            to,
            payload: [0u8; 256],
            payload_len: 0,
            sender: Sender::Kernel,
        }
    }

    /// Who sent this message.
    pub fn sender(&self) -> Sender {
        self.sender
    }

    /// Set message payload
    pub fn set_payload(&mut self, data: &[u8]) -> Result<(), IpcError> {
        if data.len() > 256 {
            return Err(IpcError::PayloadTooLarge);
        }
        self.payload[..data.len()].copy_from_slice(data);
        self.payload_len = data.len();
        Ok(())
    }

    /// Get message payload as slice
    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.payload_len]
    }

    /// Verify message integrity
    pub fn verify(&self) -> Result<(), IpcError> {
        if self.payload_len > 256 {
            return Err(IpcError::InvalidPayloadLength);
        }
        Ok(())
    }
}

/// IPC system errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    EndpointNotFound,
    ProcessNotFound,
    QueueFull,
    MessageDropped,
    PayloadTooLarge,
    InvalidPayloadLength,
    PermissionDenied,
    Timeout,
    InvalidOperation,
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            IpcError::EndpointNotFound => write!(f, "Endpoint not found"),
            IpcError::ProcessNotFound => write!(f, "Process not found"),
            IpcError::QueueFull => write!(f, "Message queue full"),
            IpcError::MessageDropped => write!(f, "Message dropped"),
            IpcError::PayloadTooLarge => write!(f, "Payload exceeds maximum size"),
            IpcError::InvalidPayloadLength => write!(f, "Invalid payload length"),
            IpcError::PermissionDenied => write!(f, "Permission denied"),
            IpcError::Timeout => write!(f, "Operation timeout"),
            IpcError::InvalidOperation => write!(f, "Invalid IPC operation"),
        }
    }
}

/// Message queue interface for verification
pub trait MessageQueue {
    fn send(&mut self, msg: Message) -> Result<(), IpcError>;
    fn receive(&mut self) -> Result<Option<Message>, IpcError>;
    fn is_empty(&self) -> bool;
    fn is_full(&self) -> bool;
}

/// Capability-based security model for IPC.
///
/// Per ADR-007 §"Capability table changes", `delegate` and `revoke` are
/// independent rights. Holding `delegate` does not imply `revoke`: a process
/// may be permitted to share authority without being permitted to take it
/// back, which is the right behavior for audit-trail-style delegations.
///
/// The `revoke` field is the authority `SYS_REVOKE_CAPABILITY` checks:
/// a caller holding it on an endpoint may revoke other processes'
/// capabilities on that endpoint (ADR-007 §"Who can revoke", path 2).
/// The manifest grants it via `Rights::revoke`; no entry declares it
/// yet, so the syscall admits nobody until one does.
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

/// Fixed-size message queue for intra-kernel endpoints.
///
/// SCAFFOLDING: 16 messages per endpoint queue.
/// Why: verification wants a predictable memory layout and bounded queue size.
///      Pre-allocated 64 endpoints × 16 messages × ~280 B ≈ 280 KiB at boot.
/// Replace when: the audit telemetry channel (ADR-007) starts seeing bursts
///      that overflow this — first dropped event is the trigger. Note: bumping
///      this also bumps the boot memory cost linearly. See docs/ASSUMPTIONS.md.
///
/// Heap-allocated at boot via IpcManager::new_boxed().
pub struct EndpointQueue {
    messages: [Option<Message>; 16],
    head: usize,
    tail: usize,
    count: usize,
}

impl Default for EndpointQueue {
    fn default() -> Self { Self::new() }
}

impl EndpointQueue {
    /// Create an empty queue
    pub const fn new() -> Self {
        EndpointQueue {
            messages: [const { None }; 16],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    /// Add message to queue (FIFO)
    pub fn enqueue(&mut self, msg: Message) -> Result<(), IpcError> {
        if self.count >= 16 {
            return Err(IpcError::QueueFull);
        }

        self.messages[self.tail] = Some(msg);
        self.tail = (self.tail + 1) % 16;
        self.count += 1;
        Ok(())
    }

    /// Remove and return next message (FIFO)
    pub fn dequeue(&mut self) -> Option<Message> {
        if self.count == 0 {
            return None;
        }

        let msg = self.messages[self.head].take();
        self.head = (self.head + 1) % 16;
        self.count -= 1;
        msg
    }

    /// Check if queue is empty
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Check if queue is full
    pub fn is_full(&self) -> bool {
        self.count >= 16
    }
}

impl MessageQueue for EndpointQueue {
    fn send(&mut self, msg: Message) -> Result<(), IpcError> {
        self.enqueue(msg)
    }

    fn receive(&mut self) -> Result<Option<Message>, IpcError> {
        Ok(self.dequeue())
    }

    fn is_empty(&self) -> bool {
        EndpointQueue::is_empty(self)
    }

    fn is_full(&self) -> bool {
        EndpointQueue::is_full(self)
    }
}

/// IPC endpoint manager with scheduler integration
///
/// Coordinates message delivery and task blocking/waking for efficient
/// message-driven scheduling. Each endpoint has a queue for buffering messages.
///
/// ## Dual IPC Model
///
/// **Asynchronous (buffered):** Sender enqueues and continues.
/// Use for fire-and-forget notifications, interrupt delivery, logging.
/// - `send_message()` / `recv_message()`
///
/// **Synchronous (rendezvous):** Sender blocks until receiver picks up.
/// Use for request/reply patterns: driver→kernel calls, service RPCs.
/// - `sync_send()` / `sync_recv()` / `sync_reply()`
///
/// Most production microkernels (seL4, L4) use sync IPC as the primary
/// primitive because it's simpler to verify: no unbounded buffering,
/// deterministic transfer, natural backpressure. Async can be layered
/// on top via helper tasks if needed.
pub struct IpcManager {
    /// Async message queues (fire-and-forget)
    queues: [EndpointQueue; MAX_ENDPOINTS],
    /// Sync rendezvous channels (request/reply)
    sync_channels: [SyncChannel; MAX_ENDPOINTS],
    /// Zero-trust interceptor (set after boot init).
    ///
    /// Held as `IpcInterceptorBackend` (enum-dispatch shim) so dispatch is
    /// monomorphized per ADR-002 § Divergence. The trait `IpcInterceptor`
    /// remains the specification each backend implements.
    interceptor: Option<interceptor::IpcInterceptorBackend>,
}

/// Synchronous IPC channel for a single endpoint
///
/// Implements rendezvous semantics:
/// - At most one pending message (no buffering)
/// - Sender blocks until receiver takes the message
/// - Receiver blocks until sender deposits a message
/// - Optional reply path for call/reply patterns
///
/// State machine:
/// ```text
///   Empty ──send()──► SenderWaiting ──recv()──► Empty (sender woken)
///   Empty ──recv()──► ReceiverWaiting ──send()──► Empty (receiver woken)
/// ```
///
/// For call/reply (RPC-style):
/// ```text
///   Empty ──call()──► CallerWaiting ──recv()──► ReplyPending ──reply()──► Empty
/// ```
pub struct SyncChannel {
    /// The rendezvous message slot
    message: Option<Message>,
    /// Reply message slot (for call/reply pattern)
    reply: Option<Message>,
    /// State of this channel
    state: SyncChannelState,
    /// Task ID of blocked sender (if any)
    sender_task: Option<u32>,
    /// Task ID of blocked receiver (if any)
    receiver_task: Option<u32>,
}

/// State of a synchronous IPC channel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncChannelState {
    /// No pending operation
    Empty,
    /// Sender deposited message, waiting for receiver to pick up
    SenderWaiting,
    /// Receiver waiting for a message to arrive
    ReceiverWaiting,
    /// Caller (send+wait_reply) deposited message, waiting for reply
    CallerWaiting,
    /// Receiver picked up call message, sender awaiting reply
    ReplyPending,
}

impl Default for SyncChannel {
    fn default() -> Self { Self::new() }
}

impl SyncChannel {
    /// Create an empty sync channel
    pub const fn new() -> Self {
        SyncChannel {
            message: None,
            reply: None,
            state: SyncChannelState::Empty,
            sender_task: None,
            receiver_task: None,
        }
    }

    /// Deposit a message for sync send
    ///
    /// Returns:
    /// - `Ok(Some(receiver_task))` if a receiver was already waiting (wake it)
    /// - `Ok(None)` if no receiver waiting (sender should block)
    /// - `Err` if channel busy
    pub fn deposit_send(
        &mut self,
        msg: Message,
        sender_task_id: u32,
    ) -> Result<Option<u32>, IpcError> {
        match self.state {
            SyncChannelState::Empty => {
                // No receiver waiting — park the message, sender will block
                self.message = Some(msg);
                self.sender_task = Some(sender_task_id);
                self.state = SyncChannelState::SenderWaiting;
                Ok(None)
            }
            SyncChannelState::ReceiverWaiting => {
                // Receiver already waiting — direct transfer, wake receiver
                self.message = Some(msg);
                self.sender_task = Some(sender_task_id);
                let receiver = self.receiver_task.take();
                self.state = SyncChannelState::Empty;
                // Caller must wake both sender (immediate) and receiver
                Ok(receiver)
            }
            _ => Err(IpcError::QueueFull), // Channel busy with another operation
        }
    }

    /// Deposit a message for sync call (send + expect reply)
    ///
    /// Like deposit_send but caller will block waiting for reply.
    pub fn deposit_call(
        &mut self,
        msg: Message,
        caller_task_id: u32,
    ) -> Result<Option<u32>, IpcError> {
        match self.state {
            SyncChannelState::Empty => {
                self.message = Some(msg);
                self.sender_task = Some(caller_task_id);
                self.state = SyncChannelState::CallerWaiting;
                Ok(None)
            }
            SyncChannelState::ReceiverWaiting => {
                self.message = Some(msg);
                self.sender_task = Some(caller_task_id);
                let receiver = self.receiver_task.take();
                self.state = SyncChannelState::ReplyPending;
                Ok(receiver)
            }
            _ => Err(IpcError::QueueFull),
        }
    }

    /// Pick up a message (receiver side)
    ///
    /// Returns:
    /// - `Ok(Some((msg, sender_task)))` if sender was waiting (wake it unless call)
    /// - `Ok(None)` if no message available (receiver should block)
    /// - `Err` on invalid state
    pub fn pickup_recv(
        &mut self,
        receiver_task_id: u32,
    ) -> Result<Option<(Message, Option<u32>)>, IpcError> {
        match self.state {
            SyncChannelState::SenderWaiting => {
                // Sender waiting — take message, wake sender
                let msg = self.message.take().ok_or(IpcError::EndpointNotFound)?;
                let sender = self.sender_task.take();
                self.state = SyncChannelState::Empty;
                Ok(Some((msg, sender))) // Caller must wake sender
            }
            SyncChannelState::CallerWaiting => {
                // Caller waiting for reply — take message, transition to ReplyPending
                let msg = self.message.take().ok_or(IpcError::EndpointNotFound)?;
                // Don't wake sender yet — they're waiting for reply
                self.state = SyncChannelState::ReplyPending;
                Ok(Some((msg, None))) // Don't wake caller, they await reply
            }
            SyncChannelState::Empty => {
                // No message available — receiver should block
                self.receiver_task = Some(receiver_task_id);
                self.state = SyncChannelState::ReceiverWaiting;
                Ok(None)
            }
            _ => Err(IpcError::InvalidPayloadLength), // Reuse error; channel in unexpected state
        }
    }

    /// Send a reply (completing a call/reply cycle)
    ///
    /// Returns the caller's task ID so it can be woken.
    pub fn deposit_reply(&mut self, reply: Message) -> Result<u32, IpcError> {
        match self.state {
            SyncChannelState::ReplyPending => {
                let caller = self.sender_task.take().ok_or(IpcError::ProcessNotFound)?;
                self.reply = Some(reply);
                self.state = SyncChannelState::Empty;
                Ok(caller) // Caller must wake the caller task
            }
            _ => Err(IpcError::InvalidOperation),
        }
    }

    /// Take the reply message (caller side, after being woken)
    pub fn take_reply(&mut self) -> Option<Message> {
        self.reply.take()
    }

    /// Get channel state
    pub fn state(&self) -> SyncChannelState {
        self.state
    }
}

impl Default for IpcManager {
    fn default() -> Self { Self::new() }
}

impl IpcManager {
    /// Create a new IPC manager
    pub const fn new() -> Self {
        const EMPTY_QUEUE: EndpointQueue = EndpointQueue::new();
        const EMPTY_CHANNEL: SyncChannel = SyncChannel::new();
        IpcManager {
            queues: [EMPTY_QUEUE; MAX_ENDPOINTS],
            sync_channels: [EMPTY_CHANNEL; MAX_ENDPOINTS],
            interceptor: None,
        }
    }

    /// Create a new IPC manager directly on the heap, field by field.
    /// Avoids stack overflow from the ~163KB struct (Convention 4).
    ///
    /// Every field is written explicitly; zeroed memory is not assumed to
    /// be `None` (Convention 7). This matters for `Option<Message>`: the
    /// compiler may encode its `None` in a spare value of `Sender`'s tag, so
    /// a zeroed slot could read as `Some` of a message with a zeroed sender,
    /// which is `Sender::Kernel` if that variant takes tag 0. Same shape as
    /// `ChannelManager::new_boxed`.
    ///
    /// Returns `None` if heap allocation fails.
    pub fn new_boxed() -> Option<Box<Self>> {
        use alloc::alloc::{alloc, Layout};
        const EMPTY_QUEUE: EndpointQueue = EndpointQueue::new();
        const EMPTY_CHANNEL: SyncChannel = SyncChannel::new();
        let layout = Layout::new::<Self>();
        // SAFETY: layout is non-zero-sized (IpcManager contains arrays).
        let ptr = unsafe { alloc(layout) as *mut Self };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: ptr is a fresh, exclusively owned allocation with Self's
        // layout; addr_of_mut! projects without creating a reference to the
        // uninitialized struct.
        let queues = unsafe { core::ptr::addr_of_mut!((*ptr).queues) } as *mut EndpointQueue;
        for i in 0..MAX_ENDPOINTS {
            // SAFETY: i < MAX_ENDPOINTS, so the projected element is in bounds.
            let q = unsafe { queues.add(i) };
            // SAFETY: q is a valid, aligned, exclusively owned element.
            unsafe { q.write(EMPTY_QUEUE) };
        }
        // SAFETY: same projection argument as `queues` above.
        let channels = unsafe { core::ptr::addr_of_mut!((*ptr).sync_channels) } as *mut SyncChannel;
        for i in 0..MAX_ENDPOINTS {
            // SAFETY: i < MAX_ENDPOINTS, so the projected element is in bounds.
            let c = unsafe { channels.add(i) };
            // SAFETY: c is a valid, aligned, exclusively owned element.
            unsafe { c.write(EMPTY_CHANNEL) };
        }
        // SAFETY: same projection argument as `queues` above.
        let interceptor_ptr = unsafe { core::ptr::addr_of_mut!((*ptr).interceptor) };
        // SAFETY: interceptor_ptr is valid and exclusively owned.
        unsafe { interceptor_ptr.write(None) };
        // SAFETY: every field of Self has now been written exactly once and
        // ptr came from `alloc` with Self's layout.
        Some(unsafe { Box::from_raw(ptr) })
    }

    /// Install a zero-trust interceptor for IPC policy enforcement.
    ///
    /// Called once during boot after IpcManager is allocated.
    pub fn set_interceptor(&mut self, interceptor: interceptor::IpcInterceptorBackend) {
        self.interceptor = Some(interceptor);
    }

    /// Send a message to an endpoint
    ///
    /// Places message in endpoint's queue. Caller is responsible for waking
    /// any blocked receiver (see `wake_receiver_for_endpoint`).
    pub fn send_message(&mut self, endpoint: EndpointId, msg: Message) -> Result<(), IpcError> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return Err(IpcError::EndpointNotFound);
        }

        self.queues[endpoint.0 as usize].enqueue(msg)
    }

    /// Receive a message from an endpoint
    ///
    /// Returns Some(msg) if available in queue, None if empty or endpoint invalid.
    /// If caller receives None, they should block via scheduler.
    /// Once woken (message sender queued a message and called wake),
    /// caller should retry this function to get the message.
    pub fn recv_message(&mut self, endpoint: EndpointId) -> Option<Message> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return None;
        }

        self.queues[endpoint.0 as usize].dequeue()
    }

    /// Discard everything queued on `endpoint` and reset its sync
    /// channel. An endpoint queue belongs to the process that registered
    /// the endpoint; when that process exits, messages still queued
    /// (input events, window-closed notices, late replies) must not be
    /// delivered to the next process that registers the same endpoint —
    /// a relaunched app read a stale event where it expected the
    /// compositor's welcome and gave up (Dell 3630, 2026-10-26).
    pub fn clear_endpoint(&mut self, endpoint: EndpointId) {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return;
        }
        self.queues[endpoint.0 as usize] = EndpointQueue::new();
        self.sync_channels[endpoint.0 as usize] = SyncChannel::new();
    }

    /// Check if endpoint has pending messages
    pub fn has_message(&self, endpoint: EndpointId) -> bool {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return false;
        }
        !self.queues[endpoint.0 as usize].is_empty()
    }

    /// Get the queue for an endpoint (for testing/inspection)
    pub fn get_queue(&self, endpoint: EndpointId) -> Option<&EndpointQueue> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return None;
        }
        Some(&self.queues[endpoint.0 as usize])
    }

    /// Send a message with capability enforcement and interceptor check.
    ///
    /// Pipeline: capability check → build the message stamped with the
    /// sender's bound Principal → interceptor check → enqueue.
    ///
    /// The message is constructed here, after the Principal lookup, so there
    /// is no window in which it exists unstamped, and the stamp comes from
    /// the CapabilityManager, never from the caller. A sender with no bound
    /// Principal is refused (`PermissionDenied`): there is no anonymous
    /// message to send. The syscall identity gate already refuses such a
    /// caller before it gets here; this is the same rule, held by the type.
    ///
    /// `from` is a [`capability::FromEndpoint`], which only
    /// `CapabilityManager::sender_endpoint` produces: the message names
    /// one of the sender's own registered endpoints or none.
    ///
    /// Endpoint 0 is not a destination (`EndpointNotFound`): it is what
    /// `from` carries when a sender has no endpoint, nobody can register
    /// it, and so nothing sent there could ever be received. A service
    /// that answers a message whose `from` is 0 is told there is nobody
    /// to answer.
    ///
    /// The capability check is `CapabilityManager::verify_send`: an
    /// endpoint with the kernel at one end is refused here whatever the
    /// sender holds (those have their own gates in `handle_write`, which
    /// never routes them to this function); for any other endpoint the
    /// sender needs a send grant or the reply right. After the enqueue,
    /// the receiving endpoint's registrant gains the right to answer
    /// `from` (`CapabilityManager::note_user_enqueue`). This is the only
    /// path that records a reply right, and the kernel's own sends do not
    /// take it.
    pub fn send_message_with_capability(
        &mut self,
        from_process: ProcessId,
        endpoint: EndpointId,
        from: capability::FromEndpoint,
        payload: &[u8],
        cap_mgr: &mut capability::CapabilityManager,
    ) -> Result<(), IpcError> {
        if endpoint == capability::FromEndpoint::NONE.endpoint() {
            return Err(IpcError::EndpointNotFound);
        }

        // Layer 1: Capability check (kernel-endpoint gate, then grant or
        // reply right)
        cap_mgr
            .verify_send(from_process, endpoint)
            .map_err(|_| IpcError::PermissionDenied)?;

        // Stamp sender identity (unforgeable — kernel sets this, never user code)
        let sender = cap_mgr
            .get_principal(from_process)
            .map_err(|_| IpcError::PermissionDenied)?;
        let mut msg = Message::new(from.endpoint(), endpoint, sender);
        msg.set_payload(payload)?;

        // Layer 2: Interceptor check (defense-in-depth)
        if let Some(ref interceptor) = self.interceptor {
            if let interceptor::InterceptDecision::Deny(_reason) =
                interceptor.on_send(from_process, endpoint, &msg)
            {
                return Err(IpcError::PermissionDenied);
            }
        }

        // Perform the send
        self.send_message(endpoint, msg)?;

        // The message is in the queue: whoever holds `endpoint` may now
        // answer `from`. Only after a successful enqueue, so a refused or
        // dropped send grants nothing.
        let _ = cap_mgr.note_user_enqueue(from_process, from, endpoint);
        Ok(())
    }

    /// Receive a message with capability enforcement and interceptor check.
    ///
    /// Pipeline: capability check → interceptor check → dequeue.
    ///
    /// The capability check is `CapabilityManager::verify_receive`: the
    /// receive right and being the endpoint's registrant. A queue has
    /// one reader, the process that registered the endpoint.
    pub fn recv_message_with_capability(
        &mut self,
        recv_process: ProcessId,
        endpoint: EndpointId,
        cap_mgr: &capability::CapabilityManager,
    ) -> Result<Option<Message>, IpcError> {
        // Layer 1: Capability check
        cap_mgr
            .verify_receive(recv_process, endpoint)
            .map_err(|_| IpcError::PermissionDenied)?;

        // Layer 2: Interceptor check (defense-in-depth)
        if let Some(ref interceptor) = self.interceptor {
            if let interceptor::InterceptDecision::Deny(_reason) =
                interceptor.on_recv(recv_process, endpoint)
            {
                return Err(IpcError::PermissionDenied);
            }
        }

        Ok(self.recv_message(endpoint))
    }

    // ========================================================================
    // Synchronous (rendezvous) IPC
    // ========================================================================

    /// Synchronous send: deposit message, sender blocks until receiver picks up
    ///
    /// Returns:
    /// - `Ok(SyncSendResult::ReceiverWoken(task_id))`: Receiver was already waiting;
    ///   wake it. Sender does NOT block.
    /// - `Ok(SyncSendResult::SenderMustBlock)`: No receiver waiting;
    ///   caller must block sender as `SyncSendWait(endpoint)`.
    /// - `Err`: Channel busy or invalid endpoint.
    pub fn sync_send(
        &mut self,
        endpoint: EndpointId,
        msg: Message,
        sender_task_id: u32,
    ) -> Result<SyncSendResult, IpcError> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return Err(IpcError::EndpointNotFound);
        }

        let channel = &mut self.sync_channels[endpoint.0 as usize];
        match channel.deposit_send(msg, sender_task_id)? {
            Some(receiver_task) => Ok(SyncSendResult::ReceiverWoken(receiver_task)),
            None => Ok(SyncSendResult::SenderMustBlock),
        }
    }

    /// Synchronous receive: pick up message or block until one arrives
    ///
    /// Returns:
    /// - `Ok(SyncRecvResult::Message(msg, wake_sender))`: Got message;
    ///   if `wake_sender` is Some, wake that task (it was blocked on send).
    /// - `Ok(SyncRecvResult::ReceiverMustBlock)`: No message available;
    ///   caller must block receiver as `SyncRecvWait(endpoint)`.
    /// - `Err`: Invalid state or endpoint.
    pub fn sync_recv(
        &mut self,
        endpoint: EndpointId,
        receiver_task_id: u32,
    ) -> Result<SyncRecvResult, IpcError> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return Err(IpcError::EndpointNotFound);
        }

        let channel = &mut self.sync_channels[endpoint.0 as usize];
        match channel.pickup_recv(receiver_task_id)? {
            Some((msg, wake_sender)) => Ok(SyncRecvResult::Message(msg, wake_sender)),
            None => Ok(SyncRecvResult::ReceiverMustBlock),
        }
    }

    /// Synchronous call: send message + block until reply arrives
    ///
    /// Used for RPC-style request/reply: driver sends request, blocks until
    /// the service processes it and sends a reply back.
    ///
    /// Returns:
    /// - `Ok(SyncCallResult::ReceiverWoken(task_id))`: Receiver was waiting;
    ///   wake it. Caller blocks as `SyncReplyWait(endpoint)`.
    /// - `Ok(SyncCallResult::CallerMustBlock)`: No receiver yet;
    ///   caller blocks as `SyncReplyWait(endpoint)`.
    pub fn sync_call(
        &mut self,
        endpoint: EndpointId,
        msg: Message,
        caller_task_id: u32,
    ) -> Result<SyncCallResult, IpcError> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return Err(IpcError::EndpointNotFound);
        }

        let channel = &mut self.sync_channels[endpoint.0 as usize];
        match channel.deposit_call(msg, caller_task_id)? {
            Some(receiver_task) => Ok(SyncCallResult::ReceiverWoken(receiver_task)),
            None => Ok(SyncCallResult::CallerMustBlock),
        }
    }

    /// Synchronous reply: complete a call/reply cycle
    ///
    /// Returns the caller's task ID so it can be woken to pick up the reply.
    pub fn sync_reply(
        &mut self,
        endpoint: EndpointId,
        reply: Message,
    ) -> Result<u32, IpcError> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return Err(IpcError::EndpointNotFound);
        }

        self.sync_channels[endpoint.0 as usize].deposit_reply(reply)
    }

    /// Take the reply message after being woken from a sync_call
    pub fn take_reply(&mut self, endpoint: EndpointId) -> Option<Message> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return None;
        }
        self.sync_channels[endpoint.0 as usize].take_reply()
    }

    /// Get sync channel state (for debugging/verification)
    pub fn sync_channel_state(&self, endpoint: EndpointId) -> Option<SyncChannelState> {
        if endpoint.0 >= MAX_ENDPOINTS as u32 {
            return None;
        }
        Some(self.sync_channels[endpoint.0 as usize].state())
    }

}

/// Result of a synchronous send operation
#[derive(Debug)]
pub enum SyncSendResult {
    /// Receiver was already waiting — wake this task ID. Sender continues.
    ReceiverWoken(u32),
    /// No receiver — caller must block sender.
    SenderMustBlock,
}

/// Result of a synchronous receive operation.
///
/// The `Message` variant is large (320 bytes) due to the 256-byte inline
/// payload. Boxing would add heap allocation on the IPC hot path.
/// The size asymmetry is intentional — `ReceiverMustBlock` is the fast
/// path (no data to return), `Message` is the data path.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum SyncRecvResult {
    /// Got a message. Option<u32> = sender task to wake (None if call/reply).
    Message(Message, Option<u32>),
    /// No message available — caller must block receiver.
    ReceiverMustBlock,
}

/// Result of a synchronous call operation
#[derive(Debug)]
pub enum SyncCallResult {
    /// Receiver was already waiting — wake it. Caller blocks for reply.
    ReceiverWoken(u32),
    /// No receiver — caller blocks until receiver + reply.
    CallerMustBlock,
}

// ============================================================================
// Per-endpoint sharded IPC — eliminates global IPC_MANAGER serialization
// ============================================================================

use crate::Spinlock;

/// Per-endpoint IPC shard: one queue + one sync channel, independently locked.
///
/// Each endpoint's async queue and sync channel are protected by a single
/// Spinlock per shard. Two CPUs communicating on different endpoints never
/// contend on the same lock.
pub struct EndpointShard {
    pub queue: EndpointQueue,
    pub sync_channel: SyncChannel,
}

impl Default for EndpointShard {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointShard {
    pub const fn new() -> Self {
        EndpointShard {
            queue: EndpointQueue::new(),
            sync_channel: SyncChannel::new(),
        }
    }
}

/// Sharded IPC manager — per-endpoint locking eliminates global serialization.
///
/// Instead of one global lock for all 64 endpoints, each endpoint gets its
/// own Spinlock. CPUs communicating on different endpoints never contend.
///
/// The interceptor is shared (read-only after boot), so it's stored separately
/// and accessed without per-endpoint locking.
pub struct ShardedIpcManager {
    /// Per-endpoint shards, each independently locked.
    pub shards: [Spinlock<EndpointShard>; MAX_ENDPOINTS],
    /// Zero-trust interceptor (set once at boot, read-only thereafter).
    /// Protected by its own lock since it's rarely accessed and never mutated
    /// after boot.
    ///
    /// Held as `IpcInterceptorBackend` (enum-dispatch shim) per ADR-002
    /// § Divergence — same migration as the `IpcManager.interceptor` field
    /// above. Both sites moved together to keep the type and swap mechanism
    /// symmetric.
    interceptor: Spinlock<Option<interceptor::IpcInterceptorBackend>>,
}

impl Default for ShardedIpcManager {
    fn default() -> Self { Self::new() }
}

impl ShardedIpcManager {
    /// Create a new sharded IPC manager.
    pub const fn new() -> Self {
        ShardedIpcManager {
            shards: [const { Spinlock::new(EndpointShard::new()) }; MAX_ENDPOINTS],
            interceptor: Spinlock::new(None),
        }
    }

    /// Install a zero-trust interceptor (called once during boot).
    pub fn set_interceptor(&self, i: interceptor::IpcInterceptorBackend) {
        *self.interceptor.lock() = Some(i);
    }

    /// Send a message to an endpoint (async).
    pub fn send_message(&self, endpoint: EndpointId, msg: Message) -> Result<(), IpcError> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        self.shards[endpoint.0 as usize].lock().queue.enqueue(msg)
    }

    /// Send a message from the kernel itself: the only way a message
    /// stamped `Sender::Kernel` is created. Callers are the kernel's own
    /// upcalls (`policy::policy_check` to the policy-query endpoint, the
    /// block client to the block driver's command endpoint); no syscall
    /// path reaches it. identity.md § Kernel transcribes.
    pub fn send_from_kernel(
        &self,
        endpoint: EndpointId,
        from: EndpointId,
        payload: &[u8],
    ) -> Result<(), IpcError> {
        let mut msg = Message::from_kernel(from, endpoint);
        msg.set_payload(payload)?;
        self.send_message(endpoint, msg)
    }

    /// Receive a message from an endpoint (async).
    pub fn recv_message(&self, endpoint: EndpointId) -> Option<Message> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return None;
        }
        self.shards[endpoint.0 as usize].lock().queue.dequeue()
    }

    /// Check if endpoint has pending messages.
    pub fn has_message(&self, endpoint: EndpointId) -> bool {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return false;
        }
        !self.shards[endpoint.0 as usize].lock().queue.is_empty()
    }

    /// Discard everything queued on `endpoint` and reset its sync
    /// channel. Called when the registering process exits, so the next
    /// registrant starts from an empty queue (see `IpcManager::clear_endpoint`).
    pub fn clear_endpoint(&self, endpoint: EndpointId) {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return;
        }
        *self.shards[endpoint.0 as usize].lock() = EndpointShard::new();
    }

    /// Synchronous send on a specific endpoint.
    pub fn sync_send(
        &self,
        endpoint: EndpointId,
        msg: Message,
        sender_task_id: u32,
    ) -> Result<SyncSendResult, IpcError> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        let mut shard = self.shards[endpoint.0 as usize].lock();
        match shard.sync_channel.deposit_send(msg, sender_task_id)? {
            Some(receiver_task) => Ok(SyncSendResult::ReceiverWoken(receiver_task)),
            None => Ok(SyncSendResult::SenderMustBlock),
        }
    }

    /// Synchronous receive on a specific endpoint.
    pub fn sync_recv(
        &self,
        endpoint: EndpointId,
        receiver_task_id: u32,
    ) -> Result<SyncRecvResult, IpcError> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        let mut shard = self.shards[endpoint.0 as usize].lock();
        match shard.sync_channel.pickup_recv(receiver_task_id)? {
            Some((msg, wake_sender)) => Ok(SyncRecvResult::Message(msg, wake_sender)),
            None => Ok(SyncRecvResult::ReceiverMustBlock),
        }
    }

    /// Synchronous call on a specific endpoint.
    pub fn sync_call(
        &self,
        endpoint: EndpointId,
        msg: Message,
        caller_task_id: u32,
    ) -> Result<SyncCallResult, IpcError> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        let mut shard = self.shards[endpoint.0 as usize].lock();
        match shard.sync_channel.deposit_call(msg, caller_task_id)? {
            Some(receiver_task) => Ok(SyncCallResult::ReceiverWoken(receiver_task)),
            None => Ok(SyncCallResult::CallerMustBlock),
        }
    }

    /// Synchronous reply on a specific endpoint.
    pub fn sync_reply(
        &self,
        endpoint: EndpointId,
        reply: Message,
    ) -> Result<u32, IpcError> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        self.shards[endpoint.0 as usize].lock().sync_channel.deposit_reply(reply)
    }

    /// Take reply message after being woken from sync_call.
    pub fn take_reply(&self, endpoint: EndpointId) -> Option<Message> {
        if endpoint.0 as usize >= MAX_ENDPOINTS {
            return None;
        }
        self.shards[endpoint.0 as usize].lock().sync_channel.take_reply()
    }
}

/// SAFETY: ShardedIpcManager contains Spinlocks (which are Send+Sync) and
/// a trait object behind a Spinlock. All fields are safe to share across threads.
unsafe impl Send for ShardedIpcManager {}
/// SAFETY: Per-shard spinlocks serialize all access; no unsynchronized interior mutability.
unsafe impl Sync for ShardedIpcManager {}

#[cfg(test)]
mod tests {
    #[test]
    fn clear_endpoint_discards_queued_messages() {
        let mut mgr = IpcManager::new();
        let ep = EndpointId(5);
        mgr.send_message(ep, test_msg(EndpointId(1), ep)).unwrap();
        mgr.send_message(ep, test_msg(EndpointId(1), ep)).unwrap();
        assert!(mgr.has_message(ep));
        mgr.clear_endpoint(ep);
        assert!(!mgr.has_message(ep));
        assert!(mgr.recv_message(ep).is_none());
        // Out-of-range is a no-op, not a panic.
        mgr.clear_endpoint(EndpointId(MAX_ENDPOINTS as u32));
    }

    #[test]
    fn sharded_clear_endpoint_discards_queued_messages() {
        let mgr = ShardedIpcManager::new();
        let ep = EndpointId(7);
        mgr.send_message(ep, test_msg(EndpointId(1), ep)).unwrap();
        assert!(mgr.has_message(ep));
        mgr.clear_endpoint(ep);
        assert!(!mgr.has_message(ep));
    }

    use super::*;

    /// A message from an arbitrary process, for tests where the sender is
    /// not what is under test.
    fn test_msg(from: EndpointId, to: EndpointId) -> Message {
        Message::new(from, to, Principal::from_aid([0x11; 32]))
    }

    // ========================================================================
    // Async IPC tests
    // ========================================================================

    #[test]
    fn test_endpoint_queue_basic() {
        let mut queue = EndpointQueue::new();
        assert!(queue.is_empty());

        let msg = test_msg(EndpointId(0), EndpointId(1));
        queue.enqueue(msg).unwrap();
        assert!(!queue.is_empty());

        let received = queue.dequeue().unwrap();
        assert_eq!(received.from, EndpointId(0));
        assert_eq!(received.to, EndpointId(1));
        assert!(queue.is_empty());

    }

    #[test]
    fn test_endpoint_queue_full() {
        let mut queue = EndpointQueue::new();
        for i in 0..16 {
            let msg = test_msg(EndpointId(i), EndpointId(0));
            queue.enqueue(msg).unwrap();
        }
        assert!(queue.is_full());

        let msg = test_msg(EndpointId(99), EndpointId(0));
        assert_eq!(queue.enqueue(msg).unwrap_err(), IpcError::QueueFull);
    }

    #[test]
    fn test_ipc_manager_send_recv() {
        let mut mgr = IpcManager::new();
        let endpoint = EndpointId(5);

        let msg = test_msg(EndpointId(0), endpoint);
        mgr.send_message(endpoint, msg).unwrap();

        assert!(mgr.has_message(endpoint));
        let received = mgr.recv_message(endpoint).unwrap();
        assert_eq!(received.to, endpoint);
        assert!(!mgr.has_message(endpoint));
    }

    // ========================================================================
    // Sync IPC tests
    // ========================================================================

    #[test]
    fn test_sync_channel_send_then_recv() {
        // Scenario: sender deposits first, then receiver picks up
        let mut channel = SyncChannel::new();
        assert_eq!(channel.state(), SyncChannelState::Empty);

        let msg = test_msg(EndpointId(0), EndpointId(1));
        let result = channel.deposit_send(msg, 10).unwrap();
        assert!(result.is_none()); // No receiver waiting
        assert_eq!(channel.state(), SyncChannelState::SenderWaiting);

        // Receiver picks up
        let result = channel.pickup_recv(20).unwrap().unwrap();
        let (received_msg, wake_sender) = result;
        assert_eq!(received_msg.from, EndpointId(0));
        assert_eq!(wake_sender, Some(10)); // Sender should be woken
        assert_eq!(channel.state(), SyncChannelState::Empty);
    }

    #[test]
    fn test_sync_channel_recv_then_send() {
        // Scenario: receiver waits first, then sender deposits
        let mut channel = SyncChannel::new();

        // Receiver requests (no message yet)
        let result = channel.pickup_recv(20).unwrap();
        assert!(result.is_none()); // Must block
        assert_eq!(channel.state(), SyncChannelState::ReceiverWaiting);

        // Sender deposits while receiver is waiting
        let msg = test_msg(EndpointId(0), EndpointId(1));
        let result = channel.deposit_send(msg, 10).unwrap();
        assert_eq!(result, Some(20)); // Receiver task 20 should be woken
        assert_eq!(channel.state(), SyncChannelState::Empty);
    }

    #[test]
    fn test_sync_call_reply_cycle() {
        // Full RPC cycle: call → recv → reply → take_reply
        let mut channel = SyncChannel::new();

        // Step 1: Caller sends request
        let request = test_msg(EndpointId(0), EndpointId(1));
        let result = channel.deposit_call(request, 10).unwrap();
        assert!(result.is_none()); // No receiver, caller must block
        assert_eq!(channel.state(), SyncChannelState::CallerWaiting);

        // Step 2: Receiver picks up request
        let result = channel.pickup_recv(20).unwrap().unwrap();
        let (request_msg, wake_sender) = result;
        assert_eq!(request_msg.from, EndpointId(0));
        assert!(wake_sender.is_none()); // Don't wake caller yet (waiting for reply)
        assert_eq!(channel.state(), SyncChannelState::ReplyPending);

        // Step 3: Receiver sends reply
        let reply = test_msg(EndpointId(1), EndpointId(0));
        let caller_task = channel.deposit_reply(reply).unwrap();
        assert_eq!(caller_task, 10); // Caller should be woken
        assert_eq!(channel.state(), SyncChannelState::Empty);

        // Step 4: Caller picks up reply
        let reply_msg = channel.take_reply().unwrap();
        assert_eq!(reply_msg.from, EndpointId(1));
    }

    #[test]
    fn test_sync_call_with_waiting_receiver() {
        // Receiver waits first, then caller does call()
        let mut channel = SyncChannel::new();

        // Receiver waits
        let result = channel.pickup_recv(20).unwrap();
        assert!(result.is_none());
        assert_eq!(channel.state(), SyncChannelState::ReceiverWaiting);

        // Caller does call() — receiver gets woken
        let request = test_msg(EndpointId(0), EndpointId(1));
        let result = channel.deposit_call(request, 10).unwrap();
        assert_eq!(result, Some(20)); // Wake receiver
        assert_eq!(channel.state(), SyncChannelState::ReplyPending);

        // Receiver sends reply
        let reply = test_msg(EndpointId(1), EndpointId(0));
        let caller_task = channel.deposit_reply(reply).unwrap();
        assert_eq!(caller_task, 10);
    }

    #[test]
    fn test_sync_manager_send_recv() {
        let mut mgr = IpcManager::new();
        let endpoint = EndpointId(5);

        // Send (no receiver waiting)
        let msg = test_msg(EndpointId(0), endpoint);
        let result = mgr.sync_send(endpoint, msg, 10).unwrap();
        assert!(matches!(result, SyncSendResult::SenderMustBlock));

        // Receive (sender was waiting)
        let result = mgr.sync_recv(endpoint, 20).unwrap();
        match result {
            SyncRecvResult::Message(msg, wake_sender) => {
                assert_eq!(msg.from, EndpointId(0));
                assert_eq!(wake_sender, Some(10));
            }
            _ => panic!("Expected Message"),
        }
    }

    #[test]
    fn test_sync_manager_call_reply() {
        let mut mgr = IpcManager::new();
        let endpoint = EndpointId(5);

        // Call (no receiver)
        let request = test_msg(EndpointId(0), endpoint);
        let result = mgr.sync_call(endpoint, request, 10).unwrap();
        assert!(matches!(result, SyncCallResult::CallerMustBlock));

        // Service receives
        let result = mgr.sync_recv(endpoint, 20).unwrap();
        assert!(matches!(result, SyncRecvResult::Message(_, None))); // Don't wake caller

        // Service replies — wake caller
        let reply = test_msg(endpoint, EndpointId(0));
        let caller_task = mgr.sync_reply(endpoint, reply).unwrap();
        assert_eq!(caller_task, 10);

        // Caller picks up reply
        let reply_msg = mgr.take_reply(endpoint).unwrap();
        assert_eq!(reply_msg.from, endpoint);
    }

    #[test]
    fn test_sync_channel_busy_rejected() {
        let mut channel = SyncChannel::new();

        // First send
        let msg = test_msg(EndpointId(0), EndpointId(1));
        channel.deposit_send(msg, 10).unwrap();

        // Second send on busy channel — rejected
        let msg2 = test_msg(EndpointId(0), EndpointId(1));
        assert!(channel.deposit_send(msg2, 11).is_err());
    }

    // ========================================================================
    // Principal + Message identity tests
    // ========================================================================

    #[test]
    fn test_message_carries_its_constructor_sender() {
        let p = Principal::from_aid([0xAA; 32]);
        let msg = Message::new(EndpointId(0), EndpointId(1), p);
        assert_eq!(msg.sender(), Sender::Process(p));
        assert_eq!(msg.sender().wire(), [0xAA; 32]);
        let k = Message::from_kernel(EndpointId(0), EndpointId(1));
        assert_eq!(k.sender(), Sender::Kernel);
        assert_eq!(k.sender().wire(), cambios_abi::KERNEL_ORIGIN_SENDER);
    }

    #[test]
    fn test_send_with_capability_stamps_principal() {
        use crate::ipc::capability::CapabilityManager;

        let mut mgr = IpcManager::new();
        let mut cap_mgr = CapabilityManager::new_for_test();

        let proc_id = ProcessId::new(0, 0);
        let endpoint = EndpointId(5);
        let principal = Principal::from_public_key([0xAA; 32]);

        // Set up: register process, grant capability, bind Principal
        cap_mgr.register_process(proc_id).unwrap();
        cap_mgr.grant_capability(proc_id, endpoint, CapabilityRights::FULL).unwrap();
        let _bound = cap_mgr.bind_principal(proc_id, principal).unwrap();

        // Send a message through the capability-checked path
        mgr.send_message_with_capability(proc_id, endpoint, capability::FromEndpoint::NONE, b"x", &mut cap_mgr)
            .unwrap();

        // Verify: the received message is stamped with the bound Principal
        let received = mgr.recv_message(endpoint).unwrap();
        assert_eq!(received.sender(), Sender::Process(principal));
        assert_eq!(received.payload(), b"x");
    }

    #[test]
    fn test_send_with_capability_stamps_every_endpoint_as_the_process() {
        // The user-write path never produces a kernel-origin message, on
        // any endpoint id: closure 2 of identity.md's forgery argument at
        // the IPC layer. On the four endpoints with the kernel at one end
        // it produces no message at all, whatever the sender holds.
        use crate::ipc::capability::CapabilityManager;

        let mut mgr = IpcManager::new();
        let mut cap_mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(0, 0);
        let principal = Principal::from_aid([0x5A; 32]);
        cap_mgr.register_process(proc_id).unwrap();
        let _bound = cap_mgr.bind_principal(proc_id, principal).unwrap();
        // Endpoint 0 is not a destination; see the test below.
        for ep in 1..MAX_ENDPOINTS as u32 {
            let endpoint = EndpointId(ep);
            cap_mgr.grant_capability(proc_id, endpoint, CapabilityRights::FULL).unwrap();
            // The interceptor's no-self-send rule does not apply: no
            // interceptor is installed on a test manager.
            let sent = mgr.send_message_with_capability(
                proc_id, endpoint, capability::FromEndpoint::NONE, b"x", &mut cap_mgr,
            );
            if !KernelEndpoint::of(ep).is_ordinary() {
                assert_eq!(sent, Err(IpcError::PermissionDenied), "endpoint {ep}");
                assert!(!mgr.has_message(endpoint), "endpoint {ep}");
                continue;
            }
            sent.unwrap();
            let received = mgr.recv_message(endpoint).unwrap();
            assert_eq!(received.sender(), Sender::Process(principal), "endpoint {ep}");
            assert_ne!(received.sender().wire(), cambios_abi::KERNEL_ORIGIN_SENDER);
        }
    }

    #[test]
    fn test_send_with_capability_refuses_endpoint_zero() {
        // 0 is what `from` carries when the sender has no endpoint. A
        // service that answers such a message must not leave the answer
        // in a queue nobody can ever read, even holding a capability on
        // endpoint 0.
        use crate::ipc::capability::CapabilityManager;

        let mut mgr = IpcManager::new();
        let mut cap_mgr = CapabilityManager::new_for_test();
        let proc_id = ProcessId::new(1, 0);
        cap_mgr.register_process(proc_id).unwrap();
        let _bound = cap_mgr
            .bind_principal(proc_id, Principal::from_aid([0x5A; 32]))
            .unwrap();
        cap_mgr.grant_capability(proc_id, EndpointId(0), CapabilityRights::FULL).unwrap();

        assert_eq!(
            mgr.send_message_with_capability(
                proc_id, EndpointId(0), capability::FromEndpoint::NONE, b"x", &mut cap_mgr,
            ),
            Err(IpcError::EndpointNotFound),
        );
        assert!(!mgr.has_message(EndpointId(0)));
    }

    #[test]
    fn test_send_with_capability_writes_the_from_it_is_given() {
        // The message's `from` is the capability manager's answer and
        // nothing else: the sender's first endpoint by default, the one it
        // names when it holds it, 0 when it has none.
        use crate::ipc::capability::CapabilityManager;

        let mut mgr = IpcManager::new();
        let mut cap_mgr = CapabilityManager::new_for_test();
        let sender = ProcessId::new(7, 0);
        let dest = EndpointId(5);
        cap_mgr.register_process(sender).unwrap();
        let _bound = cap_mgr
            .bind_principal(sender, Principal::from_aid([0x5A; 32]))
            .unwrap();
        cap_mgr.grant_capability(sender, dest, CapabilityRights::SEND_ONLY).unwrap();

        // No endpoint registered: 0, not the process slot (7).
        let from = cap_mgr.sender_endpoint(sender, None).unwrap();
        mgr.send_message_with_capability(sender, dest, from, b"a", &mut cap_mgr).unwrap();
        assert_eq!(mgr.recv_message(dest).unwrap().from, EndpointId(0));

        cap_mgr.register_endpoint(sender, EndpointId(40), None).unwrap();
        cap_mgr.register_endpoint(sender, EndpointId(41), None).unwrap();

        let from = cap_mgr.sender_endpoint(sender, None).unwrap();
        mgr.send_message_with_capability(sender, dest, from, b"b", &mut cap_mgr).unwrap();
        assert_eq!(mgr.recv_message(dest).unwrap().from, EndpointId(40));

        let from = cap_mgr.sender_endpoint(sender, Some(EndpointId(41))).unwrap();
        mgr.send_message_with_capability(sender, dest, from, b"c", &mut cap_mgr).unwrap();
        assert_eq!(mgr.recv_message(dest).unwrap().from, EndpointId(41));
    }

    #[test]
    fn test_recv_with_capability_admits_only_the_registrant() {
        // A queue has one reader. The receive right alone, which a
        // manifest row holds on its reserved endpoints from spawn, does
        // not make a process that reader: registering the endpoint does.
        use crate::ipc::capability::CapabilityManager;

        let mut mgr = IpcManager::new();
        let mut cap_mgr = CapabilityManager::new_for_test();
        let old = ProcessId::new(1, 0);
        let new = ProcessId::new(2, 0);
        let aid = [0x33; 32];
        let endpoint = EndpointId(16);
        for pid in [old, new] {
            cap_mgr.register_process(pid).unwrap();
            let _bound = cap_mgr.bind_principal(pid, Principal::from_aid(aid)).unwrap();
            cap_mgr.grant_capability(pid, endpoint, CapabilityRights::RECV_ONLY).unwrap();
        }
        mgr.send_message(endpoint, Message::new(EndpointId(0), endpoint, Principal::from_aid(aid)))
            .unwrap();

        // Nobody has registered it: nobody reads it.
        assert_eq!(
            mgr.recv_message_with_capability(old, endpoint, &cap_mgr).err(),
            Some(IpcError::PermissionDenied),
        );

        cap_mgr.register_endpoint(old, endpoint, Some(aid)).unwrap();
        assert_eq!(
            mgr.recv_message_with_capability(new, endpoint, &cap_mgr).err(),
            Some(IpcError::PermissionDenied),
        );
        assert!(mgr.has_message(endpoint));

        // A second process of the same row takes the endpoint over: it
        // is the reader now, and its predecessor is not.
        cap_mgr.register_endpoint(new, endpoint, Some(aid)).unwrap();
        assert_eq!(
            mgr.recv_message_with_capability(old, endpoint, &cap_mgr).err(),
            Some(IpcError::PermissionDenied),
        );
        assert!(mgr.has_message(endpoint));
        assert!(mgr
            .recv_message_with_capability(new, endpoint, &cap_mgr)
            .unwrap()
            .is_some());
    }

    #[test]
    fn test_send_with_capability_refuses_unbound_sender() {
        use crate::ipc::capability::CapabilityManager;

        let mut mgr = IpcManager::new();
        let mut cap_mgr = CapabilityManager::new_for_test();

        let proc_id = ProcessId::new(0, 0);
        let endpoint = EndpointId(5);

        // Register process with capability but NO Principal bound
        cap_mgr.register_process(proc_id).unwrap();
        cap_mgr.grant_capability(proc_id, endpoint, CapabilityRights::FULL).unwrap();

        // No Principal bound: there is no anonymous message to send.
        assert_eq!(
            mgr.send_message_with_capability(proc_id, endpoint, capability::FromEndpoint::NONE, b"x", &mut cap_mgr),
            Err(IpcError::PermissionDenied),
        );
        assert!(!mgr.has_message(endpoint));
    }

    /// A client (slot 1) that registered endpoint 40 and holds send on
    /// the service's endpoint 41, and a service (slot 2) that registered
    /// 41 and holds nothing on 40. Both have a Principal.
    fn reply_pair() -> (
        alloc::boxed::Box<capability::CapabilityManager>,
        ProcessId,
        ProcessId,
        EndpointId,
        EndpointId,
    ) {
        let mut cap_mgr = capability::CapabilityManager::new_for_test();
        let client = ProcessId::new(1, 0);
        let service = ProcessId::new(2, 0);
        let client_endpoint = EndpointId(40);
        let service_endpoint = EndpointId(41);
        for (pid, aid) in [(client, [0x11; 32]), (service, [0x22; 32])] {
            cap_mgr.register_process(pid).unwrap();
            let _bound = cap_mgr.bind_principal(pid, Principal::from_aid(aid)).unwrap();
        }
        cap_mgr.register_endpoint(client, client_endpoint, None).unwrap();
        cap_mgr.register_endpoint(service, service_endpoint, None).unwrap();
        cap_mgr
            .grant_capability(client, service_endpoint, CapabilityRights::SEND_ONLY)
            .unwrap();
        (cap_mgr, client, service, client_endpoint, service_endpoint)
    }

    #[test]
    fn test_send_with_capability_lets_the_receiver_answer() {
        // ADR-005 § 1: the service holds no grant on the client's
        // endpoint. It may write there once the client has written to
        // it, and not before.
        let mut mgr = IpcManager::new();
        let (mut cap_mgr, client, service, client_endpoint, service_endpoint) = reply_pair();

        let service_from = cap_mgr.sender_endpoint(service, None).unwrap();
        assert_eq!(
            mgr.send_message_with_capability(service, client_endpoint, service_from, b"early", &mut cap_mgr),
            Err(IpcError::PermissionDenied),
        );
        assert!(!mgr.has_message(client_endpoint));

        let client_from = cap_mgr.sender_endpoint(client, None).unwrap();
        mgr.send_message_with_capability(client, service_endpoint, client_from, b"request", &mut cap_mgr)
            .unwrap();
        let request = mgr
            .recv_message_with_capability(service, service_endpoint, &cap_mgr)
            .unwrap()
            .unwrap();
        assert_eq!(request.from, client_endpoint);

        // The service answers the endpoint the message named.
        mgr.send_message_with_capability(service, request.from, service_from, b"reply", &mut cap_mgr)
            .unwrap();
        let reply = mgr
            .recv_message_with_capability(client, client_endpoint, &cap_mgr)
            .unwrap()
            .unwrap();
        assert_eq!(reply.payload(), b"reply");
        assert_eq!(reply.from, service_endpoint);

        // The right is for that endpoint only.
        assert_eq!(
            mgr.send_message_with_capability(service, EndpointId(42), service_from, b"x", &mut cap_mgr),
            Err(IpcError::PermissionDenied),
        );
    }

    #[test]
    fn test_send_with_capability_reply_right_ends_with_the_client() {
        let mut mgr = IpcManager::new();
        let (mut cap_mgr, client, service, client_endpoint, service_endpoint) = reply_pair();
        let service_from = cap_mgr.sender_endpoint(service, None).unwrap();
        let client_from = cap_mgr.sender_endpoint(client, None).unwrap();
        mgr.send_message_with_capability(client, service_endpoint, client_from, b"request", &mut cap_mgr)
            .unwrap();

        // The client exits; another process registers its number.
        cap_mgr.unregister_process(client).unwrap();
        let next = ProcessId::new(3, 0);
        cap_mgr.register_process(next).unwrap();
        cap_mgr.register_endpoint(next, client_endpoint, None).unwrap();

        // The service still has the request, and its answer goes nowhere.
        assert_eq!(
            mgr.send_message_with_capability(service, client_endpoint, service_from, b"reply", &mut cap_mgr),
            Err(IpcError::PermissionDenied),
        );
        assert!(!mgr.has_message(client_endpoint));
    }

    #[test]
    fn test_send_with_capability_grants_nothing_when_the_send_fails() {
        // The reply right is recorded after the enqueue. A send that did
        // not put a message in the queue leaves the receiver with none.
        let (mut cap_mgr, client, service, client_endpoint, service_endpoint) = reply_pair();
        let client_from = cap_mgr.sender_endpoint(client, None).unwrap();

        // A full queue.
        let mut mgr = IpcManager::new();
        let filler = Principal::from_aid([0x77; 32]);
        let mut queued = 0usize;
        while mgr
            .send_message(service_endpoint, Message::new(EndpointId(0), service_endpoint, filler))
            .is_ok()
        {
            queued += 1;
            assert!(queued <= 1024, "the queue never filled");
        }
        assert_eq!(
            mgr.send_message_with_capability(client, service_endpoint, client_from, b"x", &mut cap_mgr),
            Err(IpcError::QueueFull),
        );
        assert!(!cap_mgr.has_reply_right(service, client_endpoint));

        // A payload that does not fit a message.
        let mut mgr = IpcManager::new();
        let oversized = [0u8; 4096];
        assert!(mgr
            .send_message_with_capability(client, service_endpoint, client_from, &oversized, &mut cap_mgr)
            .is_err());
        assert!(!mgr.has_message(service_endpoint));
        assert!(!cap_mgr.has_reply_right(service, client_endpoint));

        // A send the capability check refused: the client holds nothing
        // on endpoint 42, which a third process registered.
        let other = ProcessId::new(3, 0);
        cap_mgr.register_process(other).unwrap();
        cap_mgr.register_endpoint(other, EndpointId(42), None).unwrap();
        assert_eq!(
            mgr.send_message_with_capability(client, EndpointId(42), client_from, b"x", &mut cap_mgr),
            Err(IpcError::PermissionDenied),
        );
        assert!(!cap_mgr.has_reply_right(other, client_endpoint));

        // And a send that succeeds records it.
        mgr.send_message_with_capability(client, service_endpoint, client_from, b"x", &mut cap_mgr)
            .unwrap();
        assert!(cap_mgr.has_reply_right(service, client_endpoint));
    }

    #[test]
    fn test_send_with_capability_refuses_kernel_endpoints_to_a_reply_right_holder() {
        // The policy service holds 22 and may name it as its `from`. No
        // receiver gains a right to write to 22 by that, and a grant on
        // any of the four endpoints admits nothing through this pipeline.
        let mut mgr = IpcManager::new();
        let (mut cap_mgr, client, service, client_endpoint, _service_endpoint) = reply_pair();
        let ids = KERNEL_ENDPOINT_IDS;
        cap_mgr
            .register_endpoint(service, EndpointId(ids.policy_query), None)
            .unwrap();
        cap_mgr
            .grant_capability(service, client_endpoint, CapabilityRights::SEND_ONLY)
            .unwrap();
        let from = cap_mgr
            .sender_endpoint(service, Some(EndpointId(ids.policy_query)))
            .unwrap();
        mgr.send_message_with_capability(service, client_endpoint, from, b"x", &mut cap_mgr)
            .unwrap();
        assert!(!cap_mgr.has_reply_right(client, EndpointId(ids.policy_query)));

        let client_from = cap_mgr.sender_endpoint(client, None).unwrap();
        for kernel_endpoint in [ids.policy_query, ids.policy_reply, ids.block_command, ids.block_reply] {
            let kernel_endpoint = EndpointId(kernel_endpoint);
            cap_mgr
                .grant_capability(client, kernel_endpoint, CapabilityRights::FULL)
                .unwrap();
            assert_eq!(
                mgr.send_message_with_capability(client, kernel_endpoint, client_from, b"x", &mut cap_mgr),
                Err(IpcError::PermissionDenied),
                "endpoint {}",
                kernel_endpoint.0,
            );
            assert!(!mgr.has_message(kernel_endpoint));
        }
    }

    #[test]
    fn test_send_from_kernel_is_stamped_kernel() {
        let mgr = ShardedIpcManager::new();
        let ep = EndpointId(26);
        mgr.send_from_kernel(ep, EndpointId(25), b"cmd").unwrap();
        let received = mgr.recv_message(ep).unwrap();
        assert_eq!(received.sender(), Sender::Kernel);
        assert_eq!(received.sender().wire(), cambios_abi::KERNEL_ORIGIN_SENDER);
        assert_eq!(received.from, EndpointId(25));
        assert_eq!(received.payload(), b"cmd");
    }

    #[test]
    fn test_new_boxed_queues_start_empty() {
        // new_boxed writes every slot explicitly (Convention 7); a zeroed
        // slot must never surface as a message, least of all a kernel one.
        let mut mgr = IpcManager::new_boxed().unwrap();
        for ep in 0..MAX_ENDPOINTS as u32 {
            assert!(!mgr.has_message(EndpointId(ep)), "endpoint {ep}");
            assert!(mgr.recv_message(EndpointId(ep)).is_none(), "endpoint {ep}");
        }
    }
}
