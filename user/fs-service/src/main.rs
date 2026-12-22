// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! CambiOS Filesystem Service — user-space ObjectStore gateway
//!
//! Runs as a ring-3 process. Registers IPC endpoint 16, receives requests
//! from clients over IPC, enforces ownership via `sender_principal`, and
//! delegates to kernel ObjectStore syscalls.
//!
//! The service makes those syscalls as itself, so the kernel records the
//! service as the owner of every object stored through it. Which client
//! may delete an object is decided here: `owners` records the Principal
//! whose request first stored each object, and DELETE reaches the kernel
//! only for that Principal. The record is in memory. After a restart of
//! this service an object stored earlier has none, and no client may
//! delete it. A name is re-pointed, renamed or removed only for the
//! Principal that bound it.
//!
//! # Two dispatch layers
//!
//! - **Hash-addressed** (pre-existing): PUT, GET, DELETE, LIST — callers
//!   hold the 32-byte content hash themselves.
//! - **Name-binding** (Phase 3 stub): GET_BY_NAME, PUT_BY_NAME, STAT,
//!   LIST_NAMED, REMOVE, RENAME, GRANT, TRANSFER — a fixed-size in-memory
//!   name→hash table lets clients refer to objects by human-readable
//!   names. This is the forward contract; persistence, ACLs, and
//!   ownership-transfer join later without changing the wire format.
//!
//! See `cambios-libfs::proto` for the wire constants.

#![no_std]
#![no_main]

use cambios_fs_service::owners::{DeletePlan, OwnerTable, Presence, PutPlan};
use cambios_libfs_proto as proto;
use cambios_libsys as sys;

// ============================================================================
// Endpoint constants
// ============================================================================

const FS_ENDPOINT: u32 = proto::FS_ENDPOINT;

// ============================================================================
// Name table (Phase 3 in-memory stub)
// ============================================================================
//
// SCAFFOLDING: fixed-size in-memory name→hash index. Upgrades to a
// persistent, disk-backed index when the real filesystem layer lands;
// wire protocol stays identical.
// Why: lets the shell and nano-style editor address objects by name today
// without blocking on persistent storage.
// Replace when: persistent name index ships (tracked in plan phase
// post-libfs).

const MAX_NAMES: usize = 64;

#[derive(Clone, Copy)]
struct NameEntry {
    used: bool,
    name_len: u8,
    name: [u8; proto::MAX_NAME_LEN],
    hash: [u8; 32],
    size: u32,
    author: [u8; 32],
    owner: [u8; 32],
    content_type: u8,
    has_lineage: bool,
    lineage_parent: [u8; 32],
}

impl NameEntry {
    const EMPTY: Self = Self {
        used: false,
        name_len: 0,
        name: [0; proto::MAX_NAME_LEN],
        hash: [0; 32],
        size: 0,
        author: [0; 32],
        owner: [0; 32],
        content_type: 0,
        has_lineage: false,
        lineage_parent: [0; 32],
    };

    fn as_name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

// Single-threaded user process: access via a zero-cost wrapper to keep
// `unsafe` local to one module.
mod table {
    use super::{NameEntry, MAX_NAMES};

    #[allow(unsafe_code)]
    static mut NAMES: [NameEntry; MAX_NAMES] = [NameEntry::EMPTY; MAX_NAMES];

    /// # Safety
    /// fs-service is single-threaded; all callers are inside the same
    /// service loop and never re-enter. No aliasing possible.
    #[allow(unsafe_code)]
    pub fn entries() -> &'static mut [NameEntry; MAX_NAMES] {
        // SAFETY: single-threaded userspace service. The service loop
        // processes one request at a time, so there is no possible
        // overlapping borrow.
        unsafe { &mut *core::ptr::addr_of_mut!(NAMES) }
    }
}

fn find_by_name(name: &[u8]) -> Option<usize> {
    let entries = table::entries();
    let mut i = 0;
    while i < MAX_NAMES {
        if entries[i].used && entries[i].as_name() == name {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_free() -> Option<usize> {
    let entries = table::entries();
    let mut i = 0;
    while i < MAX_NAMES {
        if !entries[i].used {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether `sender` may change the binding in slot `idx`: only the
/// Principal recorded as the name's owner, which is the sender of the
/// PUT_BY_NAME that bound it, or this service for a seeded name.
fn owns_name(idx: usize, sender: &[u8; 32]) -> bool {
    table::entries()[idx].owner == *sender
}

/// Bind `name` to `hash`, overwriting any existing entry with the same
/// name. The caller has checked that the requester owns that entry.
fn bind_name(
    name: &[u8],
    hash: &[u8; 32],
    size: u32,
    author: &[u8; 32],
    owner: &[u8; 32],
    content_type: u8,
    parent: Option<&[u8; 32]>,
) -> bool {
    let slot = find_by_name(name).or_else(find_free);
    let slot = match slot {
        Some(i) => i,
        None => return false,
    };
    let entries = table::entries();
    let e = &mut entries[slot];
    e.used = true;
    e.name_len = name.len() as u8;
    e.name[..name.len()].copy_from_slice(name);
    e.hash = *hash;
    e.size = size;
    e.author = *author;
    e.owner = *owner;
    e.content_type = content_type;
    if let Some(p) = parent {
        e.has_lineage = true;
        e.lineage_parent = *p;
    } else {
        e.has_lineage = false;
        e.lineage_parent = [0; 32];
    }
    true
}

// ============================================================================
// Who stored each object
// ============================================================================

// Single-threaded user process: same wrapper as `table` above.
mod owned {
    use super::OwnerTable;

    #[allow(unsafe_code)]
    static mut OWNERS: OwnerTable = OwnerTable::new();

    /// The record of who stored each object. Call it once per request and
    /// keep the one reference: fs-service is single-threaded and its
    /// service loop handles one request at a time.
    #[allow(unsafe_code)]
    pub fn table() -> &'static mut OwnerTable {
        // SAFETY: single-threaded userspace service. The service loop
        // processes one request at a time and each handler takes this
        // reference once, so there is no overlapping borrow.
        unsafe { &mut *core::ptr::addr_of_mut!(OWNERS) }
    }
}

/// HARDWARE: `SyscallError::PermissionDenied` as a program sees it (the
/// syscall ABI's error code, `cambios-abi`).
const SYS_PERMISSION_DENIED: i64 = -2;

/// HARDWARE: `SyscallError::EndpointNotFound` as a program sees it: what
/// the ObjectStore syscalls return for a hash the store does not hold.
const SYS_NOT_FOUND: i64 = -4;

/// Ask the kernel's store whether it holds an object at `hash`. Any
/// answer but "here it is" or "not found" is no answer.
fn presence(hash: &[u8; 32]) -> Presence {
    let mut first_byte = [0u8; 1];
    match sys::obj_get(hash, &mut first_byte) {
        n if n >= 0 => Presence::Present,
        SYS_NOT_FOUND => Presence::Absent,
        _ => Presence::Unknown,
    }
}

/// Store `content` at `sender`'s request and return its hash, or the
/// status to answer with. `sender` is recorded as the object's storer
/// only when this call put the object into the store (`owners`): an
/// object some Principal already holds stays theirs, and one that was in
/// the store before this service started is recorded for nobody.
///
/// The hash is computed here, before the put, because the kernel's put is
/// idempotent and its result does not say whether the object was already
/// there.
fn store_for(sender: &[u8; 32], content: &[u8]) -> Result<[u8; 32], u8> {
    let hash = *blake3::hash(content).as_bytes();
    let owners = owned::table();
    match owners.plan_put(&hash, presence(&hash)) {
        PutPlan::Held | PutPlan::Unrecorded => Ok(hash),
        PutPlan::Full => Err(STATUS_FULL),
        PutPlan::Refuse => Err(STATUS_INVALID),
        PutPlan::Store => {
            let mut stored = [0u8; 32];
            if sys::obj_put(content, &mut stored) < 0 {
                return Err(STATUS_FULL);
            }
            if stored != hash {
                // The kernel filed the object under another address than
                // the one this service computed. Record nothing: nobody
                // gains a right over an object the service cannot name.
                return Err(STATUS_INVALID);
            }
            match owners.record(&hash, sender) {
                Ok(()) => Ok(hash),
                Err(_) => Err(STATUS_FULL),
            }
        }
    }
}

// ============================================================================
// Handlers — hash-addressed
// ============================================================================

use proto::{
    CMD_DELETE, CMD_GET, CMD_GET_BY_NAME, CMD_GRANT, CMD_LIST, CMD_LIST_NAMED, CMD_PUT,
    CMD_PUT_BY_NAME, CMD_REMOVE, CMD_RENAME, CMD_STAT, CMD_TRANSFER, MAX_CONTENT_LEN, MAX_NAME_LEN,
    STATUS_ALREADY_EXISTS, STATUS_DENIED, STATUS_FULL, STATUS_INVALID, STATUS_NOT_FOUND,
    STATUS_NOT_IMPLEMENTED, STATUS_OK, STAT_FIXED_LEN, STAT_OFF_ACL_IS_PUBLIC, STAT_OFF_AUTHOR,
    STAT_OFF_CONTENT_TYPE, STAT_OFF_HAS_LINEAGE, STAT_OFF_HASH, STAT_OFF_LINEAGE_PARENT,
    STAT_OFF_NAME, STAT_OFF_NAME_LEN, STAT_OFF_OWNER, STAT_OFF_SIZE,
};

// Deferred: saves are unsigned (`obj_put`, not `obj_put_signed`).
// Why: the ADR-018 cutover binds fs-service to a derived AID — a blake3
// name-tag with no private key — so no signature it produces can verify
// against its own Principal. The retired sign-via-vault path worked only
// while fs-service shared the bootstrap AID, and its guarantee was
// already "the vault agreed to sign", not end-user authorship. The
// kernel still stamps the caller's Principal as author + owner on every
// unsigned put, so ownership enforcement is unchanged.
// Revisit when: ADR-033's real-per-service-keys phase lands
// (`bind_for_spawn` mints real keypairs; kernel verify resolves
// AID → current pubkey) — restore `obj_put_signed` here and at the two
// sites that point at this note (handle_put_by_name, seed_demo_objects).
fn handle_put(payload: &[u8], sender: &[u8; 32], response: &mut [u8]) -> usize {
    if payload.is_empty() {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let hash = match store_for(sender, payload) {
        Ok(hash) => hash,
        Err(status) => {
            response[0] = status;
            return 1;
        }
    };
    response[0] = STATUS_OK;
    response[1..33].copy_from_slice(&hash);
    33
}

fn handle_get(payload: &[u8], response: &mut [u8]) -> usize {
    if payload.len() < 32 {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&payload[..32]);
    let mut content_buf = [0u8; 255];
    let ret = sys::obj_get(&hash, &mut content_buf);
    if ret < 0 {
        response[0] = STATUS_NOT_FOUND;
        return 1;
    }
    let n = ret as usize;
    response[0] = STATUS_OK;
    response[1..1 + n].copy_from_slice(&content_buf[..n]);
    1 + n
}

/// DELETE: only for the Principal recorded as the object's storer. The
/// kernel's own check cannot tell clients apart (it sees this service as
/// the owner of everything stored through it), so the decision is made
/// here, before the syscall.
fn handle_delete(payload: &[u8], sender: &[u8; 32], response: &mut [u8]) -> usize {
    if payload.len() < 32 {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&payload[..32]);
    let owners = owned::table();
    response[0] = match owners.plan_delete(&hash, sender) {
        DeletePlan::Delete => match sys::obj_delete(&hash) {
            0 => {
                owners.forget(&hash);
                STATUS_OK
            }
            SYS_NOT_FOUND => {
                // The object is gone already; so is the reason for the
                // record.
                owners.forget(&hash);
                STATUS_NOT_FOUND
            }
            SYS_PERMISSION_DENIED => STATUS_DENIED,
            _ => STATUS_INVALID,
        },
        DeletePlan::Denied => STATUS_DENIED,
        // No record: nothing is deleted. The answer only says why.
        DeletePlan::Unrecorded => match presence(&hash) {
            Presence::Absent => STATUS_NOT_FOUND,
            Presence::Present | Presence::Unknown => STATUS_DENIED,
        },
    };
    1
}

fn handle_list(response: &mut [u8]) -> usize {
    let max_hashes = (response.len() - 2) / 32;
    let buf_size = max_hashes * 32;
    let mut hash_buf = [0u8; 224];
    let actual_buf_len = core::cmp::min(buf_size, 224);
    let ret = sys::obj_list(&mut hash_buf[..actual_buf_len]);
    if ret < 0 {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let count = ret as usize;
    response[0] = STATUS_OK;
    response[1] = count as u8;
    let hash_bytes = count * 32;
    response[2..2 + hash_bytes].copy_from_slice(&hash_buf[..hash_bytes]);
    2 + hash_bytes
}

// ============================================================================
// Handlers — name-binding (Phase 3 stub)
// ============================================================================

/// Decode a `[name_len:1][name:N]` payload prefix, validating `name_len`.
fn read_name<'a>(payload: &'a [u8], off: usize) -> Option<&'a [u8]> {
    if off >= payload.len() {
        return None;
    }
    let name_len = payload[off] as usize;
    if name_len == 0 || name_len > MAX_NAME_LEN {
        return None;
    }
    if off + 1 + name_len > payload.len() {
        return None;
    }
    Some(&payload[off + 1..off + 1 + name_len])
}

fn handle_get_by_name(payload: &[u8], response: &mut [u8]) -> usize {
    let name = match read_name(payload, 0) {
        Some(n) => n,
        None => {
            response[0] = STATUS_INVALID;
            return 1;
        }
    };
    let idx = match find_by_name(name) {
        Some(i) => i,
        None => {
            response[0] = STATUS_NOT_FOUND;
            return 1;
        }
    };
    let entries = table::entries();
    let e = &entries[idx];
    let hash = e.hash;

    let mut content_buf = [0u8; MAX_CONTENT_LEN];
    let ret = sys::obj_get(&hash, &mut content_buf);
    if ret < 0 {
        response[0] = STATUS_NOT_FOUND;
        return 1;
    }
    let n = ret as usize;
    // Response: [STATUS_OK][size:4 LE][hash:32][content:N]
    response[0] = STATUS_OK;
    response[1..5].copy_from_slice(&(n as u32).to_le_bytes());
    response[5..37].copy_from_slice(&hash);
    response[37..37 + n].copy_from_slice(&content_buf[..n]);
    37 + n
}

fn handle_put_by_name(
    payload: &[u8],
    sender: &[u8; 32],
    response: &mut [u8],
) -> usize {
    // Request payload (after CMD byte): [name_len:1][has_parent:1][parent:32]
    //                                    [content_type:1][content_len:4]
    //                                    [name:N][content:M]
    if payload.len() < 1 + 1 + 32 + 1 + 4 {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let name_len = payload[0] as usize;
    if name_len == 0 || name_len > MAX_NAME_LEN {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let has_parent = payload[1] != 0;
    let mut parent_hash = [0u8; 32];
    parent_hash.copy_from_slice(&payload[2..34]);
    let content_type = payload[34];
    let content_len = u32::from_le_bytes([payload[35], payload[36], payload[37], payload[38]])
        as usize;
    if content_len > MAX_CONTENT_LEN {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let name_off = 39;
    if payload.len() < name_off + name_len + content_len {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let name = &payload[name_off..name_off + name_len];
    let content = &payload[name_off + name_len..name_off + name_len + content_len];

    // Decide before anything is stored: a name another Principal bound
    // is not re-pointed, and a new name needs a free slot.
    match find_by_name(name) {
        Some(idx) if !owns_name(idx, sender) => {
            response[0] = STATUS_DENIED;
            return 1;
        }
        Some(_) => {}
        None => {
            if find_free().is_none() {
                response[0] = STATUS_FULL;
                return 1;
            }
        }
    }

    // Unsigned put — see the unsigned-saves note on handle_put.
    // bind_name is layered on top for the name index.
    let hash = match store_for(sender, content) {
        Ok(hash) => hash,
        Err(status) => {
            response[0] = status;
            return 1;
        }
    };

    // Bind the name. v1 stub: author = owner = sender_principal.
    let parent_opt = if has_parent { Some(&parent_hash) } else { None };
    if !bind_name(
        name,
        &hash,
        content_len as u32,
        sender,
        sender,
        content_type,
        parent_opt,
    ) {
        response[0] = STATUS_FULL;
        return 1;
    }

    response[0] = STATUS_OK;
    response[1..33].copy_from_slice(&hash);
    33
}

fn handle_stat(payload: &[u8], response: &mut [u8]) -> usize {
    let name = match read_name(payload, 0) {
        Some(n) => n,
        None => {
            response[0] = STATUS_INVALID;
            return 1;
        }
    };
    let idx = match find_by_name(name) {
        Some(i) => i,
        None => {
            response[0] = STATUS_NOT_FOUND;
            return 1;
        }
    };
    let entries = table::entries();
    let e = &entries[idx];

    response[0] = STATUS_OK;
    response[STAT_OFF_HASH..STAT_OFF_HASH + 32].copy_from_slice(&e.hash);
    response[STAT_OFF_AUTHOR..STAT_OFF_AUTHOR + 32].copy_from_slice(&e.author);
    response[STAT_OFF_OWNER..STAT_OFF_OWNER + 32].copy_from_slice(&e.owner);
    response[STAT_OFF_SIZE..STAT_OFF_SIZE + 4].copy_from_slice(&e.size.to_le_bytes());
    response[STAT_OFF_CONTENT_TYPE] = e.content_type;
    response[STAT_OFF_HAS_LINEAGE] = if e.has_lineage { 1 } else { 0 };
    response[STAT_OFF_LINEAGE_PARENT..STAT_OFF_LINEAGE_PARENT + 32]
        .copy_from_slice(&e.lineage_parent);
    // v1: every binding is treated as public. Real ACL comes later.
    response[STAT_OFF_ACL_IS_PUBLIC] = 1;
    response[STAT_OFF_NAME_LEN] = e.name_len;
    let nl = e.name_len as usize;
    response[STAT_OFF_NAME..STAT_OFF_NAME + nl].copy_from_slice(e.as_name());
    STAT_FIXED_LEN + nl
}

fn handle_list_named(payload: &[u8], response: &mut [u8]) -> usize {
    // Request payload (after CMD byte): [cursor:4 LE][prefix_len:1][prefix:N]
    if payload.len() < 5 {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let cursor = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let prefix_len = payload[4] as usize;
    if prefix_len > MAX_NAME_LEN || payload.len() < 5 + prefix_len {
        response[0] = STATUS_INVALID;
        return 1;
    }
    let prefix = &payload[5..5 + prefix_len];

    // Iterate from `cursor` to end. Emit at most K entries (fit-driven).
    // Response: [STATUS_OK][count:1][next_cursor:4 LE][entry][entry]...
    //   entry = [name_len:1][name:N]
    response[0] = STATUS_OK;
    let mut count: u8 = 0;
    let mut off: usize = 6; // reserve byte 1 (count), bytes 2..6 (next_cursor)
    let entries = table::entries();
    let mut i = cursor;
    while i < MAX_NAMES {
        if entries[i].used {
            let e = &entries[i];
            let n = e.as_name();
            if prefix.is_empty() || (n.len() >= prefix.len() && &n[..prefix.len()] == prefix) {
                // Fit check: 1 byte for name_len + n.len() content.
                let need = 1 + n.len();
                if off + need > response.len() {
                    break;
                }
                response[off] = n.len() as u8;
                response[off + 1..off + 1 + n.len()].copy_from_slice(n);
                off += need;
                count += 1;
            }
        }
        i += 1;
    }
    // If we stopped mid-way because of space, next_cursor = i. Else 0 (done).
    let next_cursor = if i < MAX_NAMES { i as u32 } else { 0 };
    response[1] = count;
    response[2..6].copy_from_slice(&next_cursor.to_le_bytes());
    off
}

/// REMOVE unbinds a name; the object stays in the store. Only for the
/// name's owner.
fn handle_remove(payload: &[u8], sender: &[u8; 32], response: &mut [u8]) -> usize {
    let name = match read_name(payload, 0) {
        Some(n) => n,
        None => {
            response[0] = STATUS_INVALID;
            return 1;
        }
    };
    match find_by_name(name) {
        Some(idx) if !owns_name(idx, sender) => {
            response[0] = STATUS_DENIED;
        }
        Some(idx) => {
            table::entries()[idx].used = false;
            response[0] = STATUS_OK;
        }
        None => {
            response[0] = STATUS_NOT_FOUND;
        }
    }
    1
}

/// RENAME, only for the name's owner.
fn handle_rename(payload: &[u8], sender: &[u8; 32], response: &mut [u8]) -> usize {
    // Request: [old_len:1][old:N][new_len:1][new:M]
    let old = match read_name(payload, 0) {
        Some(n) => n,
        None => {
            response[0] = STATUS_INVALID;
            return 1;
        }
    };
    let old_end = 1 + old.len();
    let new_name = match read_name(payload, old_end) {
        Some(n) => n,
        None => {
            response[0] = STATUS_INVALID;
            return 1;
        }
    };
    if find_by_name(new_name).is_some() {
        response[0] = STATUS_ALREADY_EXISTS;
        return 1;
    }
    match find_by_name(old) {
        Some(idx) if !owns_name(idx, sender) => {
            response[0] = STATUS_DENIED;
        }
        Some(idx) => {
            let entries = table::entries();
            let e = &mut entries[idx];
            e.name_len = new_name.len() as u8;
            // Zero the old name to avoid stale trailing bytes.
            for b in e.name.iter_mut() {
                *b = 0;
            }
            e.name[..new_name.len()].copy_from_slice(new_name);
            response[0] = STATUS_OK;
        }
        None => {
            response[0] = STATUS_NOT_FOUND;
        }
    }
    1
}

fn handle_grant(_payload: &[u8], response: &mut [u8]) -> usize {
    // v1 stub: validate the request shape and reject.
    response[0] = STATUS_NOT_IMPLEMENTED;
    1
}

fn handle_transfer(_payload: &[u8], response: &mut [u8]) -> usize {
    response[0] = STATUS_NOT_IMPLEMENTED;
    1
}

// ============================================================================
// Boot-time seed (demo objects)
// ============================================================================

/// Seed the name table with a handful of demo objects so the shell's
/// `ls` / `cat` / `stat` commands have something to render even before a
/// client has saved anything. Saves are unsigned — see the
/// unsigned-saves note on handle_put. (Before that change, seeding
/// silently no-oped on every default boot: the vault's PIN gate is
/// still closed when fs-service starts, so the sign step always failed
/// with TokenAbsent. The demo objects actually exist now.)
fn seed_demo_objects() {
    // Author/owner in the name index = this service's own bound
    // Principal, read back via get_principal so the data stays
    // self-consistent when the ADR-018 cutover rebinds fs-service to
    // its derived AID.
    let mut author = [0u8; 32];
    let _ = sys::get_principal(&mut author);

    let demo = [
        ("readme.txt", proto::CT_PLAIN_TEXT, &b"Welcome to CambiOS. Run `help` for a list of commands.\n"[..]),
        ("motd",       proto::CT_PLAIN_TEXT, &b"Today is a good day to build a microkernel.\n"[..]),
        ("version",    proto::CT_PLAIN_TEXT, &b"CambiOS v1 UX layer (Phase 3).\n"[..]),
    ];

    for (name, ct, content) in demo {
        if content.len() > proto::MAX_CONTENT_LEN {
            continue;
        }
        // Stored for the service's own Principal: no client is the
        // storer of a seeded object, so no client may delete one.
        let hash = match store_for(&author, content) {
            Ok(hash) => hash,
            Err(_) => {
                sys::print(b"[FS] seed: obj_put failed\n");
                return;
            }
        };
        bind_name(
            name.as_bytes(),
            &hash,
            content.len() as u32,
            &author,
            &author,
            ct,
            None,
        );
    }
    sys::print(b"[FS] seeded demo objects\n");
}

// ============================================================================
// Entry point — _start + panic handler emitted by `service_main!`
// (ADR-037 L0, no-endpoint form: principal query + demo seeding sit
// between registration and `ready()`, so `run` owns the ordering).
// ============================================================================

cambios_libsys_rt::service_main! {
    name: "FS",
    main: run,
}

fn run() -> ! {
    let _pid = sys::get_pid();

    sys::register_endpoint(FS_ENDPOINT);
    sys::print(b"[FS] ready on endpoint 16\n");

    // Seed the demo objects. Unsigned saves (see the note on
    // handle_put) removed the vault dependency, so this no longer
    // needs to wait for fde-mount's PIN unlock and succeeds on every
    // boot.
    seed_demo_objects();

    cambios_libsys_rt::ready();

    let mut recv_buf = [0u8; 256];
    let mut resp_buf = [0u8; 256];

    loop {
        let msg = match sys::recv_verified(FS_ENDPOINT, &mut recv_buf) {
            Some(msg) => msg,
            None => {
                sys::yield_now();
                continue;
            }
        };

        let (cmd, cmd_data) = match msg.command() {
            Some(pair) => pair,
            None => continue,
        };
        let sender = msg.sender().as_bytes();

        let resp_len = match cmd {
            CMD_PUT => handle_put(cmd_data, sender, &mut resp_buf),
            CMD_GET => handle_get(cmd_data, &mut resp_buf),
            CMD_DELETE => handle_delete(cmd_data, sender, &mut resp_buf),
            CMD_LIST => handle_list(&mut resp_buf),
            CMD_GET_BY_NAME => handle_get_by_name(cmd_data, &mut resp_buf),
            CMD_PUT_BY_NAME => handle_put_by_name(cmd_data, sender, &mut resp_buf),
            CMD_STAT => handle_stat(cmd_data, &mut resp_buf),
            CMD_LIST_NAMED => handle_list_named(cmd_data, &mut resp_buf),
            CMD_REMOVE => handle_remove(cmd_data, sender, &mut resp_buf),
            CMD_RENAME => handle_rename(cmd_data, sender, &mut resp_buf),
            CMD_GRANT => handle_grant(cmd_data, &mut resp_buf),
            CMD_TRANSFER => handle_transfer(cmd_data, &mut resp_buf),
            _ => {
                resp_buf[0] = STATUS_INVALID;
                1
            }
        };

        sys::write(msg.from_endpoint(), &resp_buf[..resp_len]);
    }
}
