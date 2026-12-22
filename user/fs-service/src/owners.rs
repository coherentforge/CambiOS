// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! Who stored each object: the record the service checks before it asks
//! the kernel to delete one.
//!
//! The service calls the ObjectStore syscalls as itself, so the kernel
//! records the service as the owner of every object stored through it,
//! and the kernel's ownership check on delete compares the service with
//! itself. Telling one client from another is the service's job (ADR-003
//! § FS Service, step 3). This table maps a content hash to the Principal
//! whose request first stored the object, and the service passes a DELETE
//! to the kernel only for that Principal.
//!
//! Three rules, each a decision this module makes and the host tests hold:
//!
//! - **The first storer owns.** The store is content-addressed and its put
//!   is idempotent, so a second client storing the same bytes gets the
//!   same hash back and no right to delete.
//! - **A record is made only for an object this service put into the
//!   store.** An object that is already in the store with no record was
//!   stored before this service started (the store can outlive it; this
//!   table does not), and who stored it is not known. Storing its bytes
//!   again records nobody. Without this rule any client could read such an
//!   object, store the same bytes, and be recorded as its owner.
//! - **No record, no delete.** A hash with no record is refused. So is
//!   any request made when the service cannot tell whether the object
//!   exists.
//! - **A record does not outlive its object.** The kernel can replace the
//!   store under a running service (it swaps the RAM store for the disk
//!   store when the volume is unlocked, and the RAM store's objects are
//!   not carried over). So every store request asks the store first, and
//!   a record whose object is gone is dropped: the next storer of those
//!   bytes is a first storer.
//!
//! Pure bookkeeping: no syscalls. The caller supplies what the store says
//! ([`Presence`]) and carries out the plan it is given.

/// A content hash: the address of an object in the store.
pub type Hash = [u8; 32];

/// A Principal's 32 bytes, as the kernel stamps them on a message
/// (ADR-025).
pub type Aid = [u8; 32];

/// SCAFFOLDING: how many objects the service can hold a storing client
/// for at once.
/// Why: the kernel's disk store holds at most this many objects
/// (`MAX_OBJECTS_ON_DISK` in the kernel's `src/fs/disk.rs`), and a
/// record is made only for an object in the store, so the table fills
/// no sooner than the store does. (Records left from a store the kernel
/// has replaced can take slots until their bytes are stored again; a
/// full table refuses the put.) 65 bytes a slot, about 260 KiB of
/// zero-initialised memory, never on a stack.
/// Replace when: the persistent name index ships (the storing client is
/// then recorded on disk beside the object and survives a restart), or
/// the kernel store's object capacity is raised.
pub const MAX_RECORDS: usize = 4096;

/// One slot of the table.
#[derive(Clone, Copy)]
enum Slot {
    Free,
    Held { hash: Hash, owner: Aid },
}

/// What the kernel's store said when asked for an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// The store has no object at this hash.
    Absent,
    /// The store has it.
    Present,
    /// The store gave no answer either way.
    Unknown,
}

/// What to do with a request to store an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutPlan {
    /// The object is in the store and has a record: its first storer
    /// keeps it. Nothing to store, nothing to record.
    Held,
    /// The object is in the store with no record. Nothing to store, and
    /// nobody is recorded.
    Unrecorded,
    /// The object is not in the store and there is room for its record:
    /// store it, then [`OwnerTable::record`] it for the requester. (A
    /// record left from an object that has since gone was dropped to
    /// reach this plan.)
    Store,
    /// The object is not in the store and the table is full: refuse, so
    /// that no object is stored without a record.
    Full,
    /// The store did not say whether the object exists: refuse.
    Refuse,
}

/// What to do with a request to delete an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeletePlan {
    /// The requester is the recorded storer: ask the kernel to delete,
    /// then [`OwnerTable::forget`] the record.
    Delete,
    /// Another Principal is the recorded storer: refuse.
    Denied,
    /// No record: refuse. (The caller may report "not found" instead when
    /// the store has no such object; it deletes nothing either way.)
    Unrecorded,
}

/// [`OwnerTable::record`] found no free slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableFull;

/// The table: at most one record per hash.
pub struct OwnerTable {
    slots: [Slot; MAX_RECORDS],
}

impl OwnerTable {
    /// An empty table. `const`, so a static is built in place by the
    /// compiler; do not build one in a stack local (about 260 KiB).
    pub const fn new() -> Self {
        Self { slots: [Slot::Free; MAX_RECORDS] }
    }

    fn index_of(&self, hash: &Hash) -> Option<usize> {
        let mut i = 0;
        while i < MAX_RECORDS {
            match &self.slots[i] {
                Slot::Held { hash: held, .. } if held == hash => return Some(i),
                Slot::Held { .. } | Slot::Free => {}
            }
            i += 1;
        }
        None
    }

    fn free_index(&self) -> Option<usize> {
        let mut i = 0;
        while i < MAX_RECORDS {
            match &self.slots[i] {
                Slot::Free => return Some(i),
                Slot::Held { .. } => {}
            }
            i += 1;
        }
        None
    }

    /// The recorded storer of `hash`, if there is a record.
    pub fn owner_of(&self, hash: &Hash) -> Option<&Aid> {
        let i = self.index_of(hash)?;
        match &self.slots[i] {
            Slot::Held { owner, .. } => Some(owner),
            Slot::Free => None,
        }
    }

    /// Decide a store request for the object at `hash`, given what the
    /// kernel's store just said about it. Drops the record of an object
    /// the store no longer has.
    pub fn plan_put(&mut self, hash: &Hash, presence: Presence) -> PutPlan {
        match (self.index_of(hash), presence) {
            (_, Presence::Unknown) => PutPlan::Refuse,
            (Some(_), Presence::Present) => PutPlan::Held,
            (None, Presence::Present) => PutPlan::Unrecorded,
            (Some(stale), Presence::Absent) => {
                self.slots[stale] = Slot::Free;
                PutPlan::Store
            }
            (None, Presence::Absent) => match self.free_index() {
                Some(_) => PutPlan::Store,
                None => PutPlan::Full,
            },
        }
    }

    /// Record `owner` as the storer of `hash`. Call it only to carry out
    /// [`PutPlan::Store`], after the store accepted the object. An
    /// existing record is kept as it is: the first storer owns.
    pub fn record(&mut self, hash: &Hash, owner: &Aid) -> Result<(), TableFull> {
        if self.index_of(hash).is_some() {
            return Ok(());
        }
        let i = self.free_index().ok_or(TableFull)?;
        self.slots[i] = Slot::Held { hash: *hash, owner: *owner };
        Ok(())
    }

    /// Decide a delete request from `requester` for the object at `hash`.
    pub fn plan_delete(&self, hash: &Hash, requester: &Aid) -> DeletePlan {
        match self.owner_of(hash) {
            Some(owner) if owner == requester => DeletePlan::Delete,
            Some(_) => DeletePlan::Denied,
            None => DeletePlan::Unrecorded,
        }
    }

    /// Drop the record for `hash`, once the object is gone from the store.
    pub fn forget(&mut self, hash: &Hash) {
        if let Some(i) = self.index_of(hash) {
            self.slots[i] = Slot::Free;
        }
    }
}

impl Default for OwnerTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: Aid = [0xA1; 32];
    const BOB: Aid = [0xB0; 32];
    const X: Hash = [0x11; 32];
    const Y: Hash = [0x22; 32];

    fn table() -> Box<OwnerTable> {
        Box::new(OwnerTable::new())
    }

    fn hash_n(n: usize) -> Hash {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&(n as u64).to_le_bytes());
        h[31] = 0xFF;
        h
    }

    #[test]
    fn a_new_object_is_stored_and_its_storer_may_delete_it() {
        let mut t = table();
        assert_eq!(t.plan_put(&X, Presence::Absent), PutPlan::Store);
        t.record(&X, &ALICE).unwrap();
        assert_eq!(t.owner_of(&X), Some(&ALICE));
        assert_eq!(t.plan_delete(&X, &ALICE), DeletePlan::Delete);
    }

    #[test]
    fn another_principal_may_not_delete_it() {
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        assert_eq!(t.plan_delete(&X, &BOB), DeletePlan::Denied);
    }

    #[test]
    fn storing_the_same_bytes_again_changes_no_owner() {
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        // The second storer is told the object is held, and a stray
        // record call changes nothing.
        assert_eq!(t.plan_put(&X, Presence::Present), PutPlan::Held);
        t.record(&X, &BOB).unwrap();
        assert_eq!(t.owner_of(&X), Some(&ALICE));
        assert_eq!(t.plan_delete(&X, &BOB), DeletePlan::Denied);
        assert_eq!(t.plan_delete(&X, &ALICE), DeletePlan::Delete);
    }

    #[test]
    fn an_object_already_in_the_store_is_claimed_by_nobody() {
        // Stored before this service started: present, no record. A
        // client that stores the same bytes must not become its owner.
        let mut t = table();
        assert_eq!(t.plan_put(&X, Presence::Present), PutPlan::Unrecorded);
        assert_eq!(t.owner_of(&X), None);
        assert_eq!(t.plan_delete(&X, &BOB), DeletePlan::Unrecorded);
    }

    #[test]
    fn no_answer_from_the_store_refuses_the_put() {
        let mut t = table();
        assert_eq!(t.plan_put(&X, Presence::Unknown), PutPlan::Refuse);
        // Also for a recorded object, and the record stays.
        t.record(&Y, &ALICE).unwrap();
        assert_eq!(t.plan_put(&Y, Presence::Unknown), PutPlan::Refuse);
        assert_eq!(t.owner_of(&Y), Some(&ALICE));
    }

    #[test]
    fn a_record_whose_object_is_gone_is_dropped_for_the_next_storer() {
        // The kernel replaced the store: Alice's object is no longer in
        // it. Bob stores the same bytes and is their first storer.
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        assert_eq!(t.plan_put(&X, Presence::Absent), PutPlan::Store);
        assert_eq!(t.owner_of(&X), None);
        t.record(&X, &BOB).unwrap();
        assert_eq!(t.plan_delete(&X, &BOB), DeletePlan::Delete);
        assert_eq!(t.plan_delete(&X, &ALICE), DeletePlan::Denied);
    }

    #[test]
    fn a_stale_record_makes_room_in_a_full_table() {
        let mut t = table();
        for n in 0..MAX_RECORDS {
            t.record(&hash_n(n), &ALICE).unwrap();
        }
        assert_eq!(t.plan_put(&X, Presence::Absent), PutPlan::Full);
        assert_eq!(t.plan_put(&hash_n(3), Presence::Absent), PutPlan::Store);
        t.record(&hash_n(3), &BOB).unwrap();
        assert_eq!(t.owner_of(&hash_n(3)), Some(&BOB));
    }

    #[test]
    fn a_hash_with_no_record_is_not_deletable() {
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        assert_eq!(t.plan_delete(&Y, &ALICE), DeletePlan::Unrecorded);
    }

    #[test]
    fn forgetting_frees_the_hash_for_its_next_storer() {
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        t.forget(&X);
        assert_eq!(t.owner_of(&X), None);
        assert_eq!(t.plan_delete(&X, &ALICE), DeletePlan::Unrecorded);
        assert_eq!(t.plan_put(&X, Presence::Absent), PutPlan::Store);
        t.record(&X, &BOB).unwrap();
        assert_eq!(t.plan_delete(&X, &BOB), DeletePlan::Delete);
        assert_eq!(t.plan_delete(&X, &ALICE), DeletePlan::Denied);
    }

    #[test]
    fn forgetting_an_unrecorded_hash_does_nothing() {
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        t.forget(&Y);
        assert_eq!(t.owner_of(&X), Some(&ALICE));
    }

    #[test]
    fn a_full_table_refuses_a_new_object_and_still_answers_for_held_ones() {
        let mut t = table();
        for n in 0..MAX_RECORDS {
            assert_eq!(t.plan_put(&hash_n(n), Presence::Absent), PutPlan::Store);
            t.record(&hash_n(n), &ALICE).unwrap();
        }
        assert_eq!(t.plan_put(&X, Presence::Absent), PutPlan::Full);
        assert_eq!(t.record(&X, &BOB), Err(TableFull));
        assert_eq!(t.owner_of(&X), None);
        // Held and unrecorded objects need no slot.
        assert_eq!(t.plan_put(&hash_n(7), Presence::Present), PutPlan::Held);
        assert_eq!(t.plan_put(&X, Presence::Present), PutPlan::Unrecorded);
        // One delete makes room for one record.
        t.forget(&hash_n(7));
        assert_eq!(t.plan_put(&X, Presence::Absent), PutPlan::Store);
        t.record(&X, &BOB).unwrap();
        assert_eq!(t.plan_put(&Y, Presence::Absent), PutPlan::Full);
    }

    #[test]
    fn records_are_kept_apart_by_hash() {
        let mut t = table();
        t.record(&X, &ALICE).unwrap();
        t.record(&Y, &BOB).unwrap();
        assert_eq!(t.plan_delete(&X, &ALICE), DeletePlan::Delete);
        assert_eq!(t.plan_delete(&X, &BOB), DeletePlan::Denied);
        assert_eq!(t.plan_delete(&Y, &BOB), DeletePlan::Delete);
        assert_eq!(t.plan_delete(&Y, &ALICE), DeletePlan::Denied);
    }
}
