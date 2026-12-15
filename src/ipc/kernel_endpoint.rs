// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! The endpoints with the kernel at one end.
//!
//! ADR-002 § Mandatory Enforcement: four endpoints are not user-to-user.
//! On two the kernel is the only legitimate sender (policy queries, block
//! commands); on two it is the only consumer (policy decisions, block
//! replies). A user send to any of them is decided by its own gate and
//! never by the capability table: every send decision the table makes
//! (`CapabilityManager::verify_send`) starts by refusing all four, and
//! `handle_write` routes the two kernel-consumed ones to their
//! owner-only paths before the table is asked.
//!
//! Pure: classification is a function of the endpoint id and the four
//! ids in [`KernelEndpointIds`]. `verification/capability-proofs`
//! includes this file as it is and supplies ids inside its smaller
//! endpoint space.

/// The four endpoint ids with the kernel at one end. The kernel's values
/// are `crate::ipc::KERNEL_ENDPOINT_IDS`, taken from the modules that own
/// each number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelEndpointIds {
    /// Policy queries (ADR-006): kernel to the policy service.
    pub policy_query: u32,
    /// Policy decisions: the policy service to the kernel.
    pub policy_reply: u32,
    /// Block-driver commands (`cambios-blk-proto`): kernel to the driver.
    pub block_command: u32,
    /// Block-driver replies: the driver to the kernel.
    pub block_reply: u32,
}

impl KernelEndpointIds {
    /// Whether the four ids are distinct, none is 0 (the "no endpoint"
    /// value of a message's `from`) and all are below `max_endpoints`.
    /// Asserted at compile time where the ids are defined.
    pub const fn well_formed(&self, max_endpoints: usize) -> bool {
        let ids = [self.policy_query, self.policy_reply, self.block_command, self.block_reply];
        let mut i = 0;
        while i < ids.len() {
            if ids[i] == 0 || ids[i] as usize >= max_endpoints {
                return false;
            }
            let mut j = i + 1;
            while j < ids.len() {
                if ids[i] == ids[j] {
                    return false;
                }
                j += 1;
            }
            i += 1;
        }
        true
    }
}

/// The endpoints with the kernel at one end, and what a user write to
/// each meets. This is the whole list. A new endpoint with the kernel at
/// one end is a new variant here, and the exhaustive match in
/// `handle_write` will not compile until it is given a gate or a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelEndpoint {
    /// User to user: the ordinary capability pipeline.
    Ordinary,
    /// Policy queries (ADR-006). Kernel-origin: the kernel is the only
    /// legitimate sender, so a user write is refused.
    PolicyQuery,
    /// Block-driver commands (`cambios-blk-proto`). Kernel-origin.
    BlockCommand,
    /// Policy decisions. Kernel-consumed: admitted only from the process
    /// spawn identified as the policy service.
    PolicyReply,
    /// Block-driver replies. Kernel-consumed: admitted only from a process
    /// bound to the endpoint's manifest reservation owner (ADR-018).
    BlockReply,
}

impl KernelEndpoint {
    /// Classify `endpoint_id` against the kernel's ids.
    pub fn of(endpoint_id: u32) -> Self {
        Self::classify(endpoint_id, &crate::ipc::KERNEL_ENDPOINT_IDS)
    }

    /// Classify `endpoint_id` against `ids`. With well-formed ids each of
    /// the four maps to its own variant and every other id is `Ordinary`.
    pub const fn classify(endpoint_id: u32, ids: &KernelEndpointIds) -> Self {
        if endpoint_id == ids.policy_query {
            Self::PolicyQuery
        } else if endpoint_id == ids.block_command {
            Self::BlockCommand
        } else if endpoint_id == ids.policy_reply {
            Self::PolicyReply
        } else if endpoint_id == ids.block_reply {
            Self::BlockReply
        } else {
            Self::Ordinary
        }
    }

    /// The kernel sends here and a user process receives. The kernel's
    /// sends go to `SHARDED_IPC`, so the receive paths consult it too.
    pub fn is_kernel_origin(self) -> bool {
        matches!(self, Self::PolicyQuery | Self::BlockCommand)
    }

    /// Neither end is the kernel: the only kind of endpoint a capability
    /// grant or a reply right admits a send to.
    pub fn is_ordinary(self) -> bool {
        matches!(self, Self::Ordinary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{KERNEL_ENDPOINT_IDS, MAX_ENDPOINTS};

    #[test]
    fn kernel_endpoint_table_is_exactly_the_four() {
        // ADR-002 § Mandatory Enforcement names four endpoints with the
        // kernel at one end. Every other endpoint id is ordinary.
        use KernelEndpoint::*;
        let mut origin = [0u32; 2];
        let mut consumed = [0u32; 2];
        let (mut no, mut nc) = (0usize, 0usize);
        for ep in 0..MAX_ENDPOINTS as u32 {
            match KernelEndpoint::of(ep) {
                Ordinary => assert!(KernelEndpoint::of(ep).is_ordinary()),
                PolicyQuery | BlockCommand => {
                    assert!(no < origin.len(), "more than two kernel-origin endpoints");
                    origin[no] = ep;
                    no += 1;
                }
                PolicyReply | BlockReply => {
                    assert!(nc < consumed.len(), "more than two kernel-consumed endpoints");
                    consumed[nc] = ep;
                    nc += 1;
                }
            }
        }
        assert_eq!((no, nc), (2, 2));
        assert_eq!(origin, [crate::policy::POLICY_QUERY_ENDPOINT, cambios_blk_proto::BLK_KERNEL_CMD_ENDPOINT]);
        assert_eq!(consumed, [crate::policy::POLICY_RESP_ENDPOINT, cambios_blk_proto::BLK_KERNEL_RESP_ENDPOINT]);
        assert!(KernelEndpoint::of(crate::policy::POLICY_QUERY_ENDPOINT).is_kernel_origin());
        assert!(KernelEndpoint::of(cambios_blk_proto::BLK_KERNEL_CMD_ENDPOINT).is_kernel_origin());
        assert!(!KernelEndpoint::of(crate::policy::POLICY_RESP_ENDPOINT).is_kernel_origin());
        assert!(!KernelEndpoint::of(cambios_blk_proto::BLK_KERNEL_RESP_ENDPOINT).is_kernel_origin());
        for ep in origin.iter().chain(consumed.iter()) {
            assert!(!KernelEndpoint::of(*ep).is_ordinary());
        }
        // Endpoint 0 and an id past the table are ordinary to this
        // classification; other checks refuse them.
        assert!(KernelEndpoint::of(0).is_ordinary());
        assert!(KernelEndpoint::of(MAX_ENDPOINTS as u32).is_ordinary());
    }

    #[test]
    fn kernel_endpoint_ids_are_well_formed() {
        assert!(KERNEL_ENDPOINT_IDS.well_formed(MAX_ENDPOINTS));
        // What the compile-time assertion would catch.
        let mut clash = KERNEL_ENDPOINT_IDS;
        clash.block_reply = clash.policy_reply;
        assert!(!clash.well_formed(MAX_ENDPOINTS));
        let mut zero = KERNEL_ENDPOINT_IDS;
        zero.policy_query = 0;
        assert!(!zero.well_formed(MAX_ENDPOINTS));
        let mut beyond = KERNEL_ENDPOINT_IDS;
        beyond.block_command = MAX_ENDPOINTS as u32;
        assert!(!beyond.well_formed(MAX_ENDPOINTS));
    }
}
