//! Bounded, side-effect-free parser targets for fuzzing. No endpoint, OS key store or network
//! is accessed; enable the `fuzzing` feature only in a test/fuzz build.
use crate::{
    Announcement, Fetch, FinalityCertificate, FinalizationRequest, GroupConfig, HeadRequest,
    HeadResponse, InventoryPlan, InventoryWork, JoinRequest, Outbound, Publication, ReplicaChunk,
    SetupApproval, SetupRequest, StoreAnchor,
};
/// Exercise independent untrusted wire parsers and their collection/allocation guards.
/// Inputs are capped here as well as in each parser to keep a fuzz iteration bounded.
pub fn decode(input: &[u8]) {
    if input.len() > 64 * 1024 {
        return;
    }
    let _ = Fetch::from_bytes(input);
    let _ = Outbound::from_bytes(input);
    let _ = Announcement::from_bytes(input);
    let _ = ReplicaChunk::from_bytes(input);
    let _ = Publication::from_bytes(input);
    let _ = FinalityCertificate::from_bytes(input);
    let _ = HeadRequest::from_bytes(input);
    let _ = HeadResponse::from_bytes(input);
    let _ = SetupApproval::from_bytes(input);
    let _ = InventoryWork::from_private_bytes(input);
    let _ = crate::PrivateEnrollment::from_private_bytes(input);
    let _ = InventoryPlan::from_private_bytes(input);
    let _ = JoinRequest::from_private_bytes(input);
    let _ = SetupRequest::from_private_bytes(input);
    let _ = FinalizationRequest::from_private_bytes(input);
    let _ = GroupConfig::from_secret_bytes(input);
    let _ = StoreAnchor::from_secret_bytes(input);
    let _ = crate::MembershipRequest::from_private_bytes(input);
    crate::authority::fuzz_approvals_decode(input);
    crate::inventory::fuzz_decode(input);
    crate::governance::fuzz_decode(input);
    crate::bootstrap::fuzz_decode(input);
    crate::authority::rotation::fuzz_decode(input);
    crate::content::fuzz_decode(input);
    crate::client::fuzz_history_decode(input);
    crate::client::fuzz_roster_decode(input);
    crate::client::fuzz_evidence_decode(input);
    let _ = crate::PagedOwnerHandoff::from_private_bytes(input);
    let _ = crate::CompactProposal::from_private_bytes(input);
    let _ = crate::DirectoryPlan::from_private_bytes(input);
    let _ = crate::ContentCohort::from_private_bytes(input);
    crate::archive::fuzz_decode(input);
}
/// Execute bounded adversarial schedules against real synthetic endpoints, checking erasure,
/// immutable retries, authenticated plaintext, crash/restart and monotonic membership state.
/// Each input gets a fresh isolated test world; no real identity, OS key store or network is used.
pub fn stateful(input: &[u8]) {
    crate::authority::fuzz_approvals_stateful(input);
    crate::archive::fuzz_stateful(input);
    crate::content::fuzz_stateful(input);
    crate::client::fuzz_stateful(input)
}
/// Generate a disposable, publicly known test fixture for isolated fuzz worlds. It contains
/// synthetic private keys and must never be used as a real group/device or backup.
pub fn synthetic_stateful_fixture() -> Vec<u8> {
    crate::client::export_fuzz_seed()
}
