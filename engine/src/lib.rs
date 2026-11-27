//! Experimental Coppice/4 group messaging with opaque, ready-to-deliver records.
//!
//! This crate uses a candidate wire format, not a standardized Coppice encoding.
//! See the repository README for the integration contract and security boundaries.
#![deny(missing_docs)]
#[cfg(feature = "os-keyring")]
pub use storage::DesktopKeyStore;
mod archive;
#[cfg(feature = "sqlite")]
pub use archive::SqliteArchiveObjects;
pub use archive::{
    ArchiveCheckpointProgress, ArchiveCollectionPhase, ArchiveCollectionProgress,
    ArchiveCompactionProgress, ArchiveObject, ArchiveObjectCollection, ArchiveObjectCompaction,
    ArchiveObjects, ArchiveReadId, ArchiveReadProgress, ArchiveStorageStats, ArchiveSweepProgress,
    ArchiveTransfer, ArchiveVault, HistoryExportProgress, MemoryArchiveObjects,
};
mod authority;
pub use authority::{
    Approval, ApprovalIntent, ApprovalPolicy, AuthorityServer, AuthorityTransport, CompactProposal,
    DurableAuthority, MembershipIntent, MembershipService, OwnerCandidate, OwnerChange,
    OwnerEndorsement, OwnerHandoff, OwnerTransition, OwnerUpdatePage, PagedOwnerHandoff,
    ReceivingPurpose, ReceivingScope, RemoteMembership, StoredApprovals,
};
mod bootstrap;
pub use bootstrap::{BootstrapApproval, BootstrapInvite, BootstrapRequest};
mod client;
pub use client::{DirectoryPlan, DirectoryProgress};
mod codec;
mod concealed;
mod content;
pub use concealed::{ConcealedChannel, ConcealedOrigin, ConcealedReply, ConcealedRoute};
#[cfg(unix)]
pub use concealed::{ProtectedProxyRequest, SocketOrigin};
pub use content::{
    Attachment, AttachmentChunk, AttachmentJob, AttachmentMetadata, ContentCohort, ContentJobs,
    MessageContent, ATTACHMENT_CHUNK_BYTES, MAX_ATTACHMENT_BYTES,
};
mod crypto;
mod deployment;
pub use deployment::{connect_protected, ProtectedDriver};
mod directory;
mod driver;
pub use driver::{
    CheckedHistoryExport, Driver, DriverOptions, DriverReport, EnrollmentAcceptance, IoStats,
    SendAttempt,
};
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod governance;
mod history;
pub use governance::{
    ChildGroupScope, GovernanceContact, GroupDocument, OwnerGovernance, OwnerHostLease,
    OwnerHostScope, SealedAuthorityTransport,
};
mod introduction;
mod inventory;
pub use introduction::{
    seal_introduction, validate_introduction_wire, IntroductionKey, MAX_INTRODUCTION_BYTES,
    MAX_INTRODUCTION_WIRE,
};
pub use inventory::{
    EnrollmentDelivery, EnrollmentExchange, EnrollmentLimits, InventoryPlan, InventoryPolicy,
    InventoryStatus, InventoryWork, PrivateEnrollment, Retirement, StoredEnrollment,
};
mod metrics;
#[cfg(feature = "metrics")]
pub use metrics::{take_protocol_metrics, ProtocolMetric};
mod model;
#[cfg(feature = "libp2p")]
pub mod network;
mod ratchet;
mod replication;
mod shared;
#[cfg(feature = "sqlite")]
pub use replication::SqliteReplicaStore;
pub use replication::{
    gossip_message_id, Announcement, InventoryPage, Publication, QuotaAdmission, ReconcileProgress,
    RepairBuffer, ReplicaAdmission, ReplicaChunk, ReplicaLimits, ReplicaNetwork, ReplicaServer,
    ReplicaStore, RetainedPublication, CHUNK_BYTES, REPLICA_GOSSIP_TOPIC, REPLICA_REQUEST_PROTOCOL,
};
mod storage;
mod transport;
pub use authority::{
    FinalityCertificate, FinalizationRequest, HeadRequest, HeadResponse, MembershipRequest,
    MembershipView, SetupApproval, SetupRequest, TrustedAuthority,
};
pub use client::{
    Client, Event, GroupConfig, InventoryOperation, JoinRequest, Limits, SendOperation,
};
pub use client::{HistoryGrantId, HistoryInvitation, HistoryProgress};
pub use history::HistoryRange;
pub use model::{Fetch, FetchKind, Outbound, Policy};
pub use storage::{
    MemoryStore, ReceivedMessage, Snapshot, SnapshotSection, SnapshotStamp, Store, StoredMessage,
};
pub use transport::{
    answer_fetch, DeliveryConfig, DeliveryItem, DeliveryPage, DeliveryRegistration,
    DeliveryTransport, MemoryDelivery, RemoteDelivery, ReplicatedDelivery, ScopedDeliveryPage,
    Transport,
};
/// Maximum historical stable-slot capacity accepted by this implementation. This is an
/// allocation/DoS bound, not a cryptographic group-size limit; directory growth is explicit.
pub const MAX_DIRECTORY_CAPACITY: u64 = 65_536;
/// Full protocol identifiers. Shortened hints never select cryptographic state.
pub type Id = [u8; 32];
/// Protocol operation result.
pub type Result<T> = std::result::Result<T, Error>;
/// Explicit errors preserve the last committed state unless a reservation was already committed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Malformed, noncanonical, or unsupported object.
    #[error("malformed or unsupported object")]
    Malformed,
    /// Authentication or decryption failed.
    #[error("cryptographic authentication failed")]
    Crypto,
    /// A configured resource limit would be exceeded.
    #[error("resource limit exceeded")]
    Limit,
    /// There is no complete unused producer-assigned cover.
    #[error("receiving inventory unavailable")]
    Inventory,
    /// Missing dependency; fetch the identified object.
    #[error("missing dependency: {0:?}")]
    Missing(Id),
    /// Resolve an unknown era through a fresh challenge-bound head query.
    #[error("fresh membership head required")]
    NeedsSync,
    /// A structured dependency request, including a blinded directory proof.
    #[error("protocol dependency required")]
    Dependency(Box<Fetch>),
    /// A private, finalized membership view is needed for management or contribution validation.
    #[error("membership view required: {0:?}")]
    MembershipRequired(Id),
    /// A single-use capability or message has already been consumed.
    #[error("already consumed")]
    Replay,
    /// Conflicting authenticated history or producer sequence.
    #[error("conflicting history")]
    Conflict,
    /// A membership or author authorization check failed.
    #[error("not authorized")]
    Unauthorized,
    /// The operation is invalid in the current lifecycle state.
    #[error("invalid protocol state")]
    State,
    /// Persistent storage failure, including compare-and-swap conflicts or rollback detection.
    #[error("storage: {0}")]
    Storage(String),
}

/// Initialize the pinned cryptographic backend once, shared with host adapters.
/// This does not generate keys or change the operating-system random source.
pub fn initialize_crypto() -> Result<()> {
    crypto::initialize()
}

#[cfg(all(
    feature = "apple-keychain",
    any(target_os = "macos", target_os = "ios")
))]
pub use storage::AppleKeychain;
#[cfg(feature = "sqlite")]
pub use storage::{FileWitness, SqliteStore};
pub use storage::{
    KeyStore, KeyStoreValue, KeyStoreWitness, MemoryKeyStore, MemoryWitness, RollbackWitness,
    StoreAnchor,
};
