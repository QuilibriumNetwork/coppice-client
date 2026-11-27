//! Physical storage maintenance is separate from logical object collection.
use super::*;
/// Read-only physical/logical storage observations. File lengths include only the named
/// database and WAL, not filesystem snapshots, allocation granularity or retained backups.
#[derive(Clone, Debug)]
pub struct ArchiveStorageStats {
    /// Ciphertext bytes charged to the logical object quota.
    pub ciphertext_bytes: u64,
    /// Ciphertext bytes whose ownership has not been authenticated/adopted.
    pub legacy_ciphertext_bytes: u64,
    /// SQLite logical page size.
    pub page_bytes: u64,
    /// Current logical database page count, including free pages.
    pub database_pages: u64,
    /// Pages currently on SQLite's freelist.
    pub free_pages: u64,
    /// Current main database file length (may lag WAL-visible logical size).
    pub database_file_bytes: u64,
    /// Current WAL file length; checkpointing is a separate storage operation.
    pub wal_file_bytes: u64,
    /// Whether bounded incremental page reclamation is supported by this file format.
    pub incremental_compaction: bool,
}
/// Result of one bounded freelist reclamation step. Concurrent writers are serialized for
/// the page-count comparison; transaction I/O and busy waiting are not wall-clock bounded.
#[derive(Clone, Debug)]
pub struct ArchiveCompactionProgress {
    /// Freelist pages removed by this step (at most the requested budget).
    pub pages_removed: u64,
    /// Current storage observations after the transaction.
    pub storage: ArchiveStorageStats,
    /// An older NONE-format database needs an explicitly requested whole-file rebuild.
    pub rebuild_required: bool,
}
/// Non-waiting WAL checkpoint observations. A passive checkpoint may copy many frames;
/// this operation is deliberately separate from the bounded page-removal step.
#[derive(Clone, Debug)]
pub struct ArchiveCheckpointProgress {
    /// SQLite's busy status. For PASSIVE, compare frame counts to detect a pinned reader.
    pub busy: bool,
    /// Frames in the WAL (zero when SQLite reports no WAL).
    pub wal_frames: u64,
    /// Frames copied back to the main database.
    pub checkpointed_frames: u64,
}
/// Optional local storage adapter extension for bounded physical freelist reclamation.
/// Compaction must preserve every row, namespace, active journal and content identifier.
pub trait ArchiveObjectCompaction: ArchiveObjects {
    /// Observe storage without exposing keys or parsing archive records.
    fn storage_stats(&self) -> Result<ArchiveStorageStats>;
    /// Reclaim at most 1–64 free pages, or report that an explicit rebuild is required.
    fn compact_step(&mut self, pages: usize) -> Result<ArchiveCompactionProgress>;
    /// Attempt a passive WAL checkpoint without waiting for readers/writers to finish.
    fn checkpoint_storage(&mut self) -> Result<ArchiveCheckpointProgress>;
}
impl<S: Store, O: ArchiveObjectCompaction> ArchiveVault<S, O> {
    /// Observe the archive object's physical storage. The root Store has separate accounting.
    pub fn object_storage_stats(&self) -> Result<ArchiveStorageStats> {
        self.objects.storage_stats()
    }
    /// Reclaim a bounded number of already-free database pages. This does not change roots,
    /// source capabilities or the collection journal and can be retried after interruption.
    pub fn compact_object_storage(&mut self, pages: usize) -> Result<ArchiveCompactionProgress> {
        self.objects.compact_step(pages)
    }
    /// Flush available WAL frames independently of the page-removal budget.
    pub fn checkpoint_object_storage(&mut self) -> Result<ArchiveCheckpointProgress> {
        self.objects.checkpoint_storage()
    }
}
#[cfg(feature = "sqlite")]
impl<S: Store> ArchiveVault<S, SqliteArchiveObjects> {
    /// Explicit potentially long whole-file rebuild for an older database lacking incremental
    /// support. Schedule a maintenance window; no automatic path invokes this operation.
    /// All rows, including unknown legacy data and other namespaces, are preserved.
    pub fn rebuild_object_storage_for_compaction(&mut self) -> Result<ArchiveStorageStats> {
        self.objects.rebuild_for_compaction()
    }
}
