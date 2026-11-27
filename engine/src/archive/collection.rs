//! A witnessed traversal journal bridges durable local marking and independent root commits.
use super::*;
/// Phase of bounded archive ciphertext collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveCollectionPhase {
    /// Establishing an idempotent object-age cutoff.
    Preparing,
    /// Authenticating the transitive closure of current and frozen roots.
    Marking,
    /// Reclaiming unmarked objects at or below the fixed cutoff.
    Sweeping,
    /// Removing the completed job's local mark journal in bounded batches.
    Cleaning,
    /// Collection and all object deletions have committed.
    Complete,
    /// A range forget/cancellation retired traversal keys; no further sweep is authorized.
    Cancelled,
}
/// Durable cumulative storage-side sweep counters, scoped to one token and namespace.
#[derive(Clone, Debug, Default)]
pub struct ArchiveSweepProgress {
    /// Objects inspected at/below this collection's cutoff.
    pub scanned: u64,
    /// Namespace references removed as unreachable.
    pub removed: u64,
    /// Ciphertext bytes removed from object storage and released from its quota.
    pub reclaimed_bytes: u64,
    /// No candidate at/below the cutoff remains to inspect.
    pub complete: bool,
}
/// Collection status; callers schedule another bounded step until complete or cancelled.
#[derive(Clone, Debug)]
pub struct ArchiveCollectionProgress {
    /// Current durable phase.
    pub phase: ArchiveCollectionPhase,
    /// This job also adopts authenticated reachable legacy nodes into this namespace.
    pub adopting_legacy: bool,
    /// Whether durable local mark-journal cleanup has completed.
    pub cleanup_complete: bool,
    /// Distinct authenticated index nodes scheduled for marking.
    pub visited: u64,
    /// Cumulative storage objects inspected during sweep.
    pub scanned: u64,
    /// Unreachable namespace references removed.
    pub removed: u64,
    /// Removed ciphertext bytes, available again under the object quota.
    pub reclaimed_bytes: u64,
}
impl ArchiveCollectionProgress {
    /// Whether the job no longer authorizes further object deletion.
    pub fn finished(&self) -> bool {
        matches!(
            self.phase,
            ArchiveCollectionPhase::Complete | ArchiveCollectionPhase::Cancelled
        ) && self.cleanup_complete
    }
}
/// Trusted *local* maintenance metadata for an ArchiveObjects implementation, not relay RPC
/// responses. Namespace ownership, monotonic insertion ages, marks, sweep cursor/counters and
/// quota releases must be transactional/durable. Ciphertext serving can remain untrusted.
/// All batches are at most 64. Do not implement these decisions using unverified server claims.
pub trait ArchiveObjectCollection: ArchiveObjects {
    /// Idempotently establish a fixed monotonic cutoff for this token in the bound namespace.
    fn begin_collection(&mut self, token: Id) -> Result<u64>;
    /// Whether an earlier durable batch marked this node for the same active token.
    fn collection_marked(&mut self, token: Id, id: Id) -> Result<bool>;
    /// Adopt only node IDs whose namespace AEAD has been authenticated by the vault and
    /// journaled as pending. Preserve existing owners. Unknown/unreachable rows stay untouched.
    fn adopt_verified_nodes(&mut self, _token: Id, _ids: &[Id]) -> Result<()> {
        Err(Error::State)
    }
    /// Durably/idempotently mark all IDs. A missing journal must fail, never regenerate empty.
    fn mark_collection(&mut self, token: Id, ids: &[Id]) -> Result<()>;
    /// Atomically sweep at most limit objects born <= cutoff. Preserve marked objects, newer
    /// ownership, other namespaces and unowned legacy data. Persist cursor, counters and quota
    /// release in the deletion transaction; retries return cumulative counters without doubling.
    /// Require the durable mark count to equal expected_marks from the witnessed root; a
    /// restored incomplete mark journal must fail closed instead of authorizing a sweep.
    fn sweep_collection(
        &mut self,
        token: Id,
        cutoff: u64,
        expected_marks: u64,
        limit: usize,
    ) -> Result<ArchiveSweepProgress>;
    /// Remove at most limit mark IDs, then this token's empty journal. Return true when
    /// cleanup is complete (including an absent journal). Never delete object data.
    fn finish_collection(&mut self, token: Id, limit: usize) -> Result<bool>;
}
#[derive(Clone)]
pub(super) struct Collector {
    token: Id,
    cutoff: u64,
    phase: u8,
    stack: Vec<tree::Link>,
    pending: Vec<Id>,
    visited: u64,
    scanned: u64,
    removed: u64,
    reclaimed: u64,
    cleaned: u8,
}
wire_struct!(Collector {
    token,
    cutoff,
    phase,
    stack,
    pending,
    visited,
    scanned,
    removed,
    reclaimed,
    cleaned
});
pub(super) fn validate(v: &Vault) -> Result<()> {
    if let Some(c) = &v.collection {
        if c.phase & 0x7f > 5
            || c.stack.len() > 2048
            || c.pending.len() > BATCH
            || c.visited > (2 + 2 * JOBS as u64) * MAX_ROWS
            || (c.phase & 0x7f != 1 && (!c.stack.is_empty() || !c.pending.is_empty()))
        {
            return Err(Error::Limit);
        }
    }
    Ok(())
}
pub(super) fn cancel(v: &mut Vault) {
    if let Some(c) = &mut v.collection {
        c.phase = (c.phase & 0x80) | 5;
        c.cleaned = 0;
        c.stack.clear();
        c.pending.clear();
    }
}
fn progress(c: &Collector) -> ArchiveCollectionProgress {
    ArchiveCollectionProgress {
        adopting_legacy: c.phase & 0x80 != 0,
        phase: match c.phase & 0x7f {
            0 => ArchiveCollectionPhase::Preparing,
            1 => ArchiveCollectionPhase::Marking,
            2 => ArchiveCollectionPhase::Sweeping,
            3 => ArchiveCollectionPhase::Cleaning,
            4 => ArchiveCollectionPhase::Complete,
            _ => ArchiveCollectionPhase::Cancelled,
        },
        cleanup_complete: c.cleaned != 0,
        visited: c.visited,
        scanned: c.scanned,
        removed: c.removed,
        reclaimed_bytes: c.reclaimed,
    }
}
impl<S: Store, O: ArchiveObjectCollection> ArchiveVault<S, O> {
    /// Start/resume incremental ciphertext collection. Writes, reads and exports can continue;
    /// newly written objects are beyond the fixed cutoff. Range deletion cancels this job.
    pub fn start_collection(&mut self) -> Result<ArchiveCollectionProgress> {
        self.start_collection_mode(false)
    }
    /// Explicitly migrate authenticated reachable legacy nodes while collecting known garbage.
    /// Unknown rows are never adopted or deleted. A different unfinished job must finish first.
    pub fn start_legacy_migration(&mut self) -> Result<ArchiveCollectionProgress> {
        self.start_collection_mode(true)
    }
    fn start_collection_mode(&mut self, adopt: bool) -> Result<ArchiveCollectionProgress> {
        let (rev, mut v) = self.load()?;
        if v.deleting.is_some() {
            return Err(Error::State);
        }
        if let Some(c) = &v.collection {
            if !progress(c).finished() {
                if adopt && c.phase & 0x80 == 0 {
                    return Err(Error::State);
                }
                return Ok(progress(c));
            }
        }
        let c = Collector {
            token: crypto::random(),
            cutoff: 0,
            phase: if adopt { 0x80 } else { 0 },
            stack: Vec::new(),
            pending: Vec::new(),
            visited: 0,
            scanned: 0,
            removed: 0,
            reclaimed: 0,
            cleaned: 0,
        };
        let p = progress(&c);
        v.collection = Some(c);
        self.save(rev, &v)?;
        Ok(p)
    }
    /// Status after restart without exposing traversal keys. None means no collection started.
    pub fn collection_progress(&self) -> Result<Option<ArchiveCollectionProgress>> {
        Ok(self.load()?.1.collection.as_ref().map(progress))
    }
    /// Authenticate or sweep at most 64 objects. Mark batches are first journaled in the
    /// witnessed root with their expanded child stack, then durably marked, then acknowledged.
    /// A failed/uncertain root or mark commit can be retried without skipping any descendants.
    pub fn continue_collection(&mut self, limit: usize) -> Result<ArchiveCollectionProgress> {
        if limit == 0 || limit > BATCH {
            return Err(Error::Limit);
        }
        let (rev, mut v) = self.load()?;
        let mut c = v.collection.take().ok_or(Error::State)?;
        let mode = c.phase & 0x80;
        match c.phase & 0x7f {
            0 => {
                c.cutoff = self.objects.begin_collection(c.token)?;
                let mut roots = Vec::new();
                roots.extend(v.ordered.clone());
                roots.extend(v.segments.clone());
                roots.extend(v.exports.values().filter_map(|e| e.frozen.clone()));
                roots.extend(v.readers.values().filter_map(|r| r.frozen.clone()));
                let mut ids = std::collections::BTreeSet::new();
                c.stack = roots.into_iter().filter(|r| ids.insert(r.id)).collect();
                c.phase = mode | 1;
            }
            1 => {
                // Replay the bridge from an interrupted mark or final root acknowledgment.
                if !c.pending.is_empty() {
                    let count = limit.min(c.pending.len());
                    let pending = &c.pending[..count];
                    if mode != 0 {
                        self.objects.adopt_verified_nodes(c.token, pending)?;
                    }
                    self.objects.mark_collection(c.token, pending)?;
                    c.pending.drain(..count);
                    if c.pending.is_empty() && c.stack.is_empty() {
                        c.phase = mode | 2;
                    }
                    let p = progress(&c);
                    v.collection = Some(c);
                    self.save(rev, &v)?;
                    return Ok(p);
                }
                let mut batch = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                for _ in 0..limit {
                    let Some(node) = c.stack.pop() else {
                        break;
                    };
                    if !seen.insert(node.id) || self.objects.collection_marked(c.token, node.id)? {
                        continue;
                    }
                    let children = tree::Tree {
                        objects: &mut self.objects,
                        vault: v.id,
                    }
                    .children(&node)?;
                    c.stack.extend(children);
                    batch.push(node.id);
                    c.visited += 1;
                }
                c.pending = batch;
                v.collection = Some(c.clone());
                self.save(rev, &v)?;
                if mode != 0 {
                    self.objects.adopt_verified_nodes(c.token, &c.pending)?;
                }
                self.objects.mark_collection(c.token, &c.pending)?;
                c.pending.clear();
                if c.stack.is_empty() {
                    c.phase = mode | 2;
                }
                let p = progress(&c);
                v.collection = Some(c);
                self.save(rev.checked_add(1).ok_or(Error::Limit)?, &v)?;
                return Ok(p);
            }
            2 => {
                let swept = self
                    .objects
                    .sweep_collection(c.token, c.cutoff, c.visited, limit)?;
                c.scanned = swept.scanned;
                c.removed = swept.removed;
                c.reclaimed = swept.reclaimed_bytes;
                if swept.complete {
                    c.phase = mode | 3;
                }
            }
            3 | 5 => {
                if self.objects.finish_collection(c.token, limit)? {
                    c.cleaned = 1;
                    if c.phase & 0x7f == 3 {
                        c.phase = mode | 4;
                    }
                }
            }
            _ => return Ok(progress(&c)),
        }
        let p = progress(&c);
        v.collection = Some(c);
        self.save(rev, &v)?;
        Ok(p)
    }
    /// Cancel collection, retiring traversal keys before dropping the local mark journal.
    /// Object deletions already committed remain valid; cancellation performs no new sweep.
    pub fn cancel_collection(&mut self) -> Result<()> {
        let (rev, mut v) = self.load()?;
        if v.collection.is_none() {
            return Err(Error::State);
        }
        cancel(&mut v);
        self.save(rev, &v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct FaultStore {
        inner: crate::MemoryStore,
        fail_at: Option<u64>,
    }
    impl Store for FaultStore {
        fn load(&self) -> Result<Option<Snapshot>> {
            self.inner.load()
        }
        fn commit(
            &mut self,
            old: Option<u64>,
            next: Snapshot,
            m: &[crate::ReceivedMessage<'_>],
        ) -> Result<()> {
            if self.fail_at == Some(next.revision) {
                return Err(Error::Storage("injected collection root failure".into()));
            }
            self.inner.commit(old, next, m)
        }
    }
    #[derive(Default)]
    struct FaultObjects {
        inner: MemoryArchiveObjects,
        legacy: bool,
        adopt_after: bool,
        mark_after: bool,
        sweep_after: bool,
        cleanup_after: bool,
    }
    impl ArchiveObjects for FaultObjects {
        fn bind_namespace(&mut self, id: Id) -> Result<()> {
            if self.legacy {
                Ok(())
            } else {
                self.inner.bind_namespace(id)
            }
        }
        fn get(&mut self, id: Id) -> Result<Option<ArchiveObject>> {
            self.inner.get(id)
        }
        fn put(&mut self, o: &ArchiveObject) -> Result<()> {
            self.inner.put(o)
        }
    }
    impl ArchiveObjectCollection for FaultObjects {
        fn begin_collection(&mut self, t: Id) -> Result<u64> {
            self.inner.begin_collection(t)
        }
        fn collection_marked(&mut self, t: Id, id: Id) -> Result<bool> {
            self.inner.collection_marked(t, id)
        }
        fn adopt_verified_nodes(&mut self, t: Id, ids: &[Id]) -> Result<()> {
            self.inner.adopt_verified_nodes(t, ids)?;
            if std::mem::take(&mut self.adopt_after) {
                return Err(Error::Storage("uncertain adoption".into()));
            }
            Ok(())
        }
        fn mark_collection(&mut self, t: Id, ids: &[Id]) -> Result<()> {
            self.inner.mark_collection(t, ids)?;
            if std::mem::take(&mut self.mark_after) {
                return Err(Error::Storage("uncertain mark".into()));
            }
            Ok(())
        }
        fn sweep_collection(
            &mut self,
            t: Id,
            c: u64,
            m: u64,
            n: usize,
        ) -> Result<ArchiveSweepProgress> {
            let p = self.inner.sweep_collection(t, c, m, n)?;
            if std::mem::take(&mut self.sweep_after) {
                return Err(Error::Storage("uncertain sweep".into()));
            }
            Ok(p)
        }
        fn finish_collection(&mut self, t: Id, n: usize) -> Result<bool> {
            let p = self.inner.finish_collection(t, n)?;
            if std::mem::take(&mut self.cleanup_after) {
                return Err(Error::Storage("uncertain cleanup".into()));
            }
            Ok(p)
        }
    }
    fn key(i: u32) -> Vec<u8> {
        let mut k = vec![0; 88];
        k[84..].copy_from_slice(&i.to_be_bytes());
        k
    }
    fn insert(v: &mut ArchiveVault<FaultStore, FaultObjects>, i: u32) {
        let (rev, mut state) = v.load().unwrap();
        let mut tree = tree::Tree {
            objects: &mut v.objects,
            vault: state.id,
        };
        state.ordered = tree
            .insert(state.ordered, key(i), Secret(i.to_be_bytes().to_vec()))
            .unwrap();
        state.segments = state.ordered.clone();
        v.save(rev, &state).unwrap();
    }
    fn setup(n: u32) -> ArchiveVault<FaultStore, FaultObjects> {
        setup_legacy(n, false)
    }
    fn setup_legacy(n: u32, legacy: bool) -> ArchiveVault<FaultStore, FaultObjects> {
        let mut v = ArchiveVault::create(
            FaultStore::default(),
            FaultObjects {
                legacy,
                ..FaultObjects::default()
            },
            DeliveryConfig {
                group: [1; 32],
                control_capability: [2; 32],
                authority_key: vec![3; 897],
            },
            [4; 32],
        )
        .unwrap();
        for i in 0..n {
            insert(&mut v, i);
        }
        v
    }
    fn verify(v: &mut ArchiveVault<FaultStore, FaultObjects>, n: u32) {
        let s = v.load().unwrap().1;
        let mut tree = tree::Tree {
            objects: &mut v.objects,
            vault: s.id,
        };
        for i in 0..n {
            assert_eq!(
                tree.get(&s.ordered, &key(i)).unwrap().unwrap().0,
                i.to_be_bytes()
            );
        }
    }
    fn finish(v: &mut ArchiveVault<FaultStore, FaultObjects>) -> ArchiveCollectionProgress {
        for _ in 0..10000 {
            let p = v.continue_collection(8).unwrap();
            if p.finished() {
                return p;
            }
        }
        panic!("collection did not finish")
    }
    #[test]
    fn collection_preserves_frozen_views_and_writes_after_cutoff() {
        let mut v = setup(64);
        let reader = v
            .begin_read(HistoryRange {
                first_era: 0,
                last_era: 0,
            })
            .unwrap();
        for i in 64..96 {
            insert(&mut v, i);
        }
        let before = v.objects.inner.ciphertext_bytes();
        v.start_collection().unwrap();
        v.continue_collection(8).unwrap();
        for i in 96..112 {
            insert(&mut v, i);
        }
        let p = finish(&mut v);
        assert!(p.reclaimed_bytes > 0);
        verify(&mut v, 112);
        let state = v.load().unwrap().1;
        let frozen = state.readers[&reader.id()].frozen.clone();
        let mut tree = tree::Tree {
            objects: &mut v.objects,
            vault: state.id,
        };
        for i in 0..64 {
            assert!(tree.get(&frozen, &key(i)).unwrap().is_some());
        }
        assert!(v.objects.inner.ciphertext_bytes() < before);
        v.close_read(reader).unwrap();
        let before = v.objects.inner.ciphertext_bytes();
        v.start_collection().unwrap();
        finish(&mut v);
        assert!(v.objects.inner.ciphertext_bytes() < before);
        verify(&mut v, 112);
    }
    #[test]
    fn collection_replays_mark_bridge_and_uncertain_sweep_cleanup_after_restart() {
        let mut v = setup(24);
        v.start_collection().unwrap();
        v.continue_collection(8).unwrap();
        let rev = v.load().unwrap().0;
        v.store.fail_at = Some(rev + 1);
        assert!(v.continue_collection(8).is_err());
        v.store.fail_at = None;
        let rev = v.load().unwrap().0;
        v.store.fail_at = Some(rev + 2);
        assert!(v.continue_collection(8).is_err());
        assert!(!v
            .load()
            .unwrap()
            .1
            .collection
            .as_ref()
            .unwrap()
            .pending
            .is_empty());
        v.store.fail_at = None;
        let (s, o) = v.into_parts();
        v = ArchiveVault::open(s, o).unwrap();
        v.objects.mark_after = true;
        assert!(v.continue_collection(8).is_err());
        let (s, o) = v.into_parts();
        v = ArchiveVault::open(s, o).unwrap();
        while v.collection_progress().unwrap().unwrap().phase != ArchiveCollectionPhase::Sweeping {
            v.continue_collection(8).unwrap();
        }
        let before = v.objects.inner.ciphertext_bytes();
        v.objects.sweep_after = true;
        assert!(v.continue_collection(8).is_err());
        let (s, o) = v.into_parts();
        v = ArchiveVault::open(s, o).unwrap();
        while v.collection_progress().unwrap().unwrap().phase != ArchiveCollectionPhase::Cleaning {
            v.continue_collection(8).unwrap();
        }
        v.objects.cleanup_after = true;
        assert!(v.continue_collection(8).is_err());
        let p = finish(&mut v);
        assert_eq!(
            p.reclaimed_bytes as usize,
            before - v.objects.inner.ciphertext_bytes()
        );
        verify(&mut v, 24);
    }
    #[test]
    fn range_forgetting_retires_collection_keys_before_deletion() {
        let mut v = setup(16);
        v.start_collection().unwrap();
        v.continue_collection(1).unwrap();
        assert!(!v
            .load()
            .unwrap()
            .1
            .collection
            .as_ref()
            .unwrap()
            .stack
            .is_empty());
        v.forget_history(HistoryRange {
            first_era: 0,
            last_era: 0,
        })
        .unwrap();
        let state = v.load().unwrap().1;
        let c = state.collection.as_ref().unwrap();
        assert!(c.stack.is_empty() && c.pending.is_empty());
        assert_eq!(
            v.collection_progress().unwrap().unwrap().phase,
            ArchiveCollectionPhase::Cancelled
        );
        let before = v.objects.inner.ciphertext_bytes();
        finish(&mut v);
        assert_eq!(v.objects.inner.ciphertext_bytes(), before);
    }
    #[test]
    fn legacy_root_upgrade_preserves_node_capabilities_and_identity() {
        let mut v = setup(8);
        let (rev, mut state) = v.load().unwrap();
        let id = state.id;
        state.magic = *b"CoppArc1";
        let mut bytes = state.encode();
        bytes.pop();
        v.store
            .commit(
                Some(rev),
                Snapshot {
                    revision: rev + 1,
                    bytes: bytes.into(),
                },
                &[],
            )
            .unwrap();
        let (s, o) = v.into_parts();
        let mut v = ArchiveVault::open(s, o).unwrap();
        assert_eq!(v.id().unwrap(), id);
        verify(&mut v, 8);
        assert_eq!(&v.store.load().unwrap().unwrap().bytes[..8], b"CoppArc3");
    }
    #[test]
    fn legacy_adoption_replays_after_commit_and_reclaims_only_verified_nodes_later() {
        let mut v = setup_legacy(24, true);
        let unknown = ArchiveObject::new(vec![7; 99]).unwrap();
        v.objects.put(&unknown).unwrap();
        v.objects.legacy = false;
        let (s, o) = v.into_parts();
        let mut v = ArchiveVault::open(s, o).unwrap();
        let before = v.objects.inner.ciphertext_bytes();
        assert!(v.start_legacy_migration().unwrap().adopting_legacy);
        v.continue_collection(8).unwrap();
        v.objects.adopt_after = true;
        assert!(v.continue_collection(8).is_err());
        assert!(!v.load().unwrap().1.collection.unwrap().pending.is_empty());
        let (s, o) = v.into_parts();
        let mut v = ArchiveVault::open(s, o).unwrap();
        assert!(v.collection_progress().unwrap().unwrap().adopting_legacy);
        v.objects.mark_after = true;
        assert!(v.continue_collection(8).is_err());
        let pending = v.load().unwrap().1.collection.unwrap().pending.len();
        v.continue_collection(1).unwrap();
        assert_eq!(
            v.load().unwrap().1.collection.unwrap().pending.len(),
            pending - 1
        );
        assert!(finish(&mut v).adopting_legacy);
        assert_eq!(before, v.objects.inner.ciphertext_bytes());
        verify(&mut v, 24);
        // Retire previously adopted ancestors. A later ordinary collection may reclaim
        // these authenticated nodes; historical unidentified orphans remain untouched.
        for i in 24..40 {
            insert(&mut v, i);
        }
        v.start_collection().unwrap();
        assert!(finish(&mut v).reclaimed_bytes > 0);
        verify(&mut v, 40);
        assert_eq!(
            v.objects.get(unknown.id).unwrap().unwrap().bytes,
            unknown.bytes
        );
    }
    #[test]
    fn arc2_upgrade_preserves_active_collection_without_enabling_adoption() {
        let mut v = setup(16);
        v.start_collection().unwrap();
        v.continue_collection(1).unwrap();
        let (rev, mut state) = v.load().unwrap();
        let token = state.collection.as_ref().unwrap().token;
        state.magic = *b"CoppArc2";
        v.store
            .commit(
                Some(rev),
                Snapshot {
                    revision: rev + 1,
                    bytes: state.encode().into(),
                },
                &[],
            )
            .unwrap();
        let (s, o) = v.into_parts();
        let mut v = ArchiveVault::open(s, o).unwrap();
        assert_eq!(v.load().unwrap().1.collection.unwrap().token, token);
        assert!(!v.collection_progress().unwrap().unwrap().adopting_legacy);
        assert!(matches!(v.start_legacy_migration(), Err(Error::State)));
        finish(&mut v);
        verify(&mut v, 16);
        assert!(v.start_legacy_migration().unwrap().adopting_legacy);
        finish(&mut v);
        verify(&mut v, 16);
    }
}
