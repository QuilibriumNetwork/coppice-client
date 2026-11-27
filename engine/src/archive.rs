//! Incremental source history: a separately witnessed root over immutable encrypted AVL nodes.
use crate::{
    client::pages::{self, ArchiveOrder, Item, PageRef, Root},
    codec::{wire_struct, Wire},
    crypto::{self, Secret},
    history::{permitted, HistoryRange},
    DeliveryConfig, Error, HistoryGrantId, Id, Outbound, Result, Snapshot, Store,
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;
mod compaction;
pub use compaction::{
    ArchiveCheckpointProgress, ArchiveCompactionProgress, ArchiveObjectCompaction,
    ArchiveStorageStats,
};
mod collection;
pub use collection::{
    ArchiveCollectionPhase, ArchiveCollectionProgress, ArchiveObjectCollection,
    ArchiveSweepProgress,
};
mod objects;
mod tree;
pub use objects::MemoryArchiveObjects;
#[cfg(feature = "sqlite")]
pub use objects::SqliteArchiveObjects;
const MAX_ROWS: u64 = 100_000;
const BATCH: usize = 64;
const LEVELS: usize = 4;
const JOBS: usize = 16;
const ROOT_BYTES: usize = 4 * 1024 * 1024;

/// Immutable encrypted local archive object. Store bytes opaquely; identifiers authenticate
/// them on retrieval. These objects contain no plaintext capability or endpoint private key.
#[derive(Clone)]
pub struct ArchiveObject {
    /// Content identifier.
    pub id: Id,
    /// Exact ciphertext bytes; never rewrite an existing identifier.
    pub bytes: Vec<u8>,
}
impl ArchiveObject {
    /// Frame bounded encrypted bytes for opaque storage.
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        let id = crypto::hash(b"record", &[&bytes]);
        Self::from_bytes(id, bytes)
    }
    /// Validate retrieved bytes against their requested content identifier.
    pub fn from_bytes(id: Id, bytes: Vec<u8>) -> Result<Self> {
        let o = Self { id, bytes };
        o.validate()?;
        Ok(o)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        if self.bytes.is_empty() || self.bytes.len() > 512 * 1024 {
            return Err(Error::Limit);
        }
        if crypto::hash(b"record", &[&self.bytes]) != self.id {
            return Err(Error::Crypto);
        }
        Ok(())
    }
}
/// Durable immutable ciphertext storage. put must be durable before returning and get must
/// bound response bytes before allocation. Missing/corrupt objects fail closed. Old ciphertext
/// may remain: only roots in the independently witnessed Store authorize decryption.
pub trait ArchiveObjects {
    /// Retrieve one bounded immutable object by its full identifier.
    fn get(&mut self, id: Id) -> Result<Option<ArchiveObject>>;
    /// Bind a dedicated object namespace before any vault I/O. Reference providers isolate
    /// ownership for collection. Older custom adapters may keep their own dedicated namespace.
    fn bind_namespace(&mut self, _vault: Id) -> Result<()> {
        Ok(())
    }
    /// Durably and idempotently store exact bytes. Never overwrite different bytes at an ID.
    fn put(&mut self, object: &ArchiveObject) -> Result<()>;
}
#[derive(Clone)]
struct Export {
    root: Root,
    recipient_key: Vec<u8>,
    frozen: Option<tree::Link>,
    after: Option<ArchiveOrder>,
    leaf: Vec<Item>,
    levels: Vec<Vec<PageRef>>,
    scanned: u64,
    eof: u8,
    pending: Option<Outbound>,
    ready: u8,
}
wire_struct!(Export {
    root,
    recipient_key,
    frozen,
    after,
    leaf,
    levels,
    scanned,
    eof,
    pending,
    ready
});
#[derive(Clone)]
struct Vault {
    magic: [u8; 8],
    id: Id,
    holder: Id,
    config: DeliveryConfig,
    ordered: Option<tree::Link>,
    segments: Option<tree::Link>,
    forgotten: Vec<HistoryRange>,
    deleting: Option<HistoryRange>,
    exports: BTreeMap<Id, Export>,
    readers: BTreeMap<Id, Reader>,
    collection: Option<collection::Collector>,
}
wire_struct!(Vault {
    magic,
    id,
    holder,
    config,
    ordered,
    segments,
    forgotten,
    deleting,
    exports,
    readers,
    collection
});
#[derive(Clone)]
struct VaultV1 {
    magic: [u8; 8],
    id: Id,
    holder: Id,
    config: DeliveryConfig,
    ordered: Option<tree::Link>,
    segments: Option<tree::Link>,
    forgotten: Vec<HistoryRange>,
    deleting: Option<HistoryRange>,
    exports: BTreeMap<Id, Export>,
    readers: BTreeMap<Id, Reader>,
}
wire_struct!(VaultV1 {
    magic,
    id,
    holder,
    config,
    ordered,
    segments,
    forgotten,
    deleting,
    exports,
    readers
});
impl VaultV1 {
    fn upgrade(self) -> Vault {
        Vault {
            magic: *b"CoppArc3",
            id: self.id,
            holder: self.holder,
            config: self.config,
            ordered: self.ordered,
            segments: self.segments,
            forgotten: self.forgotten,
            deleting: self.deleting,
            exports: self.exports,
            readers: self.readers,
            collection: None,
        }
    }
}
impl Vault {
    fn validate(&self) -> Result<()> {
        if self.magic != *b"CoppArc3"
            || crate::authority::rotation::valid_anchor(&self.config.authority_key).is_err()
            || self.exports.len() > JOBS
            || self.readers.len() > JOBS
            || self.forgotten.len() > 64
            || tree::size(&self.ordered) != tree::size(&self.segments)
        {
            return Err(Error::State);
        }
        collection::validate(self)?;
        for e in self.exports.values() {
            if e.levels.len() != LEVELS
                || e.levels.iter().any(|l| l.len() > BATCH)
                || e.leaf.len() > BATCH
                || e.root.count > MAX_ROWS
                || e.scanned > MAX_ROWS
            {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
    fn ignored(&self, era: u64) -> bool {
        self.forgotten
            .iter()
            .any(|r| era >= r.first_era && era <= r.last_era)
    }
}
/// Bounded progress of one explicit source export. Only root_ready authorizes final signing;
/// a pending page must be durably uploaded/acknowledged before the builder advances again.
#[derive(Clone, Debug)]
pub struct HistoryExportProgress {
    /// Stable resumable export identifier.
    pub grant: HistoryGrantId,
    /// Frozen source records inspected so far, including records excluded by source policy.
    pub scanned: u64,
    /// Selected eligible segments committed into the export so far.
    pub selected: u64,
    /// All immutable index pages have durable upload acknowledgments.
    pub root_ready: bool,
}
/// Source-archive handoff result. Live copies are removed only after the vault commit succeeds.
#[derive(Clone, Debug)]
pub struct ArchiveTransfer {
    /// Capabilities handed off or securely discarded under an irreversible forgotten range.
    pub moved: usize,
    /// Capabilities still staged in the live endpoint snapshot.
    pub remaining: usize,
}
/// Separately witnessed source archive. Root snapshots stay bounded; encrypted AVL nodes hold
/// the source capabilities externally. Use one stable vault per device and never roll it back.
pub struct ArchiveVault<S: Store, O: ArchiveObjects> {
    store: S,
    objects: O,
}
#[cfg(feature = "sqlite")]
impl<S: Store> ArchiveVault<S, SqliteArchiveObjects> {
    /// Accounted encrypted bytes used by this vault's SQLite object database.
    pub fn ciphertext_bytes(&self) -> Result<u64> {
        self.objects.ciphertext_bytes()
    }
}
impl<S: Store, O: ArchiveObjects> ArchiveVault<S, O> {
    /// Initialize a distinct root Store and ciphertext object adapter for a device/group.
    /// Prefer Driver::create_archive_vault, which binds the stable vault ID to the endpoint.
    pub fn create(
        mut store: S,
        mut objects: O,
        config: DeliveryConfig,
        holder: Id,
    ) -> Result<Self> {
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        let state = Vault {
            magic: *b"CoppArc3",
            id: crypto::random(),
            holder,
            config,
            ordered: None,
            segments: None,
            forgotten: Vec::new(),
            deleting: None,
            exports: BTreeMap::new(),
            readers: BTreeMap::new(),
            collection: None,
        };
        state.validate()?;
        objects.bind_namespace(state.id)?;
        store.commit(
            None,
            Snapshot {
                revision: 1,
                bytes: Zeroizing::new(state.encode()),
            },
            &[],
        )?;
        Ok(Self { store, objects })
    }
    /// Reopen independently verified root state; required missing objects/keys never regenerate.
    pub fn open(store: S, objects: O) -> Result<Self> {
        let mut s = Self { store, objects };
        let legacy = s
            .store
            .load()?
            .ok_or(Error::State)?
            .bytes
            .get(..8)
            .is_some_and(|m| m == b"CoppArc1" || m == b"CoppArc2");
        let (rev, v) = s.load()?;
        s.objects.bind_namespace(v.id)?;
        if legacy {
            s.save(rev, &v)?;
        }
        Ok(s)
    }
    /// Recover adapters for controlled shutdown/restart. Never copy roots into another identity.
    pub fn into_parts(self) -> (S, O) {
        (self.store, self.objects)
    }
    fn load(&self) -> Result<(u64, Vault)> {
        let s = self.store.load()?.ok_or(Error::State)?;
        if s.bytes.len() > ROOT_BYTES {
            return Err(Error::Limit);
        }
        let v = match s.bytes.get(..8) {
            Some(b"CoppArc1") => VaultV1::decode(&s.bytes)?.upgrade(),
            Some(b"CoppArc2") => {
                let mut v = Vault::decode(&s.bytes)?;
                v.magic = *b"CoppArc3";
                v
            }
            Some(b"CoppArc3") => Vault::decode(&s.bytes)?,
            _ => return Err(Error::State),
        };
        v.validate()?;
        Ok((s.revision, v))
    }
    fn save(&mut self, rev: u64, v: &Vault) -> Result<()> {
        v.validate()?;
        let bytes = Zeroizing::new(v.encode());
        if bytes.len() > ROOT_BYTES {
            return Err(Error::Limit);
        }
        self.store.commit(
            Some(rev),
            Snapshot {
                revision: rev.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )
    }
    /// Stable identity, safe to persist as a binding in the endpoint's witnessed state.
    pub fn id(&self) -> Result<Id> {
        Ok(self.load()?.1.id)
    }
    /// Number of source capabilities outside the live endpoint state (not a memory-size claim).
    pub fn records(&self) -> Result<u64> {
        Ok(tree::size(&self.load()?.1.ordered))
    }
    pub(crate) fn check(&self, group: Id, holder: Id) -> Result<()> {
        let v = self.load()?.1;
        if v.config.group != group || v.holder != holder {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub(crate) fn ingest(&mut self, items: &[Item]) -> Result<()> {
        if items.len() > BATCH {
            return Err(Error::Limit);
        }
        let (rev, mut v) = self.load()?;
        if v.deleting.is_some() {
            return Err(Error::State);
        }
        let mut tree = tree::Tree {
            objects: &mut self.objects,
            vault: v.id,
        };
        for item in items {
            if v.ignored(item.order.era) {
                continue;
            }
            let value = Zeroizing::new(item.encode());
            let marker = crypto::hash(b"archive row/1", &[&value]);
            match tree.get(&v.segments, &item.cap.segment)? {
                Some(old) if old.0 == marker => continue,
                Some(_) => return Err(Error::Conflict),
                None => (),
            }
            v.ordered = tree.insert(v.ordered, item.order.encode(), Secret(value.to_vec()))?;
            v.segments = tree.insert(
                v.segments,
                item.cap.segment.to_vec(),
                Secret(marker.to_vec()),
            )?;
        }
        self.save(rev, &v)
    }
    pub(crate) fn begin(&mut self, root: Root, recipient_key: Vec<u8>) -> Result<HistoryGrantId> {
        let (rev, mut v) = self.load()?;
        if v.deleting.is_some()
            || root.issuer != v.holder
            || root.admission.group != v.config.group
            || recipient_key.len() != 930
        {
            return Err(Error::State);
        }
        let id = root.export;
        if v.exports.contains_key(&id) {
            return Err(Error::Conflict);
        }
        v.exports.insert(
            id,
            Export {
                root,
                recipient_key,
                frozen: v.ordered.clone(),
                after: None,
                leaf: Vec::new(),
                levels: vec![Vec::new(); LEVELS],
                scanned: 0,
                eof: 0,
                pending: None,
                ready: 0,
            },
        );
        self.save(rev, &v)?;
        Ok(HistoryGrantId::from_id(id))
    }
    /// List resumable source export jobs, including a pending page after an interrupted write.
    pub fn exports(&self) -> Result<Vec<HistoryExportProgress>> {
        Ok(self
            .load()?
            .1
            .exports
            .iter()
            .map(|(id, e)| progress(*id, e))
            .collect())
    }
    /// Read source preparation progress without exposing any capability.
    pub fn export_progress(&self, grant: HistoryGrantId) -> Result<HistoryExportProgress> {
        let v = self.load()?.1;
        Ok(progress(
            grant.id(),
            v.exports.get(&grant.id()).ok_or(Error::State)?,
        ))
    }
    /// Prepare at most one index page and inspect at most 64 frozen source rows. No network
    /// or live signing keys are needed. Repeat after acknowledging a returned pending page.
    pub fn advance_export(&mut self, grant: HistoryGrantId) -> Result<HistoryExportProgress> {
        let (rev, mut v) = self.load()?;
        let e = v.exports.get_mut(&grant.id()).ok_or(Error::State)?;
        if e.pending.is_some() || e.ready != 0 {
            return Ok(progress(grant.id(), e));
        }
        if let Some(level) = e.levels.iter().position(|l| l.len() == BATCH) {
            if level + 1 >= LEVELS {
                return Err(Error::Limit);
            }
            let children = std::mem::take(&mut e.levels[level]);
            let (reference, out) = pages::seal_page(
                &v.config,
                &e.root,
                level as u32 + 1,
                children[0].start,
                Vec::new(),
                children,
            )?;
            e.levels[level + 1].push(reference);
            e.pending = Some(out);
        } else if e.eof == 0 {
            let (lower, upper) = bounds(e.root.range());
            let after = e.after.as_ref().map(Wire::encode);
            let values = tree::Tree {
                objects: &mut self.objects,
                vault: v.id,
            }
            .scan(
                &e.frozen,
                &lower,
                &upper,
                after.as_deref(),
                BATCH - e.leaf.len(),
            )?;
            if values.is_empty() {
                e.eof = 1;
            }
            for value in values {
                let item = Item::decode(&value.0)?;
                e.after = Some(item.order.clone());
                e.scanned += 1;
                if permitted(
                    &item.cap.source.policy,
                    e.root.admission.sequence,
                    item.order.era,
                ) {
                    e.root.count += 1;
                    e.leaf.push(item);
                }
            }
            if e.leaf.len() == BATCH || e.eof != 0 && !e.leaf.is_empty() {
                emit_leaf(&v.config, e)?;
            }
        } else if !e.leaf.is_empty() {
            emit_leaf(&v.config, e)?;
        } else {
            let total: usize = e.levels.iter().map(Vec::len).sum();
            if total <= 1 {
                e.root.root = e.levels.iter_mut().find_map(Vec::pop);
                e.ready = 1;
            } else {
                let level = e
                    .levels
                    .iter()
                    .position(|l| !l.is_empty())
                    .ok_or(Error::State)?;
                if level + 1 >= LEVELS {
                    return Err(Error::Limit);
                }
                let children = std::mem::take(&mut e.levels[level]);
                let (reference, out) = pages::seal_page(
                    &v.config,
                    &e.root,
                    level as u32 + 1,
                    children[0].start,
                    Vec::new(),
                    children,
                )?;
                e.levels[level + 1].push(reference);
                e.pending = Some(out);
            }
        }
        let p = progress(grant.id(), e);
        self.save(rev, &v)?;
        Ok(p)
    }
    /// A single immutable page awaiting durable upload. Its bytes survive restart unchanged.
    pub fn export_outbox(&self, grant: HistoryGrantId) -> Result<Option<Outbound>> {
        Ok(self
            .load()?
            .1
            .exports
            .get(&grant.id())
            .ok_or(Error::State)?
            .pending
            .clone())
    }
    /// Acknowledge only the exact pending page after durable storage; stale acknowledgments fail.
    pub fn acknowledge_export(&mut self, grant: HistoryGrantId, id: Id) -> Result<()> {
        let (rev, mut v) = self.load()?;
        let e = v.exports.get_mut(&grant.id()).ok_or(Error::State)?;
        match &e.pending {
            Some(p) if p.id == id => e.pending = None,
            None => return Ok(()),
            _ => return Err(Error::Conflict),
        }
        self.save(rev, &v)
    }
    pub(crate) fn material(&self, grant: HistoryGrantId) -> Result<(Root, Vec<u8>)> {
        let v = self.load()?.1;
        let e = v.exports.get(&grant.id()).ok_or(Error::State)?;
        if e.ready == 0 || e.pending.is_some() {
            return Err(Error::State);
        }
        Ok((e.root.clone(), e.recipient_key.clone()))
    }
    /// Cancel/forget source preparation. Uploaded pages may remain, but no grant root is
    /// emitted by this method. Already finalized/forwarded grants cannot be revoked.
    pub fn cancel_export(&mut self, grant: HistoryGrantId) -> Result<()> {
        let (rev, mut v) = self.load()?;
        v.exports.remove(&grant.id());
        self.save(rev, &v)
    }
    /// Irreversibly forget a source range. Cancels all pending source exports first because a
    /// frozen tree root can retain keys outside its selected range. Future/retried handoffs in
    /// this range are discarded. Call continue_forgetting in bounded steps until complete.
    pub(crate) fn forget_history(&mut self, range: HistoryRange) -> Result<()> {
        if range.first_era > range.last_era {
            return Err(Error::Malformed);
        }
        let (rev, mut v) = self.load()?;
        if v.deleting.is_some() {
            return Err(Error::State);
        }
        v.exports.clear();
        v.readers.clear();
        collection::cancel(&mut v);
        v.forgotten.push(range);
        v.forgotten.sort_by_key(|r| r.first_era);
        let mut merged: Vec<HistoryRange> = Vec::new();
        for r in &v.forgotten {
            if let Some(last) = merged.last_mut() {
                if r.first_era <= last.last_era.saturating_add(1) {
                    last.last_era = last.last_era.max(r.last_era);
                    continue;
                }
            }
            merged.push(*r);
        }
        v.forgotten = merged;
        v.deleting = Some(range);
        self.save(rev, &v)
    }
    /// Remove at most 64 rows, rewriting only their AVL paths. Returns true when no source keys
    /// in the forgotten range remain reachable. Root witness errors fail closed on restart.
    pub(crate) fn continue_forgetting(&mut self) -> Result<bool> {
        let (rev, mut v) = self.load()?;
        let Some(range) = v.deleting else {
            return Ok(true);
        };
        let (lower, upper) = bounds(range);
        let mut tree = tree::Tree {
            objects: &mut self.objects,
            vault: v.id,
        };
        let rows = tree.scan(&v.ordered, &lower, &upper, None, BATCH)?;
        if rows.is_empty() {
            v.deleting = None;
        }
        for row in rows {
            let item = Item::decode(&row.0)?;
            v.ordered = tree.remove(v.ordered, &item.order.encode())?;
            v.segments = tree.remove(v.segments, &item.cap.segment)?;
        }
        let done = v.deleting.is_none();
        self.save(rev, &v)?;
        Ok(done)
    }
}
fn bounds(range: HistoryRange) -> (Vec<u8>, Vec<u8>) {
    let mut lower = vec![0; 88];
    lower[..8].copy_from_slice(&range.first_era.to_be_bytes());
    let mut upper = vec![255; 88];
    upper[..8].copy_from_slice(&range.last_era.to_be_bytes());
    (lower, upper)
}
fn emit_leaf(config: &DeliveryConfig, e: &mut Export) -> Result<()> {
    let items = std::mem::take(&mut e.leaf);
    let start = e.root.count - items.len() as u64;
    let (reference, out) = pages::seal_page(config, &e.root, 0, start, items, Vec::new())?;
    e.levels[0].push(reference);
    e.pending = Some(out);
    Ok(())
}
fn progress(id: Id, e: &Export) -> HistoryExportProgress {
    HistoryExportProgress {
        grant: HistoryGrantId::from_id(id),
        scanned: e.scanned,
        selected: e.root.count,
        root_ready: e.ready != 0 && e.pending.is_none(),
    }
}
impl<S: Store, O: ArchiveObjects> ArchiveVault<S, O> {
    pub(crate) fn pending_forget(&self) -> Result<Option<HistoryRange>> {
        Ok(self.load()?.1.deleting)
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_stateful(input: &[u8]) {
    let mut vault = ArchiveVault::create(
        crate::MemoryStore::default(),
        MemoryArchiveObjects::default(),
        DeliveryConfig {
            group: [1; 32],
            control_capability: [2; 32],
            authority_key: vec![3; 897],
        },
        [4; 32],
    )
    .unwrap();
    let mut expected = BTreeMap::<u8, u8>::new();
    for a in input.chunks_exact(3).take(64) {
        let (rev, mut v) = vault.load().unwrap();
        match a[0] % 7 {
            0 => {
                let result = tree::Tree {
                    objects: &mut vault.objects,
                    vault: v.id,
                }
                .insert(v.ordered.clone(), vec![a[1]], Secret(vec![a[2]]));
                if expected.get(&a[1]).is_some_and(|value| *value != a[2]) {
                    assert!(matches!(result, Err(Error::Conflict)));
                } else {
                    v.ordered = result.unwrap();
                    v.segments = v.ordered.clone();
                    vault.save(rev, &v).unwrap();
                    expected.insert(a[1], a[2]);
                }
            }
            1 => {
                collection::cancel(&mut v);
                v.ordered = tree::Tree {
                    objects: &mut vault.objects,
                    vault: v.id,
                }
                .remove(v.ordered, &[a[1]])
                .unwrap();
                v.segments = v.ordered.clone();
                vault.save(rev, &v).unwrap();
                expected.remove(&a[1]);
            }
            2 => {
                assert_eq!(
                    tree::Tree {
                        objects: &mut vault.objects,
                        vault: v.id
                    }
                    .get(&v.ordered, &[a[1]])
                    .unwrap()
                    .map(|x| x.0[0]),
                    expected.get(&a[1]).copied()
                );
            }
            3 => {
                vault.start_collection().unwrap();
            }
            4 => {
                if vault.collection_progress().unwrap().is_some() {
                    vault.continue_collection((a[2] as usize % 4) + 1).unwrap();
                }
            }
            5 => {
                let (s, o) = vault.into_parts();
                vault = ArchiveVault::open(s, o).unwrap();
            }
            _ => {
                match vault.start_legacy_migration() {
                    Ok(p) => assert!(p.adopting_legacy),
                    Err(Error::State) => (), // An ordinary collection is still active.
                    Err(e) => panic!("legacy migration: {e}"),
                }
            }
        }
        let v = vault.load().unwrap().1;
        assert_eq!(tree::size(&v.ordered), expected.len() as u64);
        assert_eq!(
            tree::Tree {
                objects: &mut vault.objects,
                vault: v.id
            }
            .scan(&v.ordered, &[0], &[255], None, 64)
            .unwrap()
            .into_iter()
            .map(|r| r.0[0])
            .collect::<Vec<_>>(),
            expected.values().copied().collect::<Vec<_>>()
        );
    }
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(input: &[u8]) {
    let _ = Vault::decode(input);
}

/// Opaque durable cursor for reading the holder's own retained archive, without granting or
/// exporting capabilities to another device. A range forget cancels all open source readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveReadId(Id);
impl ArchiveReadId {
    /// Stable handle for application restart bookkeeping; contains no key material.
    pub fn id(self) -> Id {
        self.0
    }
    /// Restore a handle from this same vault.
    pub fn from_id(id: Id) -> Self {
        Self(id)
    }
}
/// Durable local archive read progress. Plaintext commits precede cursor advancement, so a
/// crash can repeat a message but cannot skip its durable application-store insertion.
#[derive(Clone, Debug)]
pub struct ArchiveReadProgress {
    /// Local reader identifier.
    pub reader: ArchiveReadId,
    /// Authenticated messages durably delivered to the application Store.
    pub read: u64,
    /// The frozen range was exhausted.
    pub complete: bool,
}
#[derive(Clone)]
struct Reader {
    frozen: Option<tree::Link>,
    range: HistoryRange,
    after: Option<ArchiveOrder>,
    read: u64,
    done: u8,
}
wire_struct!(Reader {
    frozen,
    range,
    after,
    read,
    done
});
impl<S: Store, O: ArchiveObjects> ArchiveVault<S, O> {
    /// Freeze a bounded local read cursor; subsequent source inserts do not extend this view.
    pub fn begin_read(&mut self, range: HistoryRange) -> Result<ArchiveReadId> {
        if range.first_era > range.last_era {
            return Err(Error::Malformed);
        }
        let (rev, mut v) = self.load()?;
        if v.deleting.is_some() {
            return Err(Error::State);
        }
        let id = crypto::random();
        v.readers.insert(
            id,
            Reader {
                frozen: v.ordered.clone(),
                range,
                after: None,
                read: 0,
                done: 0,
            },
        );
        self.save(rev, &v)?;
        Ok(ArchiveReadId(id))
    }
    /// Recover readers after restart without exposing their frozen root capabilities.
    pub fn readers(&self) -> Result<Vec<ArchiveReadProgress>> {
        Ok(self
            .load()?
            .1
            .readers
            .iter()
            .map(|(id, r)| read_progress(*id, r))
            .collect())
    }
    /// Current local read progress.
    pub fn read_progress(&self, id: ArchiveReadId) -> Result<ArchiveReadProgress> {
        let v = self.load()?.1;
        Ok(read_progress(
            id.0,
            v.readers.get(&id.0).ok_or(Error::State)?,
        ))
    }
    pub(crate) fn read_items(&mut self, id: ArchiveReadId) -> Result<Vec<Item>> {
        let (rev, mut v) = self.load()?;
        let r = v.readers.get_mut(&id.0).ok_or(Error::State)?;
        if r.done != 0 {
            return Ok(Vec::new());
        }
        let (lower, upper) = bounds(r.range);
        let after = r.after.as_ref().map(Wire::encode);
        let rows = tree::Tree {
            objects: &mut self.objects,
            vault: v.id,
        }
        .scan(&r.frozen, &lower, &upper, after.as_deref(), 64)?;
        if rows.is_empty() {
            r.done = 1;
            self.save(rev, &v)?;
        }
        rows.into_iter().map(|r| Item::decode(&r.0)).collect()
    }
    pub(crate) fn acknowledge_read(&mut self, id: ArchiveReadId, item: &Item) -> Result<()> {
        let (rev, mut v) = self.load()?;
        let r = v.readers.get_mut(&id.0).ok_or(Error::State)?;
        if r.after.as_ref().is_some_and(|a| a >= &item.order) {
            return Ok(());
        }
        r.after = Some(item.order.clone());
        r.read += 1;
        self.save(rev, &v)
    }
    /// Release a local read view's frozen keys. This does not delete already stored plaintext.
    pub fn close_read(&mut self, id: ArchiveReadId) -> Result<()> {
        let (rev, mut v) = self.load()?;
        v.readers.remove(&id.0);
        self.save(rev, &v)
    }
}
fn read_progress(id: Id, r: &Reader) -> ArchiveReadProgress {
    ArchiveReadProgress {
        reader: ArchiveReadId(id),
        read: r.read,
        complete: r.done != 0,
    }
}
