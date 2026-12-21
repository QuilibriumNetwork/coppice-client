//! Permissionless ciphertext replication: content-addressed publications, bounded repair,
//! local arrival streams and storage/admission interfaces. Gossip is not membership finality.
use crate::{
    answer_fetch,
    codec::{wire_struct, Wire, MAX_WIRE},
    crypto,
    model::Record,
    DeliveryConfig, DeliveryPage, DeliveryRegistration, Error, Fetch, FetchKind, Id, Outbound,
    Result, Transport,
};
use std::collections::{BTreeMap, BTreeSet};
/// Opaque publication without any upload/retrieval bearer capability or member identity.
/// Index metadata is an untrusted claim. Distinct claims for one ciphertext have distinct
/// publication IDs so a malicious first claim cannot overwrite its valid index placement.
#[derive(Clone)]
pub struct Publication {
    /// Opaque group route.
    pub group: Id,
    /// Immutable encrypted protocol record ID.
    pub ciphertext: Id,
    /// Opaque lookup index.
    pub selector: Id,
    /// Optional group mailbox index.
    pub mailbox: Option<Id>,
    /// Opaque dependency selectors or IDs.
    pub dependencies: Vec<Id>,
    /// Optional shared retention bucket.
    pub retention: Option<Id>,
    /// Endpoint-encrypted canonical record. Servers have no decryption keys.
    pub bytes: Vec<u8>,
}
wire_struct!(Publication {
    group,
    ciphertext,
    selector,
    mailbox,
    dependencies,
    retention,
    bytes
});
impl Publication {
    /// Remove bearer authorization before replication. This does not certify group admission;
    /// endpoint authentication and local resource/admission policy remain mandatory boundaries.
    pub fn from_outbound(out: &Outbound) -> Result<Self> {
        let r = Record::decode(&out.bytes)?;
        r.validate(&r.group)?;
        let p = Self {
            group: r.group,
            ciphertext: out.id,
            selector: out.selector,
            mailbox: out.mailbox,
            dependencies: out.dependencies.clone(),
            retention: out.retention,
            bytes: out.bytes.clone(),
        };
        p.validate()?;
        Ok(p)
    }
    /// Hash the complete publication, including its opaque index claims.
    pub fn id(&self) -> Id {
        crypto::hash(b"replicated publication/1", &[&self.encode()])
    }
    /// Canonical bounded object-transfer bytes; never includes the client's bearer token.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(self.encode())
    }
    /// Parse and validate content addressing and protocol framing, without decrypting anything.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let p = Self::decode(bytes)?;
        p.validate()?;
        Ok(p)
    }
    fn validate(&self) -> Result<()> {
        let r = Record::decode(&self.bytes)?;
        r.validate(&self.group)?;
        if r.id() != self.ciphertext
            || self.dependencies.len() > 8192
            || self.encode().len() > MAX_WIRE
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
    /// Small gossipsub announcement. Transfer large objects through bounded request/response.
    pub fn announcement(&self) -> Announcement {
        Announcement {
            group: self.group,
            publication: self.id(),
            bytes: self.encode().len() as u32,
        }
    }
    /// Split an immutable object into request/response frames below normal gossip limits.
    pub fn chunks(&self) -> Result<Vec<ReplicaChunk>> {
        let bytes = self.to_bytes()?;
        let id = self.id();
        let total = bytes.len() as u32;
        Ok(bytes
            .chunks(CHUNK_BYTES)
            .enumerate()
            .map(|(index, b)| ReplicaChunk {
                publication: id,
                total,
                index: index as u32,
                bytes: b.to_vec(),
            })
            .collect())
    }
}
/// Size-bounded announcement suitable for a permissionless gossipsub mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// Opaque group route; does not identify a member.
    pub group: Id,
    /// Hash of the complete publication, not just its ciphertext.
    pub publication: Id,
    /// Exact object-transfer size; bounded before requesting allocation.
    pub bytes: u32,
}
wire_struct!(Announcement {
    group,
    publication,
    bytes
});
impl Announcement {
    /// Encode the short announcement, independent of server/member peer identities.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded announcement and reject unsupported object sizes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 68 {
            return Err(Error::Malformed);
        }
        let a = Self::decode(bytes)?;
        if a.bytes == 0 || a.bytes as usize > MAX_WIRE {
            return Err(Error::Limit);
        }
        Ok(a)
    }
    /// Stable gossipsub message ID; duplicate publication announcements collapse across peers.
    pub fn message_id(&self) -> Id {
        crypto::hash(b"publication announcement/1", &[&self.encode()])
    }
}
/// Maximum payload in each repair/transfer frame; large records never require large gossip.
pub const CHUNK_BYTES: usize = 32 * 1024;
/// One untrusted object-transfer frame. Only complete content-addressed objects are admitted.
#[derive(Clone)]
pub struct ReplicaChunk {
    /// Requested publication hash.
    pub publication: Id,
    /// Exact complete transfer length.
    pub total: u32,
    /// Zero-based chunk number.
    pub index: u32,
    /// Ciphertext fragment, at most `CHUNK_BYTES`.
    pub bytes: Vec<u8>,
}
wire_struct!(ReplicaChunk {
    publication,
    total,
    index,
    bytes
});
impl ReplicaChunk {
    /// Encode a transfer frame; hosts carry this in libp2p request/response.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(self.encode())
    }
    /// Decode a bounded frame before allocating a partial-object buffer.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CHUNK_BYTES + 44 {
            return Err(Error::Limit);
        }
        let c = Self::decode(bytes)?;
        c.validate()?;
        Ok(c)
    }
    fn validate(&self) -> Result<()> {
        let total = self.total as usize;
        let start = (self.index as usize)
            .checked_mul(CHUNK_BYTES)
            .ok_or(Error::Limit)?;
        if total == 0
            || total > MAX_WIRE
            || start >= total
            || self.bytes.len() != CHUNK_BYTES.min(total - start)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}
struct Partial {
    announcement: Announcement,
    started: u64,
    chunks: BTreeMap<u32, Vec<u8>>,
}
/// Bounded repair assembler. Only explicitly requested objects may allocate staging buffers.
/// Restart may discard partial ciphertexts; no consumed endpoint key is involved.
pub struct RepairBuffer {
    objects: BTreeMap<Id, Partial>,
    max_bytes: usize,
    max_objects: usize,
    bytes: usize,
    now: u64,
}
impl RepairBuffer {
    /// Set aggregate memory/object limits independently of peer count (Sybil-safe resource bounds).
    pub fn new(max_bytes: usize, max_objects: usize) -> Result<Self> {
        if max_bytes == 0 || max_objects == 0 {
            return Err(Error::Limit);
        }
        Ok(Self {
            objects: BTreeMap::new(),
            max_bytes,
            max_objects,
            bytes: 0,
            now: 0,
        })
    }
    /// Reserve one announced object. Repeated announcements do not reset its local timeout.
    pub fn request(&mut self, a: Announcement, now: u64) -> Result<()> {
        Announcement::from_bytes(&a.to_bytes())?;
        if a.bytes as usize > self.max_bytes {
            return Err(Error::Limit);
        }
        self.clock(now)?;
        if let Some(p) = self.objects.get(&a.publication) {
            return if p.announcement == a {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if self.objects.len() >= self.max_objects {
            return Err(Error::Limit);
        }
        self.objects.insert(
            a.publication,
            Partial {
                announcement: a,
                started: now,
                chunks: BTreeMap::new(),
            },
        );
        Ok(())
    }
    /// Accept duplicate/reordered fragments. A completed object is hash-checked and decoded
    /// before return; a conflicting fragment cannot replace one already staged.
    pub fn push(&mut self, c: ReplicaChunk) -> Result<Option<Publication>> {
        c.validate()?;
        let p = self
            .objects
            .get_mut(&c.publication)
            .ok_or(Error::Unauthorized)?;
        if p.announcement.bytes != c.total {
            return Err(Error::Conflict);
        }
        if let Some(old) = p.chunks.get(&c.index) {
            return if *old == c.bytes {
                Ok(None)
            } else {
                Err(Error::Conflict)
            };
        }
        if self.bytes + c.bytes.len() > self.max_bytes {
            return Err(Error::Limit);
        }
        self.bytes += c.bytes.len();
        p.chunks.insert(c.index, c.bytes);
        if p.chunks.len() != (c.total as usize).div_ceil(CHUNK_BYTES) {
            return Ok(None);
        }
        let p = self.objects.remove(&c.publication).ok_or(Error::State)?;
        let mut bytes = Vec::with_capacity(c.total as usize);
        for chunk in p.chunks.values() {
            bytes.extend_from_slice(chunk)
        }
        self.bytes -= bytes.len();
        let publication = Publication::from_bytes(&bytes)?;
        if publication.id() != c.publication || publication.group != p.announcement.group {
            return Err(Error::Crypto);
        }
        Ok(Some(publication))
    }
    /// Drop timed-out partial transfers according to local time, never remote timestamps.
    pub fn expire(&mut self, now: u64, timeout: u64) -> Result<usize> {
        self.clock(now)?;
        let before = self.objects.len();
        self.objects.retain(|_, p| {
            if now.saturating_sub(p.started) >= timeout {
                self.bytes -= p.chunks.values().map(Vec::len).sum::<usize>();
                false
            } else {
                true
            }
        });
        Ok(before - self.objects.len())
    }
    fn clock(&mut self, now: u64) -> Result<()> {
        if now < self.now {
            return Err(Error::Conflict);
        }
        self.now = now;
        Ok(())
    }
}
/// Server-local storage quotas, enforced atomically by the store rather than by peer identity.
#[derive(Clone)]
pub struct ReplicaLimits {
    /// Maximum live publications, including alternative index claims.
    pub objects: usize,
    /// Maximum aggregate canonical object bytes.
    pub bytes: u64,
    /// Maximum live publications for one group, independent of connected peer count.
    pub objects_per_group: usize,
    /// Maximum canonical bytes charged to any one group.
    pub bytes_per_group: u64,
    /// Maximum simultaneous metadata placements for the same group/ciphertext ID.
    /// Bounds hostile variants; it cannot guarantee availability against quota exhaustion.
    pub variants_per_ciphertext: usize,
}
impl Default for ReplicaLimits {
    fn default() -> Self {
        Self {
            objects: 100_000,
            bytes: 1024 * 1024 * 1024,
            objects_per_group: 100_000,
            bytes_per_group: 1024 * 1024 * 1024,
            variants_per_ciphertext: 16,
        }
    }
}
/// A paged inventory used for periodic reconciliation after a partition or missed gossip.
/// Start another round from `None` after completion: insertions below a prior cursor must not
/// be assumed absent forever. Publication IDs are portable; mailbox offsets are replica-local.
pub struct InventoryPage {
    /// Sorted publication IDs after the supplied cursor.
    pub ids: Vec<Id>,
    /// Last examined ID; `None` marks the end of this round.
    pub next: Option<Id>,
}
/// A retained publication and the server's own first-acceptance time.
pub struct RetainedPublication {
    /// Complete opaque publication.
    pub publication: Publication,
    /// Local timestamp; remote peers cannot extend a lease by resending an object.
    pub accepted_at: u64,
}
/// Persistent delivery storage boundary. Inserts must atomically enforce quotas, deduplicate
/// publication IDs, preserve alternative index claims, append each publication to a mailbox
/// once, and enqueue its announcement for publication. No protocol decryption is required.
pub trait ReplicaStore {
    /// Last durable local retention timestamp. Keep it across restart and reject clock rewind.
    fn retention_clock(&self) -> Result<u64>;
    /// Atomically advance the local retention timestamp; remote timestamps cannot set it.
    fn advance_retention_clock(&mut self, now: u64) -> Result<()>;
    /// Stable identity of this local arrival stream, persisted over ordinary restart.
    fn stream_id(&self) -> Result<Id>;
    /// Locally configured trust/access metadata; never sent in public replication frames.
    fn configure(&mut self, config: &DeliveryConfig) -> Result<()>;
    /// Page signed owner ancestry independently of ciphertext GC. Custom stores supporting
    /// compact owner checkpoints must retain these authenticated edges durably.
    fn owner_update_page(
        &self,
        _group: Id,
        _previous: Id,
        _limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        Err(Error::State)
    }
    /// Read the local group configuration.
    fn group(&self, id: Id) -> Result<Option<DeliveryConfig>>;
    /// Resolve a client's shared retrieval token locally.
    fn group_for_capability(&self, capability: Id) -> Result<Option<DeliveryConfig>>;
    /// Current locally verified live-upload registration.
    fn registration(&self, group: Id) -> Result<Option<DeliveryRegistration>>;
    /// Persist a verified registration atomically. Conflicting same-sequence heads fail closed.
    fn register(&mut self, registration: &DeliveryRegistration) -> Result<()>;
    /// Atomically insert or idempotently acknowledge a publication within resource quotas.
    fn insert(&mut self, object: &Publication, now: u64, limits: &ReplicaLimits) -> Result<bool>;
    /// Insert a locally authorized live mailbox publication and optionally record its wake.
    /// Stores providing wakes must commit the wake and the publication atomically.
    fn insert_with_wake(
        &mut self,
        object: &Publication,
        now: u64,
        limits: &ReplicaLimits,
        _scope: Id,
    ) -> Result<bool> {
        self.insert(object, now, limits)
    }
    /// Return whether a local retention tombstone forbids repairing this publication again.
    fn is_retired(&self, id: Id) -> Result<bool>;
    /// Read one bounded transfer chunk. Persistent stores should override this to avoid
    /// materializing an entire large object for every request.
    fn transfer_chunk(&self, id: Id, index: u32) -> Result<ReplicaChunk> {
        self.object(id)?
            .ok_or(Error::Missing(id))?
            .publication
            .chunks()?
            .into_iter()
            .nth(index as usize)
            .ok_or(Error::Malformed)
    }
    /// Read one canonical object by publication ID.
    fn object(&self, id: Id) -> Result<Option<RetainedPublication>>;
    /// Lookup ciphertext IDs, opaque selectors or retention buckets, scoped to the group.
    fn lookup(&self, group: Id, selector: Id) -> Result<Vec<Vec<u8>>>;
    /// Read a bounded local mailbox page.
    fn mailbox(&self, group: Id, mailbox: Id, after: u64, limit: usize) -> Result<DeliveryPage>;
    /// Scan live content addresses for reconciliation, with at most `limit` IDs.
    fn inventory(&self, group: Id, after: Option<Id>, limit: usize) -> Result<InventoryPage>;
    /// Durable announcement outbox. Failed gossip may retry the same message ID.
    fn announcements(&self, limit: usize) -> Result<Vec<Announcement>>;
    /// Acknowledge that the host accepted an announcement for gossip. This is not a delivery
    /// guarantee; periodic inventory reconciliation remains necessary.
    fn acknowledge_announcement(&mut self, id: Id) -> Result<()>;
    /// Delete unretained objects and persist local tombstones to prevent resurrection on repair.
    fn retire(&mut self, ids: &[Id]) -> Result<usize>;
}
/// Local permissionless-admission hook for fees, work proofs or operator resource policy.
/// A peer ID is never authority for group membership, and no sender-account token is required.
pub trait ReplicaAdmission {
    /// Apply local, nonidentifying resource/admission policy before persistent insertion.
    fn admit(&mut self, object: &Publication) -> Result<()>;
}
/// Admit well-framed ciphertext within store quotas. It does not claim to authenticate a group
/// author: endpoints authenticate encrypted protocol content after receipt.
pub struct QuotaAdmission;
impl ReplicaAdmission for QuotaAdmission {
    fn admit(&mut self, _: &Publication) -> Result<()> {
        Ok(())
    }
}
/// Self-hostable server core. Any peer may announce/transfer objects; endpoint authorization,
/// local storage admission and membership finality remain separate boundaries.
pub struct ReplicaServer<S: ReplicaStore, P: ReplicaAdmission = QuotaAdmission> {
    store: S,
    policy: P,
    limits: ReplicaLimits,
    now: u64,
}
impl<S: ReplicaStore, P: ReplicaAdmission> ReplicaServer<S, P> {
    /// Attach persistent storage and a local admission policy. No server allowlist is imposed.
    pub fn new(store: S, policy: P, limits: ReplicaLimits) -> Self {
        Self {
            store,
            policy,
            limits,
            now: 0,
        }
    }
    /// Set a monotonic local timestamp for retention; remote timestamps are never trusted.
    pub fn tick(&mut self, now: u64) -> Result<()> {
        if now < self.now || now < self.store.retention_clock()? {
            return Err(Error::Conflict);
        }
        self.store.advance_retention_clock(now)?;
        self.now = now;
        Ok(())
    }
    /// Access server storage for reconciliation, service operation and application backup policy.
    pub fn storage(&self) -> &S {
        &self.store
    }
    /// Recover the backing store at shutdown.
    pub fn into_store(self) -> S {
        self.store
    }
    /// Serve the same bounded opaque RPC used by `RemoteDelivery`.
    pub fn handle(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        crate::transport::handle_delivery_rpc(self, request)
    }
    /// Configure this server to serve a group. The bootstrap capability is never gossiped.
    pub fn configure(&mut self, config: &DeliveryConfig) -> Result<()> {
        self.store.configure(config)
    }
    /// Admit a complete replicated object from any peer. Replays do not refresh retention.
    pub fn ingest(&mut self, object: Publication) -> Result<bool> {
        object.validate()?;
        self.policy.admit(&object)?;
        let record = Record::decode(&object.bytes)?;
        if record.kind == 24 {
            let mut config = self.store.group(object.group)?.ok_or(Error::Unauthorized)?;
            config.apply_owner_record(&record)?;
            self.store.configure(&config)?;
        }
        self.store.insert(
            &object,
            self.now.max(self.store.retention_clock()?),
            &self.limits,
        )
    }
    /// Complete one chunked peer transfer; an incomplete transfer makes no persistent change.
    pub fn receive_chunk(
        &mut self,
        buffer: &mut RepairBuffer,
        chunk: ReplicaChunk,
    ) -> Result<bool> {
        match buffer.push(chunk)? {
            Some(p) => self.ingest(p),
            None => Ok(false),
        }
    }
    /// Return bounded transfer chunks for a publication advertised in reconciliation/gossip.
    pub fn transfer(&self, id: Id) -> Result<Vec<ReplicaChunk>> {
        self.store
            .object(id)?
            .ok_or(Error::Missing(id))?
            .publication
            .chunks()
    }
    /// Keep the dependency closure of roots plus all objects younger than the minimum horizon.
    /// Roots and dependencies are group-scoped. Local retirement never becomes a global delete.
    pub fn collect(&mut self, group: Id, roots: &[Id], minimum_age: u64) -> Result<usize> {
        struct CollectMeta {
            ciphertext: Id,
            selector: Id,
            retention: Option<Id>,
            dependencies: Vec<Id>,
            accepted_at: u64,
        }
        let now = self.now.max(self.store.retention_clock()?);
        let mut all = BTreeMap::new();
        let mut after = None;
        loop {
            let page = self.store.inventory(group, after, 256)?;
            for id in page.ids {
                if let Some(p) = self.store.object(id)? {
                    all.insert(
                        id,
                        CollectMeta {
                            ciphertext: p.publication.ciphertext,
                            selector: p.publication.selector,
                            retention: p.publication.retention,
                            dependencies: p.publication.dependencies,
                            accepted_at: p.accepted_at,
                        },
                    );
                }
            }
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let mut indexes: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        let mut pending = roots.to_vec();
        for (id, p) in &all {
            for key in [
                Some(*id),
                Some(p.ciphertext),
                Some(p.selector),
                p.retention,
            ]
            .into_iter()
            .flatten()
            {
                indexes.entry(key).or_default().insert(*id);
            }
            if now.saturating_sub(p.accepted_at) < minimum_age {
                pending.push(*id)
            }
        }
        let mut keep = BTreeSet::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = pending.pop() {
            if !seen.insert(key) {
                continue;
            }
            for id in indexes.get(&key).into_iter().flatten() {
                if keep.insert(*id) {
                    pending.extend(all[id].dependencies.iter().copied());
                }
            }
        }
        self.store.retire(
            &all.keys()
                .filter(|id| !keep.contains(*id))
                .copied()
                .collect::<Vec<_>>(),
        )
    }
}
impl<S: ReplicaStore, P: ReplicaAdmission> Transport for ReplicaServer<S, P> {
    fn published_head(&mut self, request: &Fetch) -> Result<Option<crate::FinalityCertificate>> {
        let group = self.store.group(request.selector)?;
        crate::transport::check_head_query(group.as_ref(), request)?;
        Ok(self
            .store
            .registration(request.selector)?
            .map(|r| r.certificate))
    }
    fn owner_update_page(
        &mut self,
        request: &Fetch,
        previous: Id,
        limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        let config = self
            .store
            .group_for_capability(request.authorization)?
            .ok_or(Error::Unauthorized)?;
        crate::transport::validate_owner_query(&config, request)?;
        self.store.owner_update_page(config.group, previous, limit)
    }
    fn owner_updates(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>> {
        let config = self
            .store
            .group_for_capability(request.authorization)?
            .ok_or(Error::Unauthorized)?;
        crate::transport::validate_owner_query(&config, request)?;
        crate::authority::rotation::transitions(&config.authority_key)
    }
    fn poll_scoped(
        &mut self,
        mailbox: &Fetch,
        cursors: &BTreeMap<Id, u64>,
        limit: usize,
    ) -> Result<crate::ScopedDeliveryPage> {
        let stream = self.store.stream_id()?;
        Ok(crate::ScopedDeliveryPage {
            stream,
            page: self.poll(mailbox, *cursors.get(&stream).unwrap_or(&0), limit)?,
        })
    }
    fn stream_id(&mut self) -> Result<Id> {
        self.store.stream_id()
    }
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        let config = self
            .store
            .group(r.certificate.group)?
            .ok_or(Error::Unauthorized)?;
        r.certificate.verify(&config.authority_key, &config.group)?;
        if crypto::hash(b"live delivery capability", &[&r.capability])
            != r.certificate.delivery_commit
        {
            return Err(Error::Unauthorized);
        }
        self.store.register(r)
    }
    fn put(&mut self, out: &Outbound) -> Result<()> {
        let p = Publication::from_outbound(out)?;
        let config = self.store.group(p.group)?.ok_or(Error::Unauthorized)?;
        if p.mailbox
            .is_some_and(|m| m != crypto::hash(b"shared inbox", &[&config.control_capability]))
        {
            return Err(Error::Unauthorized);
        }
        if self.store.object(p.id())?.is_some() {
            return Ok(());
        }
        let r = Record::decode(&p.bytes)?;
        if [3, 4, 7].contains(&r.kind) {
            let registration = self
                .store
                .registration(p.group)?
                .ok_or(Error::Unauthorized)?;
            if registration.capability != out.authorization
                || registration.certificate.checkpoint != r.era
            {
                return Err(Error::Unauthorized);
            }
            if r.kind == 3 && p.mailbox.is_some() {
                self.policy.admit(&p)?;
                self.store.insert_with_wake(
                    &p,
                    self.now.max(self.store.retention_clock()?),
                    &self.limits,
                    registration.wake_scope(),
                )?;
                return Ok(());
            }
        } else if out.authorization != config.control_capability {
            return Err(Error::Unauthorized);
        }
        self.ingest(p)?;
        Ok(())
    }
    fn fetch(&mut self, r: &Fetch) -> Result<Vec<Vec<u8>>> {
        let config = self
            .store
            .group_for_capability(r.authorization)?
            .ok_or(Error::Unauthorized)?;
        if let FetchKind::RosterProof { group, .. } | FetchKind::RosterSearch { group, .. } = r.kind
        {
            if group != config.group {
                return Err(Error::Unauthorized);
            }
        }
        answer_fetch(r, |id| self.store.lookup(config.group, id))
    }
    fn fetch_batch(&mut self, requests: &[Fetch]) -> Result<Vec<Vec<Vec<u8>>>> {
        if requests.len() > 256 {
            return Err(Error::Limit);
        }
        let mut bytes = 4usize;
        let mut result = Vec::new();
        for request in requests {
            let records = self.fetch(request)?;
            bytes = bytes
                .checked_add(4 + records.iter().map(|r| 4 + r.len()).sum::<usize>())
                .ok_or(Error::Limit)?;
            if bytes > MAX_WIRE {
                return Err(Error::Limit);
            }
            result.push(records)
        }
        Ok(result)
    }
    fn poll(&mut self, r: &Fetch, after: u64, limit: usize) -> Result<DeliveryPage> {
        let config = self
            .store
            .group_for_capability(r.authorization)?
            .ok_or(Error::Unauthorized)?;
        if r.kind != FetchKind::Object
            || r.selector != crypto::hash(b"shared inbox", &[&config.control_capability])
        {
            return Err(Error::Unauthorized);
        }
        self.store.mailbox(config.group, r.selector, after, limit)
    }
}
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteReplicaStore;

/// Shared server-mesh topic. Endpoint identities must never be used as topic labels.
pub const REPLICA_GOSSIP_TOPIC: &str = "/coppice/announcements/1";
/// libp2p request/response protocol ID for bounded inventories and object chunks.
pub const REPLICA_REQUEST_PROTOCOL: &str = "/coppice/replication/1";
/// Content-based gossipsub message ID; independent of peer identity and arrival ordering.
pub fn gossip_message_id(bytes: &[u8]) -> Id {
    crypto::hash(b"publication announcement/1", &[bytes])
}
/// Runtime-independent libp2p host boundary. Peer handles denote servers, never group members.
/// Use an event-loop/worker bridge for async swarms; the library never owns a transport key.
pub trait ReplicaNetwork {
    /// Publish a short announcement on the shared server mesh. Success means accepted by the
    /// local network host, not delivered to every replica.
    fn publish(&mut self, topic: &str, message_id: Id, bytes: &[u8]) -> Result<()>;
    /// Exchange bounded opaque peer RPC bytes using `REPLICA_REQUEST_PROTOCOL`. Enforce a
    /// `CHUNK_BYTES + 256` response limit in the host before allocating its complete body.
    fn exchange(&mut self, peer: &[u8], protocol: &str, request: &[u8]) -> Result<Vec<u8>>;
}
struct PeerFrame {
    kind: u8,
    body: Vec<u8>,
}
wire_struct!(PeerFrame { kind, body });
struct InventoryQuery {
    group: Id,
    after: Option<Id>,
    limit: u32,
}
wire_struct!(InventoryQuery {
    group,
    after,
    limit
});
struct InventoryReply {
    group: Id,
    ids: Vec<Id>,
    next: Option<Id>,
}
wire_struct!(InventoryReply { group, ids, next });
struct ChunkQuery {
    id: Id,
    index: u32,
}
wire_struct!(ChunkQuery { id, index });
/// One reconciliation step. Continue from `next`, then periodically start a new round from
/// `None`. Local expiry/admission policy can intentionally differ between independent servers.
pub struct ReconcileProgress {
    /// Last examined content address, or end of this round.
    pub next: Option<Id>,
    /// Complete objects newly stored in this step.
    pub inserted: usize,
    /// Actual peer response bytes, including canonical padding.
    pub downloaded: usize,
    /// Peer request count, including chunk transfers.
    pub requests: usize,
}
impl<S: ReplicaStore, P: ReplicaAdmission> ReplicaServer<S, P> {
    /// Process a gossipsub announcement and fetch its immutable publication from its relay.
    /// The host supplies only the relay handle and received bytes; chunking, duplicate checks,
    /// content verification and persistent insertion are internal. Missing objects may be
    /// retried through another relay or periodic `reconcile` without any endpoint state reset.
    pub fn receive_announcement(
        &mut self,
        network: &mut impl ReplicaNetwork,
        peer: &[u8],
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<ReconcileProgress> {
        let a = Announcement::from_bytes(bytes)?;
        if peer.is_empty() || peer.len() > 256 {
            return Err(Error::Limit);
        }
        let mut progress = ReconcileProgress {
            next: None,
            inserted: 0,
            downloaded: 0,
            requests: 0,
        };
        if self.store.object(a.publication)?.is_some() || self.store.is_retired(a.publication)? {
            return Ok(progress);
        }
        let count = (a.bytes as usize).div_ceil(CHUNK_BYTES);
        if a.bytes as usize + count * 256 > max_bytes {
            return Err(Error::Limit);
        }
        let mut buffer = RepairBuffer::new(a.bytes as usize, 1)?;
        buffer.request(a.clone(), self.now)?;
        for index in 0..count {
            let request = crate::codec::rpc_encode(
                &PeerFrame {
                    kind: 1,
                    body: ChunkQuery {
                        id: a.publication,
                        index: index as u32,
                    }
                    .encode(),
                }
                .encode(),
            )?;
            let response = network.exchange(peer, REPLICA_REQUEST_PROTOCOL, &request)?;
            if response.len() > CHUNK_BYTES + 256 {
                return Err(Error::Limit);
            }
            progress.requests += 1;
            progress.downloaded = progress
                .downloaded
                .checked_add(response.len())
                .ok_or(Error::Limit)?;
            if progress.downloaded > max_bytes {
                return Err(Error::Limit);
            }
            let frame = PeerFrame::decode(crate::codec::rpc_decode(&response)?)?;
            if frame.kind != 1 {
                return Err(Error::Malformed);
            }
            let chunk = ReplicaChunk::from_bytes(&frame.body)?;
            if chunk.publication != a.publication
                || chunk.total != a.bytes
                || chunk.index != index as u32
            {
                return Err(Error::Crypto);
            }
            if let Some(object) = buffer.push(chunk)? {
                progress.inserted = usize::from(self.ingest(object)?);
            }
        }
        Ok(progress)
    }
    /// Publish a bounded durable announcement outbox. Lost gossip is repaired through inventory;
    /// it is never treated as a proof of global consistency or membership authorization.
    pub fn publish_pending(
        &mut self,
        network: &mut impl ReplicaNetwork,
        limit: usize,
    ) -> Result<usize> {
        let pending = self.store.announcements(limit)?;
        let mut sent = 0;
        for a in pending {
            network.publish(REPLICA_GOSSIP_TOPIC, a.message_id(), &a.to_bytes())?;
            self.store.acknowledge_announcement(a.publication)?;
            sent += 1;
        }
        Ok(sent)
    }
    /// Process unauthenticated server peer RPCs. Only ciphertext objects/inventories are served;
    /// local group capabilities, registrations and endpoint state never enter these responses.
    pub fn handle_peer(&self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > 256 {
            return Err(Error::Limit);
        }
        let frame = PeerFrame::decode(crate::codec::rpc_decode(request)?)?;
        let body = match frame.kind {
            0 => {
                let q = InventoryQuery::decode(&frame.body)?;
                let page = self.store.inventory(q.group, q.after, q.limit as usize)?;
                InventoryReply {
                    group: q.group,
                    ids: page.ids,
                    next: page.next,
                }
                .encode()
            }
            1 => {
                let q = ChunkQuery::decode(&frame.body)?;
                self.store.transfer_chunk(q.id, q.index)?.to_bytes()?
            }
            _ => return Err(Error::Malformed),
        };
        crate::codec::rpc_encode(
            &PeerFrame {
                kind: frame.kind,
                body,
            }
            .encode(),
        )
    }
    /// Repair one bounded inventory page from any server. Every object is content-checked;
    /// metadata variants cannot overwrite a valid earlier placement. No peer vote is counted.
    pub fn reconcile(
        &mut self,
        network: &mut impl ReplicaNetwork,
        peer: &[u8],
        group: Id,
        after: Option<Id>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<ReconcileProgress> {
        if limit == 0 || limit > 256 || peer.is_empty() || peer.len() > 256 {
            return Err(Error::Limit);
        }
        let mut progress = ReconcileProgress {
            next: after,
            inserted: 0,
            downloaded: 0,
            requests: 0,
        };
        let mut call =
            |kind: u8, body: Vec<u8>, progress: &mut ReconcileProgress| -> Result<Vec<u8>> {
                let request = crate::codec::rpc_encode(&PeerFrame { kind, body }.encode())?;
                let response = network.exchange(peer, REPLICA_REQUEST_PROTOCOL, &request)?;
                if response.len() > CHUNK_BYTES + 256 {
                    return Err(Error::Limit);
                }
                progress.requests += 1;
                progress.downloaded = progress
                    .downloaded
                    .checked_add(response.len())
                    .ok_or(Error::Limit)?;
                if progress.downloaded > max_bytes {
                    return Err(Error::Limit);
                }
                let response = PeerFrame::decode(crate::codec::rpc_decode(&response)?)?;
                if response.kind != kind {
                    return Err(Error::Malformed);
                }
                Ok(response.body)
            };
        let page = InventoryReply::decode(&call(
            0,
            InventoryQuery {
                group,
                after,
                limit: limit as u32,
            }
            .encode(),
            &mut progress,
        )?)?;
        if page.group != group
            || page.ids.len() > limit
            || !page.ids.windows(2).all(|p| p[0] < p[1])
            || page
                .ids
                .first()
                .is_some_and(|id| after.is_some_and(|a| *id <= a))
            || page.next.is_some_and(|next| Some(&next) != page.ids.last())
        {
            return Err(Error::Malformed);
        }
        for id in page.ids {
            if self.store.object(id)?.is_none() && !self.store.is_retired(id)? {
                let first = ReplicaChunk::from_bytes(&call(
                    1,
                    ChunkQuery { id, index: 0 }.encode(),
                    &mut progress,
                )?)?;
                if first.publication != id {
                    return Err(Error::Crypto);
                }
                let remaining = (first.total as usize).div_ceil(CHUNK_BYTES) - 1;
                if progress.downloaded
                    + (first.total as usize).saturating_sub(first.bytes.len())
                    + remaining * 128
                    > max_bytes
                {
                    return Ok(progress);
                }
                let mut buffer = RepairBuffer::new(MAX_WIRE, 1)?;
                buffer.request(
                    Announcement {
                        group,
                        publication: id,
                        bytes: first.total,
                    },
                    self.now,
                )?;
                let mut complete = buffer.push(first)?;
                for index in 1..=remaining {
                    let chunk = ReplicaChunk::from_bytes(&call(
                        1,
                        ChunkQuery {
                            id,
                            index: index as u32,
                        }
                        .encode(),
                        &mut progress,
                    )?)?;
                    if chunk.publication != id || chunk.index != index as u32 {
                        return Err(Error::Crypto);
                    }
                    complete = buffer.push(chunk)?;
                }
                if self.ingest(complete.ok_or(Error::Malformed)?)? {
                    progress.inserted += 1
                }
            }
            progress.next = Some(id);
        }
        progress.next = page.next;
        Ok(progress)
    }
}
