//! Trusted local enrollment coordinator. Never install this database on a relay.
use super::*;
use crate::{JoinRequest, Snapshot, Store};
use std::collections::BTreeMap;
use zeroize::Zeroizing;
/// Resource bounds for a private enrollment coordinator. Exhausted lease/deduplication
/// records require a new independently scoped coordinator, never automatic eviction.
#[derive(Clone)]
pub struct EnrollmentLimits {
    /// Total signed offers retained, including permanently leased offers.
    pub offers: usize,
    /// Total accepted queue identities, including acknowledged retry tombstones.
    pub records: usize,
    /// Maximum encoded private snapshot size (at most 8 MiB).
    pub bytes: usize,
}
impl Default for EnrollmentLimits {
    fn default() -> Self {
        Self {
            offers: 1024,
            records: 4096,
            bytes: 8 * 1024 * 1024,
        }
    }
}
struct OfferRow {
    member: Id,
    bytes: Vec<u8>,
    work: Option<Id>,
}
wire_struct!(OfferRow {
    member,
    bytes,
    work
});
struct QueueRow {
    recipient: Id,
    kind: u8,
    bytes: Vec<u8>,
}
wire_struct!(QueueRow {
    recipient,
    kind,
    bytes
});
struct State {
    magic: [u8; 8],
    group: Id,
    offers: BTreeMap<Id, OfferRow>,
    leases: BTreeMap<(Id, Id), Id>,
    queue: BTreeMap<Id, QueueRow>,
    accepted: BTreeSet<Id>,
    cancelled: BTreeSet<Id>,
}
wire_struct!(State {
    magic,
    group,
    offers,
    leases,
    queue,
    accepted,
    cancelled
});
// Development coordinator snapshots predating explicit cancellation.
struct StateV1 {
    magic: [u8; 8],
    group: Id,
    offers: BTreeMap<Id, OfferRow>,
    leases: BTreeMap<(Id, Id), Id>,
    queue: BTreeMap<Id, QueueRow>,
    accepted: BTreeSet<Id>,
}
wire_struct!(StateV1 {
    magic,
    group,
    offers,
    leases,
    queue,
    accepted
});
/// A private ready-to-forward queue item. Authenticate the destination independently;
/// never publish the recipient identity or these bytes through public gossip.
#[derive(Clone)]
pub enum PrivateEnrollment {
    /// Publisher instruction, verified by `Driver::execute_inventory_work`.
    Work(InventoryWork),
    /// Receiving material, consumed by `Driver::accept_inventory`.
    Delivery(EnrollmentDelivery),
}
impl PrivateEnrollment {
    /// Stable queue/acknowledgment identity.
    pub fn id(&self) -> Id {
        let (kind, bytes) = self.parts();
        crypto::hash(b"private enrollment queue/1", &[&[kind], &bytes])
    }
    /// Independently authenticated private destination.
    pub fn recipient(&self) -> Id {
        match self {
            Self::Work(w) => w.recipient(),
            Self::Delivery(d) => d.recipient,
        }
    }
    fn parts(&self) -> (u8, Vec<u8>) {
        match self {
            Self::Work(w) => (0, w.to_private_bytes()),
            Self::Delivery(d) => (1, d.to_private_bytes()),
        }
    }
    /// Opaque private transport bytes, including their message type.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        let (kind, bytes) = self.parts();
        let mut out = vec![kind];
        out.extend_from_slice(&bytes);
        out
    }
    /// Decode a bounded private transport message. The receiving driver authenticates it.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.split_first() {
            Some((0, b)) => Ok(Self::Work(InventoryWork::from_private_bytes(b)?)),
            Some((1, b)) => Ok(Self::Delivery(EnrollmentDelivery::from_private_bytes(b)?)),
            _ => Err(Error::Malformed),
        }
    }
}
/// Durable private exchange with permanent one-work offer leases and acknowledged retry
/// tombstones. Hosts store/forward opaque queue items; endpoints authenticate protocol work.
/// Give this a separate encrypted, rollback-witnessed Store on a trusted coordinator device.
pub struct StoredEnrollment<S: Store> {
    store: S,
    limits: EnrollmentLimits,
}
impl<S: Store> StoredEnrollment<S> {
    /// Initialize a new group-scoped private coordinator.
    pub fn create(mut store: S, group: Id, limits: EnrollmentLimits) -> Result<Self> {
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        Self::valid_limits(&limits)?;
        let s = State {
            magic: *b"CoppEn02",
            group,
            offers: BTreeMap::new(),
            leases: BTreeMap::new(),
            queue: BTreeMap::new(),
            accepted: BTreeSet::new(),
            cancelled: BTreeSet::new(),
        };
        store.commit(
            None,
            Snapshot {
                revision: 1,
                bytes: Zeroizing::new(s.encode()),
            },
            &[],
        )?;
        Ok(Self { store, limits })
    }
    /// Reopen the original private coordinator; changing limits never releases old leases.
    pub fn open(store: S, limits: EnrollmentLimits) -> Result<Self> {
        Self::valid_limits(&limits)?;
        let this = Self { store, limits };
        this.load()?;
        Ok(this)
    }
    fn valid_limits(l: &EnrollmentLimits) -> Result<()> {
        if l.offers == 0
            || l.offers > 4096
            || l.records == 0
            || l.records > 65536
            || l.bytes == 0
            || l.bytes > crate::codec::MAX_WIRE
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn load(&self) -> Result<(u64, State)> {
        let snapshot = self.store.load()?.ok_or(Error::State)?;
        if snapshot.bytes.len() > self.limits.bytes {
            return Err(Error::Limit);
        }
        let s = if snapshot.bytes.starts_with(b"CoppEn01") {
            let old = StateV1::decode(&snapshot.bytes)?;
            State {
                magic: *b"CoppEn02",
                group: old.group,
                offers: old.offers,
                leases: old.leases,
                queue: old.queue,
                accepted: old.accepted,
                cancelled: BTreeSet::new(),
            }
        } else {
            State::decode(&snapshot.bytes)?
        };
        if s.magic != *b"CoppEn02"
            || s.offers.len() > self.limits.offers
            || s.accepted.len() > self.limits.records
            || s.leases.len() > s.offers.len()
            || s.queue.len() > s.accepted.len()
            || !s.cancelled.is_subset(&s.accepted)
            || s.queue
                .keys()
                .any(|id| !s.accepted.contains(id) || s.cancelled.contains(id))
        {
            return Err(Error::Limit);
        }
        Ok((snapshot.revision, s))
    }
    fn save(&mut self, rev: u64, s: State) -> Result<()> {
        let bytes = Zeroizing::new(s.encode());
        if bytes.len() > self.limits.bytes
            || s.offers.len() > self.limits.offers
            || s.accepted.len() > self.limits.records
        {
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
    /// Verified group scope for a trusted private-channel adapter.
    pub fn group_id(&self) -> Result<Id> {
        Ok(self.load()?.1.group)
    }
    /// Check known offer/record capacity before beginning a complete ceremony.
    /// Each distinct holder requests a number of future one-use leases; already
    /// unleased offers count toward that requirement. This does not reserve space
    /// against other writers or bypass the snapshot byte bound at later commits.
    pub fn check_capacity(&self, holders: &[(Id, usize)], records: usize) -> Result<()> {
        let (_, s) = self.load()?;
        if holders.is_empty() || holders.len() > 4096 {
            return Err(Error::Limit);
        }
        let mut unique = BTreeSet::new();
        let mut additional = 0usize;
        let mut available = BTreeMap::<Id, usize>::new();
        for row in s.offers.values().filter(|r| r.work.is_none()) {
            *available.entry(row.member).or_default() += 1;
        }
        for (member, count) in holders {
            if *member == [0; 32] || *count == 0 || !unique.insert(*member) {
                return Err(Error::Malformed);
            }
            additional = additional
                .checked_add(count.saturating_sub(*available.get(member).unwrap_or(&0)))
                .ok_or(Error::Limit)?;
        }
        if s.offers.len().checked_add(additional).ok_or(Error::Limit)? > self.limits.offers
            || s.accepted.len().checked_add(records).ok_or(Error::Limit)? > self.limits.records
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    /// Read exact delivery acknowledgments from the witnessed queue. Every ID
    /// must have been enqueued; an unknown ID is never treated as an acknowledgment.
    /// Returns the still-pending IDs in input order. This is trusted local inspection,
    /// not a remote capability to inspect another recipient's inbox.
    pub fn pending_acknowledgments(&self, ids: &[Id]) -> Result<Vec<Id>> {
        if ids.is_empty() || ids.len() > 4096 {
            return Err(Error::Limit);
        }
        let (_, s) = self.load()?;
        let mut unique = BTreeSet::new();
        let mut pending = Vec::new();
        for id in ids {
            if *id == [0; 32]
                || !unique.insert(*id)
                || !s.accepted.contains(id)
                || s.cancelled.contains(id)
            {
                return Err(Error::Unauthorized);
            }
            if s.queue.contains_key(id) {
                pending.push(*id);
            }
        }
        Ok(pending)
    }
    /// Accept authenticated prepublished offers. Signature/group binding is checked here;
    /// deciding whose identity belongs in a ceremony remains application governance.
    /// Re-signing an existing offer cannot release or duplicate its one-use enrollment key.
    pub fn publish_offer(&mut self, offer: &JoinRequest) -> Result<()> {
        let (rev, mut s) = self.load()?;
        offer.offer.validate(&s.group)?;
        let member = offer.device_id();
        let id = crypto::hash(
            b"private enrollment offer/1",
            &[&s.group, &member, &offer.offer.enrollment],
        );
        if s.offers.contains_key(&id) {
            return Ok(());
        }
        s.offers.insert(
            id,
            OfferRow {
                member,
                bytes: offer.to_private_bytes(),
                work: None,
            },
        );
        self.save(rev, s)
    }
    fn enqueue(&mut self, item: PrivateEnrollment) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let id = item.id();
        if s.cancelled.contains(&id) {
            return Err(Error::Unauthorized);
        }
        if s.accepted.contains(&id) {
            return Ok(());
        }
        let (kind, bytes) = item.parts();
        s.accepted.insert(id);
        s.queue.insert(
            id,
            QueueRow {
                recipient: item.recipient(),
                kind,
                bytes,
            },
        );
        self.save(rev, s)
    }
    /// Page ready private messages for one destination. Retry bytes are identical after
    /// restart; acknowledge only after the recipient commits successful processing.
    pub fn pending(
        &self,
        recipient: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<PrivateEnrollment>> {
        if limit == 0 || limit > 64 {
            return Err(Error::Limit);
        }
        self.load()?
            .1
            .queue
            .into_iter()
            .filter(|(id, r)| after.is_none_or(|a| *id > a) && r.recipient == recipient)
            .take(limit)
            .map(|(_, r)| match r.kind {
                0 => Ok(PrivateEnrollment::Work(InventoryWork::from_private_bytes(
                    &r.bytes,
                )?)),
                1 => Ok(PrivateEnrollment::Delivery(
                    EnrollmentDelivery::from_private_bytes(&r.bytes)?,
                )),
                _ => Err(Error::Malformed),
            })
            .collect()
    }
    /// Remove a queue payload after recipient acknowledgment. Its deduplication tombstone
    /// and every offer lease remain, so retries cannot resurrect work or reuse enrollment.
    pub fn acknowledge(&mut self, recipient: Id, id: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if s.cancelled.contains(&id) {
            return Err(Error::Unauthorized);
        }
        if let Some(r) = s.queue.get(&id) {
            if r.recipient != recipient {
                return Err(Error::Unauthorized);
            }
        } else {
            return Ok(());
        }
        s.queue.remove(&id);
        self.save(rev, s)
    }
    /// Retire already accepted queue IDs without recording recipient acceptance.
    /// Unknown IDs are ignored: the owner must independently tombstone the exact
    /// captured output set before calling, including outputs never enqueued.
    /// Leases and retry tombstones remain permanent. Already imported material
    /// is not erased or revoked by this operation.
    pub fn discard_cancelled(&mut self, ids: &[Id]) -> Result<()> {
        if ids.len() > 4096
            || ids.contains(&[0; 32])
            || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
        {
            return Err(Error::Limit);
        }
        let (rev, mut s) = self.load()?;
        let mut changed = false;
        for id in ids {
            if s.queue.remove(id).is_some() {
                changed |= s.cancelled.insert(*id);
            }
        }
        if changed {
            self.save(rev, s)?;
        }
        Ok(())
    }
    /// Inspect the exact immutable lease without consuming another offer.
    /// Only the trusted coordinator may expose it to its authenticated holder.
    pub fn leased_offer(&self, member: Id, work: Id) -> Result<Option<JoinRequest>> {
        let (_, s) = self.load()?;
        s.leases
            .get(&(member, work))
            .map(|id| {
                let row = s.offers.get(id).ok_or(Error::State)?;
                if row.member != member || row.work != Some(work) {
                    return Err(Error::State);
                }
                JoinRequest::from_private_bytes(&row.bytes)
            })
            .transpose()
    }
    /// Recover the witnessed provider for shutdown.
    pub fn into_store(self) -> S {
        self.store
    }
}
impl<S: Store> EnrollmentExchange for StoredEnrollment<S> {
    fn claim_offer(&mut self, member: Id, work: Id) -> Result<JoinRequest> {
        let (rev, mut s) = self.load()?;
        if let Some(id) = s.leases.get(&(member, work)) {
            return JoinRequest::from_private_bytes(&s.offers.get(id).ok_or(Error::State)?.bytes);
        }
        let (id, row) = s
            .offers
            .iter_mut()
            .find(|(_, r)| r.member == member && r.work.is_none())
            .ok_or(Error::Inventory)?;
        row.work = Some(work);
        let offer = JoinRequest::from_private_bytes(&row.bytes)?;
        let id = *id;
        s.leases.insert((member, work), id);
        self.save(rev, s)?;
        Ok(offer)
    }
    fn deliver_work(&mut self, work: &InventoryWork) -> Result<()> {
        self.enqueue(PrivateEnrollment::Work(work.clone()))
    }
    fn deliver(&mut self, delivery: &EnrollmentDelivery) -> Result<()> {
        self.enqueue(PrivateEnrollment::Delivery(delivery.clone()))
    }
}

#[cfg(feature = "fuzzing")]
pub(super) fn fuzz_decode(bytes: &[u8]) {
    let _ = State::decode(bytes);
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    #[test]
    fn old_queue_snapshots_preserve_acks_and_cancellation_never_means_import() {
        let mut q = StoredEnrollment::create(
            crate::MemoryStore::default(),
            [1; 32],
            EnrollmentLimits::default(),
        )
        .unwrap();
        let make = |n| EnrollmentDelivery {
            recipient: [2; 32],
            request: crate::Fetch {
                selector: [n; 32],
                authorization: [9; 32],
                kind: crate::FetchKind::Object,
            },
        };
        let delivered = make(3);
        let acked = make(4);
        let unknown = make(5);
        q.deliver(&delivered).unwrap();
        q.deliver(&acked).unwrap();
        let d = PrivateEnrollment::Delivery(delivered.clone()).id();
        let a = PrivateEnrollment::Delivery(acked.clone()).id();
        let u = PrivateEnrollment::Delivery(unknown.clone()).id();
        q.acknowledge([2; 32], a).unwrap();
        let mut store = q.into_store();
        let snapshot = store.load().unwrap().unwrap();
        let s = State::decode(&snapshot.bytes).unwrap();
        let old = StateV1 {
            magic: *b"CoppEn01",
            group: s.group,
            offers: s.offers,
            leases: s.leases,
            queue: s.queue,
            accepted: s.accepted,
        };
        store
            .commit(
                Some(snapshot.revision),
                Snapshot {
                    revision: snapshot.revision + 1,
                    bytes: Zeroizing::new(old.encode()),
                },
                &[],
            )
            .unwrap();
        let mut q = StoredEnrollment::open(store, EnrollmentLimits::default()).unwrap();
        assert_eq!(q.pending_acknowledgments(&[d, a]).unwrap(), vec![d]);
        q.discard_cancelled(&[d, a, u]).unwrap();
        assert!(q.pending_acknowledgments(&[d]).is_err());
        assert!(q.pending_acknowledgments(&[u]).is_err());
        assert!(q.pending_acknowledgments(&[a]).unwrap().is_empty());
        assert!(q.acknowledge([2; 32], d).is_err());
        assert!(q.deliver(&delivered).is_err());
        q.deliver(&acked).unwrap();
        assert!(q.pending([2; 32], None, 16).unwrap().is_empty());
        let revision = q.store.load().unwrap().unwrap().revision;
        q.discard_cancelled(&[d, a, u]).unwrap();
        assert_eq!(q.store.load().unwrap().unwrap().revision, revision);
        let (_, mut s) = q.load().unwrap();
        s.cancelled.insert(u);
        q.save(revision, s).unwrap();
        assert!(StoredEnrollment::open(q.into_store(), EnrollmentLimits::default()).is_err());
    }
}
