//! Publisher jobs committed with their exact pool setup and immutable deliveries.
use super::*;
use std::collections::BTreeMap as Entries;

const EXTENSION: u8 = 6;
const RETIREMENTS: u8 = 7;
const MAX_OPERATIONS: usize = 1024;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAGIC: [u8; 8] = *b"CoppIP01";

struct Entry {
    recipe: Id,
    offers: Id,
    catalog: Id,
    phase: u8, // 0 prepared, 1 published, 2 forwarded, 3 cancelled
    deliveries: Vec<crate::EnrollmentDelivery>,
    uploads: Vec<Id>,
}
crate::codec::wire_struct!(Entry {
    recipe,
    offers,
    catalog,
    phase,
    deliveries,
    uploads
});
struct Journal {
    magic: [u8; 8],
    entries: Entries<Id, Entry>,
}
crate::codec::wire_struct!(Journal { magic, entries });
struct Retirements {
    magic: [u8; 8],
    entries: Entries<Id, Id>,
}
crate::codec::wire_struct!(Retirements { magic, entries });

/// Durable progress for one application-selected publisher job. This is not
/// recipient acceptance or membership consent. Never reuse an operation ID.
#[derive(Clone)]
pub struct InventoryOperation {
    /// Stable application job ID, scoped to this endpoint.
    pub id: Id,
    /// True after authorization, ciphertext and private deliveries commit together.
    pub completed: bool,
    /// True after the trusted host confirms every private delivery was durably queued.
    pub forwarded: bool,
    /// Permanently retired by authenticated owner cancellation. Previously
    /// uploaded/imported material and issued certificates remain real.
    pub cancelled: bool,
    /// True while any ciphertext belonging to this job awaits an upload acknowledgment.
    pub upload_pending: bool,
    /// Exact private deliveries, retained until explicit forwarding acknowledgment.
    pub deliveries: Vec<crate::EnrollmentDelivery>,
}
impl std::fmt::Debug for InventoryOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InventoryOperation([redacted])")
    }
}
impl State {
    fn inventory_journal(&self) -> Result<Journal> {
        let journal = match self.extensions.get(&EXTENSION) {
            Some(bytes) if bytes.0.len() <= MAX_BYTES => Journal::decode(&bytes.0)?,
            Some(_) => return Err(Error::Limit),
            None => Journal {
                magic: MAGIC,
                entries: Entries::new(),
            },
        };
        if journal.magic != MAGIC
            || journal.entries.len() > MAX_OPERATIONS
            || journal.entries.iter().any(|(id, e)| {
                *id == [0; 32]
                    || e.recipe == [0; 32]
                    || e.offers == [0; 32]
                    || e.catalog == [0; 32]
                    || e.phase > 3
                    || (e.phase != 1 && (!e.deliveries.is_empty() || !e.uploads.is_empty()))
                    || (e.phase == 1 && (e.deliveries.is_empty() || e.uploads.is_empty()))
                    || !e
                        .deliveries
                        .windows(2)
                        .all(|w| w[0].recipient < w[1].recipient)
                    || e.deliveries.iter().any(|d| {
                        d.recipient == [0; 32]
                            || d.request.selector == [0; 32]
                            || d.request != self.fetch(d.request.selector)
                    })
                    || !e.uploads.windows(2).all(|w| w[0] < w[1])
                    || e.uploads.contains(&[0; 32])
            })
            || journal.entries.values().filter(|e| e.phase == 0).count() > 1
        {
            return Err(Error::State);
        }
        Ok(journal)
    }
    fn save_inventory_journal(&mut self, journal: Journal) -> Result<()> {
        let bytes = journal.encode();
        if bytes.len() > MAX_BYTES {
            return Err(Error::Limit);
        }
        self.extensions.insert(EXTENSION, Secret(bytes));
        Ok(())
    }
    fn inventory_recipe(
        &self,
        plan: &crate::InventoryPlan,
        producer: Id,
        tickets: u32,
    ) -> Result<Id> {
        self.inventory_recipe_for(plan, self.identity.id, producer, tickets)
    }
    fn inventory_recipe_for(
        &self,
        plan: &crate::InventoryPlan,
        publisher: Id,
        producer: Id,
        tickets: u32,
    ) -> Result<Id> {
        if tickets == 0
            || tickets > 256
            || plan.members().len() > self.config.limits.roster_capacity as usize
        {
            return Err(Error::Limit);
        }
        plan.required_offers(publisher, producer)?;
        Ok(crypto::hash(
            b"inventory publication recipe/1",
            &[
                &self.config.group,
                &publisher,
                &plan.to_private_bytes(),
                &producer,
                &tickets.to_be_bytes(),
            ],
        ))
    }
    fn inventory_operation(&self, id: Id, e: &Entry) -> InventoryOperation {
        InventoryOperation {
            id,
            completed: e.phase == 1 || e.phase == 2,
            forwarded: e.phase == 2,
            cancelled: e.phase == 3,
            upload_pending: e.uploads.iter().any(|id| self.outbox.contains_key(id)),
            deliveries: e.deliveries.clone(),
        }
    }
    pub(super) fn check_inventory_operation_capacity(&self, id: Id) -> Result<()> {
        let j = self.inventory_journal()?;
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        if self.retirements()?.entries.contains_key(&id)
            || j.entries.contains_key(&id)
            || j.entries.values().any(|e| e.phase == 0)
        {
            return Err(Error::Conflict);
        }
        if j.entries.len() >= MAX_OPERATIONS {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn retirements(&self) -> Result<Retirements> {
        let journal = match self.extensions.get(&RETIREMENTS) {
            Some(bytes) if bytes.0.len() <= MAX_BYTES => Retirements::decode(&bytes.0)?,
            Some(_) => return Err(Error::Limit),
            None => Retirements {
                magic: *b"CoppIR01",
                entries: Entries::new(),
            },
        };
        if journal.magic != *b"CoppIR01"
            || journal.entries.len() > MAX_OPERATIONS
            || journal
                .entries
                .iter()
                .any(|(id, digest)| *id == [0; 32] || *digest == [0; 32])
        {
            return Err(Error::State);
        }
        Ok(journal)
    }
    pub(super) fn start_inventory_operation(
        &mut self,
        operation: (Id, Id, Id),
        catalog: Id,
    ) -> Result<()> {
        let (id, recipe, offers) = operation;
        self.check_inventory_operation_capacity(id)?;
        let mut j = self.inventory_journal()?;
        j.entries.insert(
            id,
            Entry {
                recipe,
                offers,
                catalog,
                phase: 0,
                deliveries: Vec::new(),
                uploads: Vec::new(),
            },
        );
        self.save_inventory_journal(j)
    }
    pub(super) fn has_prepared_inventory_operation(&self) -> Result<bool> {
        Ok(self
            .inventory_journal()?
            .entries
            .values()
            .any(|e| e.phase == 0))
    }
    pub(super) fn finish_inventory_operation(
        &mut self,
        catalog: Id,
        selectors: &[Fetch],
        prior: &BTreeSet<Id>,
    ) -> Result<()> {
        let mut j = self.inventory_journal()?;
        let Some(e) = j.entries.values_mut().find(|e| e.phase == 0) else {
            return Ok(());
        };
        if e.catalog != catalog {
            return Err(Error::Conflict);
        }
        e.deliveries = selectors
            .iter()
            .map(|f| {
                self.enrollment_deliveries
                    .get(&f.selector)
                    .cloned()
                    .ok_or(Error::State)
            })
            .collect::<Result<_>>()?;
        e.uploads = self
            .outbox
            .keys()
            .filter(|id| !prior.contains(*id))
            .copied()
            .collect();
        if e.deliveries.is_empty() || e.uploads.is_empty() {
            return Err(Error::State);
        }
        e.phase = 1;
        self.save_inventory_journal(j)
    }
}
impl<S: Store> Client<S> {
    /// Read this exact local job without preparing keys, contacting the owner or uploading.
    pub fn inventory_operation(&self, id: Id) -> Result<Option<InventoryOperation>> {
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        let s = self.load()?.1;
        Ok(s.inventory_journal()?
            .entries
            .get(&id)
            .map(|e| s.inventory_operation(id, e)))
    }
    /// Match a saved job against the intended plan, producer and ticket count before
    /// leasing offers or adopting its receipt. A changed recipe always conflicts.
    pub fn inventory_operation_for(
        &self,
        id: Id,
        plan: &crate::InventoryPlan,
        producer: Id,
        tickets: u32,
    ) -> Result<Option<InventoryOperation>> {
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        let s = self.load()?.1;
        let recipe = s.inventory_recipe(plan, producer, tickets)?;
        let j = s.inventory_journal()?;
        let Some(e) = j.entries.get(&id) else {
            return Ok(None);
        };
        if e.recipe != recipe {
            return Err(Error::Conflict);
        }
        Ok(Some(s.inventory_operation(id, e)))
    }
    /// Bounded recovery scan for prepared jobs and published jobs awaiting private
    /// forwarding. Re-scan from None after changes; this is not a snapshot cursor.
    pub fn pending_inventory_operations(
        &self,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<InventoryOperation>> {
        if limit == 0 || limit > 128 || after == Some([0; 32]) {
            return Err(Error::Limit);
        }
        let s = self.load()?.1;
        Ok(s.inventory_journal()?
            .entries
            .iter()
            .filter(|(id, e)| e.phase < 2 && after.is_none_or(|a| **id > a))
            .take(limit)
            .map(|(id, e)| s.inventory_operation(*id, e))
            .collect())
    }
    /// Atomically prepare a job and its immutable pool material. Exact retries
    /// recover the same catalog; changed offers or recipe conflict even after forwarding.
    /// The host must authenticate the job and lease its offers before calling.
    pub fn prepare_inventory_once(
        &mut self,
        id: Id,
        plan: &crate::InventoryPlan,
        offers: &[JoinRequest],
        producer: Id,
        tickets: u32,
    ) -> Result<Option<SetupRequest>> {
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        let s = self.load()?.1;
        if s.retirements()?.entries.contains_key(&id) {
            return Err(Error::Replay);
        }
        let recipe = s.inventory_recipe(plan, producer, tickets)?;
        let required = plan.required_offers(s.identity.id, producer)?;
        if offers.len() != required.len() {
            return Err(Error::Unauthorized);
        }
        let mut offers = offers.to_vec();
        offers.sort_by_key(JoinRequest::device_id);
        if offers
            .iter()
            .map(JoinRequest::device_id)
            .collect::<Vec<_>>()
            != required
        {
            return Err(Error::Unauthorized);
        }
        for offer in &offers {
            offer.verify(&s.config.group)?;
        }
        let encoded: Vec<Vec<u8>> = offers.iter().map(JoinRequest::to_private_bytes).collect();
        let digest = crypto::hash(b"inventory publication offers/1", &[&encoded.encode()]);
        if let Some(e) = s.inventory_journal()?.entries.get(&id) {
            if e.recipe != recipe || e.offers != digest {
                return Err(Error::Conflict);
            }
            return if e.phase == 0 {
                self.inventory_setup(id).map(Some)
            } else {
                Ok(None)
            };
        }
        self.prepare_scopes(
            &offers,
            producer,
            tickets,
            Some(plan),
            Some((id, recipe, digest)),
        )
        .map(Some)
    }
    pub(crate) fn inventory_setup(&self, id: Id) -> Result<SetupRequest> {
        let s = self.load()?.1;
        let j = s.inventory_journal()?;
        let e = j.entries.get(&id).ok_or(Error::State)?;
        let setup = s.setup.as_ref().ok_or(Error::State)?;
        if e.phase != 0 || e.catalog != setup.catalog.id() {
            return Err(Error::Conflict);
        }
        Ok(SetupRequest {
            catalog: setup.catalog.clone(),
        })
    }
    /// Trusted host acknowledgment after ALL returned private deliveries have been
    /// durably queued. Ciphertext must already be uploaded. Retain a permanent
    /// recipe/offer tombstone so the ID can never generate replacement pools.
    pub fn acknowledge_inventory_operation(&mut self, id: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let mut j = s.inventory_journal()?;
        let e = j.entries.get_mut(&id).ok_or(Error::State)?;
        if e.phase == 2 {
            return Ok(());
        }
        if e.phase != 1 || e.uploads.iter().any(|id| s.outbox.contains_key(id)) {
            return Err(Error::Conflict);
        }
        for d in &e.deliveries {
            s.enrollment_deliveries.remove(&d.request.selector);
        }
        e.deliveries.clear();
        e.uploads.clear();
        e.phase = 2;
        s.save_inventory_journal(j)?;
        self.save(rev, &s)
    }
    /// Retire an authenticated owner's exact cancelled assignment and this device's
    /// optional leased offer, in one witnessed commit. Call only after verifying the
    /// owner channel and independently pinning the group/member. Exact retries are
    /// idempotent; a changed recipe/offer conflicts, even when no job was prepared.
    /// A current offer gets a fresh independent receiving key; a reserved offer is
    /// removed. Already consumed offers, imported pools, live sender state and issued
    /// certificates are not undone. No unrelated setup or outbox entry is removed.
    pub fn retire_inventory_operation(
        &mut self,
        id: Id,
        plan: &crate::InventoryPlan,
        publisher: Id,
        producer: Id,
        tickets: u32,
        offer: Option<&JoinRequest>,
    ) -> Result<()> {
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        let (rev, mut s) = self.load()?;
        let recipe = s.inventory_recipe_for(plan, publisher, producer, tickets)?;
        if !plan
            .required_offers(publisher, producer)?
            .contains(&s.identity.id)
        {
            return Err(Error::Unauthorized);
        }
        if let Some(offer) = offer {
            offer.verify(&s.config.group)?;
            if offer.device_id() != s.identity.id {
                return Err(Error::Unauthorized);
            }
        }
        let offered = offer.map(JoinRequest::to_private_bytes).unwrap_or_default();
        let digest = crypto::hash(
            b"inventory retirement/1",
            &[&s.config.group, &s.identity.id, &id, &recipe, &offered],
        );
        let mut retired = s.retirements()?;
        if let Some(saved) = retired.entries.get(&id) {
            return if *saved == digest {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if retired.entries.len() >= MAX_OPERATIONS {
            return Err(Error::Limit);
        }
        let mut journal = s.inventory_journal()?;
        if let Some(entry) = journal.entries.get_mut(&id) {
            if publisher != s.identity.id || entry.recipe != recipe || entry.phase == 3 {
                return Err(Error::Conflict);
            }
            if entry.phase == 0 {
                let setup = s.setup.take().ok_or(Error::State)?;
                if setup.catalog.id() != entry.catalog {
                    return Err(Error::Conflict);
                }
                // These private metadata/envelope keys were generated by this
                // unpublished setup. Other catalogs and installed keys remain.
                for node in &setup.catalog.nodes {
                    if let Some(key) = s.node_metadata.remove(&node.id) {
                        s.control_keys.remove(&control_key_id(&key));
                    }
                }
                if let Some(key) = s.catalog_metadata.remove(&entry.catalog) {
                    s.control_keys.remove(&control_key_id(&key));
                }
                for record in &setup.records {
                    s.setup_envelope_keys.remove(&record.nonce);
                }
            }
            for id in &entry.uploads {
                s.outbox.remove(id);
            }
            for delivery in &entry.deliveries {
                s.enrollment_deliveries.remove(&delivery.request.selector);
            }
            entry.deliveries.clear();
            entry.uploads.clear();
            entry.phase = 3;
            s.save_inventory_journal(journal)?;
        }
        if let Some(offer) = offer {
            if offer.offer.enrollment == s.offer.enrollment {
                if offer.offer.nonce != s.offer.nonce {
                    return Err(Error::Conflict);
                }
                let (public, private) = crypto::kem_keypair();
                s.enrollment = private;
                s.offer.enrollment = public;
                s.offer.nonce = crypto::random();
                s.offer.signature =
                    crypto::sign(&s.signing, &s.config.group, b"enrollment", &s.offer.body())?;
            } else if let Some((reserved, _)) = s.enrollment_reserves.get(&offer.offer.nonce) {
                if reserved.enrollment != offer.offer.enrollment {
                    return Err(Error::Conflict);
                }
                s.enrollment_reserves.remove(&offer.offer.nonce);
            }
        }
        retired.entries.insert(id, digest);
        s.extensions.insert(RETIREMENTS, Secret(retired.encode()));
        self.save(rev, &s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_quota_and_corruption_never_rotate_keys_or_evict_receipts() {
        let owner = crate::TrustedAuthority::new();
        let mut c = Client::create(
            MemoryStore::default(),
            GroupConfig::new(owner.public_key(), Limits::default()).unwrap(),
        )
        .unwrap();
        let member = c.device_id().unwrap();
        let plan = crate::InventoryPlan::new(&[member]).unwrap();
        let offer = c.join_request().unwrap();
        let mut journal = Retirements {
            magic: *b"CoppIR01",
            entries: Entries::new(),
        };
        for n in 1..=MAX_OPERATIONS as u64 {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            journal.entries.insert(id, [1; 32]);
        }
        let (rev, mut s) = c.load().unwrap();
        s.extensions.insert(RETIREMENTS, Secret(journal.encode()));
        c.save(rev, &s).unwrap();
        let revision = c.load().unwrap().0;
        assert!(matches!(
            c.retire_inventory_operation([255; 32], &plan, member, member, 3, Some(&offer)),
            Err(Error::Limit)
        ));
        assert_eq!(c.load().unwrap().0, revision);
        assert_eq!(
            c.join_request().unwrap().to_private_bytes(),
            offer.to_private_bytes()
        );
        journal.magic[0] ^= 1;
        let (rev, mut s) = c.load().unwrap();
        s.extensions.insert(RETIREMENTS, Secret(journal.encode()));
        c.save(rev, &s).unwrap();
        assert!(c
            .prepare_inventory_once([254; 32], &plan, &[offer], member, 3)
            .is_err());
    }
    #[test]
    fn job_quota_retains_tombstones_and_corrupt_journals_fail_closed() {
        let owner = crate::TrustedAuthority::new();
        let c = Client::create(
            MemoryStore::default(),
            GroupConfig::new(owner.public_key(), Limits::default()).unwrap(),
        )
        .unwrap();
        let mut s = c.load().unwrap().1;
        let mut j = Journal {
            magic: MAGIC,
            entries: Entries::new(),
        };
        for n in 1..=MAX_OPERATIONS as u64 {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            j.entries.insert(
                id,
                Entry {
                    recipe: [1; 32],
                    offers: [2; 32],
                    catalog: [3; 32],
                    phase: 2,
                    deliveries: Vec::new(),
                    uploads: Vec::new(),
                },
            );
        }
        s.extensions.insert(EXTENSION, Secret(j.encode()));
        let saved = s.extensions[&EXTENSION].0.clone();
        assert!(matches!(
            s.check_inventory_operation_capacity([255; 32]),
            Err(Error::Limit)
        ));
        assert_eq!(s.extensions[&EXTENSION].0, saved);
        assert_eq!(s.inventory_journal().unwrap().entries.len(), MAX_OPERATIONS);
        assert!(matches!(
            s.check_inventory_operation_capacity(*j.entries.keys().next().unwrap()),
            Err(Error::Conflict)
        ));
        j.magic[0] ^= 1;
        s.extensions.insert(EXTENSION, Secret(j.encode()));
        assert!(s.inventory_journal().is_err());
        j.magic = MAGIC;
        for e in j.entries.values_mut().take(2) {
            e.phase = 0;
        }
        s.extensions.insert(EXTENSION, Secret(j.encode()));
        assert!(s.inventory_journal().is_err());
        s.extensions
            .insert(EXTENSION, Secret(vec![0; MAX_BYTES + 1]));
        assert!(s.inventory_journal().is_err());
    }
}
