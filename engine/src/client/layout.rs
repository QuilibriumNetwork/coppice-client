//! Explicit directory reassignment is a prepared fresh-inventory operation.
use super::*;
const JOB: u8 = 3;
/// Private, issuer-authenticated plan for replacing directory slots. Route it only through
/// the authenticated enrollment channel; it exposes the current member cohort.
#[derive(Clone)]
pub struct DirectoryPlan {
    group: Id,
    base: Id,
    issuer: Id,
    inventory: crate::InventoryPlan,
    capacity: u64,
    tickets: u32,
    signature: Vec<u8>,
}
crate::codec::wire_struct!(DirectoryPlan {
    group,
    base,
    issuer,
    inventory,
    capacity,
    tickets,
    signature
});
impl DirectoryPlan {
    fn body(&self) -> Vec<u8> {
        let mut p = self.clone();
        p.signature.clear();
        p.encode()
    }
    /// Canonical private control bytes, ready to forward to another eligible producer.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded plan; acceptance verifies the issuer against installed membership.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
    /// Stable job identifier for UI/retry coordination; it is not an enrollment key.
    pub fn id(&self) -> Id {
        crypto::hash(b"directory plan/1", &[&self.body()])
    }
    /// Authenticated target slot capacity.
    pub fn capacity(&self) -> u64 {
        self.capacity
    }
}
#[derive(Clone)]
struct Job {
    plan: DirectoryPlan,
    next: u32,
    pending: Option<crate::InventoryWork>,
}
crate::codec::wire_struct!(Job {
    plan,
    next,
    pending
});
/// Status of a local producer's fresh inventory for a directory transition.
#[derive(Clone, Debug)]
pub struct DirectoryProgress {
    /// Stable plan identifier.
    pub id: Id,
    /// Number of fixed publisher instructions durably forwarded.
    pub dispatched: usize,
    /// Number of publisher instructions required for this producer.
    pub publishers: usize,
    /// Every planned audience/purpose has imported keys and authenticated readiness.
    pub inventory_ready: bool,
    /// The finalized compacted directory is currently installed.
    pub installed: bool,
}
impl State {
    fn directory_job(&self) -> Result<Job> {
        Job::decode(&self.extensions.get(&JOB).ok_or(Error::State)?.0)
    }
    fn plan_ready(&self, plan: &crate::InventoryPlan, tickets: u32) -> bool {
        plan.publishers().iter().all(|publisher| {
            let expected: BTreeSet<_> = plan
                .scopes_for(*publisher)
                .into_iter()
                .flat_map(|a| [0, 1].into_iter().map(move |purpose| (a.clone(), purpose)))
                .collect();
            self.catalogs.values().any(|s| {
                s.catalog.generation == plan.generation
                    && s.catalog.publisher == *publisher
                    && s.catalog.nodes.iter().all(|n| {
                        n.producer == self.identity.id
                            && n.tickets.len() >= tickets as usize
                            && n.audience.iter().all(|id| s.ready.contains_key(id))
                    })
                    && s.catalog
                        .nodes
                        .iter()
                        .map(|n| (n.audience.clone(), n.purpose))
                        .collect::<BTreeSet<_>>()
                        == expected
            })
        })
    }
}
impl<S: Store> Client<S> {
    /// Prepare a durable explicit slot-compaction plan. Messaging continues while new
    /// receiving inventory is prepared; publication waits for every required import.
    pub fn begin_directory_compaction(
        &mut self,
        capacity: u64,
        tickets: u32,
    ) -> Result<DirectoryPlan> {
        let (rev, mut s) = self.load()?;
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        if session.checkpoint.roster.len() as u64 != session.checkpoint.active_count {
            return Err(Error::MembershipRequired(session.checkpoint.id()));
        }
        if !directory::capacity_valid(capacity)
            || capacity < session.checkpoint.active_count
            || tickets == 0
            || tickets > 256
        {
            return Err(Error::Limit);
        }
        if let Ok(job) = s.directory_job() {
            if job.plan.capacity != capacity || job.plan.tickets != tickets {
                return Err(Error::Conflict);
            }
            return Ok(job.plan);
        }
        let mut plan = DirectoryPlan {
            group: s.config.group,
            base: session.checkpoint.id(),
            issuer: s.identity.id,
            inventory: crate::InventoryPlan::new(
                &session
                    .checkpoint
                    .roster
                    .iter()
                    .map(|c| c.id)
                    .collect::<Vec<_>>(),
            )?,
            capacity,
            tickets,
            signature: Vec::new(),
        };
        plan.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"directory plan/1",
            &plan.body(),
        )?;
        s.extensions.insert(
            JOB,
            Secret(
                Job {
                    plan: plan.clone(),
                    next: 0,
                    pending: None,
                }
                .encode(),
            ),
        );
        self.save(rev, &s)?;
        Ok(plan)
    }
    /// Adopt an issuer's private plan to prepare this producer's independent receiving keys.
    /// This never authorizes changing membership or sharing another producer's tickets.
    pub fn accept_directory_plan(&mut self, plan: &DirectoryPlan) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        if plan.base != session.checkpoint.id()
            || plan.group != s.config.group
            || plan.capacity < session.checkpoint.active_count
            || !directory::capacity_valid(plan.capacity)
            || plan.tickets == 0
            || plan.tickets > 256
            || plan.inventory.members()
                != session
                    .checkpoint
                    .roster
                    .iter()
                    .map(|c| c.id)
                    .collect::<Vec<_>>()
        {
            return Err(Error::Unauthorized);
        }
        let issuer = session
            .checkpoint
            .roster
            .iter()
            .find(|c| c.id == plan.issuer)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &issuer.pk,
            &s.config.group,
            b"directory plan/1",
            &plan.body(),
            &plan.signature,
        )?;
        if let Ok(job) = s.directory_job() {
            if job.plan.id() != plan.id() {
                return Err(Error::Conflict);
            }
            return Ok(());
        }
        s.extensions.insert(
            JOB,
            Secret(
                Job {
                    plan: plan.clone(),
                    next: 0,
                    pending: None,
                }
                .encode(),
            ),
        );
        self.save(rev, &s)
    }
    pub(crate) fn directory_work(&mut self) -> Result<Option<crate::InventoryWork>> {
        let (rev, mut s) = self.load()?;
        s.ensure_current()?;
        let mut job = s.directory_job()?;
        if let Some(p) = job.pending {
            return Ok(Some(p));
        }
        if job.plan.inventory.members()
            != s.session
                .as_ref()
                .ok_or(Error::State)?
                .checkpoint
                .roster
                .iter()
                .map(|c| c.id)
                .collect::<Vec<_>>()
        {
            return Err(Error::Conflict);
        }
        let publishers = job.plan.inventory.publishers();
        let Some(publisher) = publishers.get(job.next as usize) else {
            return Ok(None);
        };
        let mut work = crate::InventoryWork {
            plan: job.plan.inventory.clone(),
            producer: s.identity.id,
            publisher: *publisher,
            base: job.plan.base,
            tickets: job.plan.tickets,
            signature: Vec::new(),
        };
        work.signature =
            crypto::sign(&s.signing, &s.config.group, b"inventory work", &work.body())?;
        job.pending = Some(work.clone());
        s.extensions.insert(JOB, Secret(job.encode()));
        self.save(rev, &s)?;
        Ok(Some(work))
    }
    pub(crate) fn acknowledge_directory_work(&mut self, id: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let mut job = s.directory_job()?;
        if job.pending.as_ref().is_none_or(|p| p.id() != id) {
            return Err(Error::Conflict);
        }
        job.pending = None;
        job.next = job.next.checked_add(1).ok_or(Error::Limit)?;
        s.extensions.insert(JOB, Secret(job.encode()));
        self.save(rev, &s)
    }
    /// Recover directory-job progress after a restart without exposing layout salts or keys.
    pub fn directory_compaction_progress(&self) -> Result<DirectoryProgress> {
        let s = self.load()?.1;
        let job = s.directory_job()?;
        Ok(DirectoryProgress {
            id: job.plan.id(),
            dispatched: job.next as usize,
            publishers: job.plan.inventory.publishers().len(),
            inventory_ready: s.plan_ready(&job.plan.inventory, job.plan.tickets),
            installed: s
                .session
                .as_ref()
                .is_some_and(|v| v.checkpoint.nonce == job.plan.inventory.generation),
        })
    }
    pub(crate) fn prepare_directory_transition(&mut self) -> Result<FinalizationRequest> {
        let s = self.load()?.1;
        let job = s.directory_job()?;
        if job.plan.issuer != s.identity.id {
            return Err(Error::Unauthorized);
        }
        if let Some(prepared) = &s.prepared {
            if prepared.checkpoint.nonce != job.plan.inventory.generation {
                return Err(Error::Conflict);
            }
            drop(s);
            return self.finalization_request();
        }
        if s.session
            .as_ref()
            .is_none_or(|v| v.checkpoint.id() != job.plan.base)
        {
            return Err(Error::Conflict);
        }
        if !s.plan_ready(&job.plan.inventory, job.plan.tickets) {
            return Err(Error::Inventory);
        }
        let members = job.plan.inventory.members().to_vec();
        let policy = s
            .session
            .as_ref()
            .ok_or(Error::State)?
            .checkpoint
            .policy
            .clone();
        drop(s);
        self.prepare_era_capacity(
            &members,
            policy,
            Some(job.plan.capacity),
            Some(job.plan.inventory.generation),
        )
    }
    /// Drop the local compaction job after installation or cancellation. Prepared inventory
    /// remains independent receiving inventory; this never resets consumed-key markers.
    pub fn forget_directory_plan(&mut self) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.extensions.remove(&JOB);
        self.save(rev, &s)
    }
}

impl<S: Store> Client<S> {
    pub(crate) fn directory_transition_pending(&self) -> Result<bool> {
        let s = self.load()?.1;
        s.directory_job()?;
        Ok(s.target.as_ref().is_some_and(|t| {
            s.session
                .as_ref()
                .is_none_or(|v| v.checkpoint.id() != t.checkpoint)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Driver, DriverOptions, MemoryDelivery};
    #[test]
    fn finalization_committed_before_restart_resumes_without_a_second_compaction() {
        let (client, authority, _) =
            super::super::tests::pending_genesis_policy(MemoryStore::default(), Policy::None);
        let delivery = MemoryDelivery::default();
        delivery
            .register_group(client.delivery_config().unwrap())
            .unwrap();
        let mut d = Driver::new(client, delivery, authority, DriverOptions::default()).unwrap();
        d.flush().unwrap();
        d.sync().unwrap();
        let (plan, _) = d.begin_directory_compaction(1, 2).unwrap();
        let offer = d.join_request().unwrap();
        let id = offer.device_id();
        let (private, _) = d
            .provision_inventory(&plan.inventory, &[offer], id, 2)
            .unwrap();
        d.accept_inventory(&[private[0].request.clone()]).unwrap();
        d.poll().unwrap();
        let (mut client, transport, mut authority) = d.into_parts();
        let request = client.prepare_directory_transition().unwrap();
        assert!(request.is_directory_compaction());
        let mut approvals = crate::StoredApprovals::create(MemoryStore::default()).unwrap();
        let mut forged = request.clone();
        forged.checkpoint.roster[0].blind[0] ^= 1;
        assert_eq!(
            crate::Approval::Membership(&forged).commitment(),
            crate::Approval::Membership(&request).commitment()
        );
        assert!(crate::ApprovalPolicy::authorize(
            &mut approvals,
            crate::Approval::Membership(&forged)
        )
        .is_err());
        assert!(approvals.pending(None, 1).unwrap().is_empty());
        assert!(matches!(
            crate::ApprovalPolicy::authorize(&mut approvals, crate::Approval::Membership(&request)),
            Err(Error::Unauthorized)
        ));
        let approvals = crate::StoredApprovals::open(approvals.into_store()).unwrap();
        let pending = approvals.pending(None, 1).unwrap();
        let crate::ApprovalIntent::Membership(intent) = &pending[0] else {
            panic!("wrong approval intent")
        };
        assert!(intent.is_directory_compaction());
        assert_eq!(intent.proposal().checkpoint(), request.checkpoint());
        assert_eq!(intent.proposal().members(), request.members());
        assert_eq!(
            intent.proposal().directory_capacity(),
            request.directory_capacity()
        );
        let id = crate::Approval::Membership(&request).commitment();
        let mut approvals = approvals;
        approvals.permit(id, 10).unwrap();
        assert!(crate::ApprovalPolicy::authorize(
            &mut approvals,
            crate::Approval::Membership(&forged)
        )
        .is_err());
        crate::ApprovalPolicy::authorize(&mut approvals, crate::Approval::Membership(&request))
            .unwrap();
        let decoded = FinalizationRequest::from_private_bytes(&request.to_private_bytes()).unwrap();
        assert!(
            !decoded.is_directory_compaction(),
            "canonical wire has no authoring caches"
        );
        let reviewed = crate::MembershipService::review_proposal(&mut authority, &decoded).unwrap();
        assert!(reviewed.is_directory_compaction());
        let certificate = authority.approve(&request).unwrap();
        let expected = request.checkpoint();
        client.complete_era(certificate).unwrap();
        assert!(!client.directory_compaction_progress().unwrap().installed);
        assert!(client.directory_transition_pending().unwrap());
        let mut d = Driver::new(
            Client::open(client.into_store()).unwrap(),
            transport,
            authority,
            DriverOptions::default(),
        )
        .unwrap();
        d.finish_directory_compaction().unwrap();
        assert!(
            d.client()
                .directory_compaction_progress()
                .unwrap()
                .installed
        );
        assert_eq!(d.client().current_era().unwrap().unwrap().0, expected);
        d.finish_directory_compaction().unwrap();
        assert_eq!(d.client().current_era().unwrap().unwrap().0, expected);
    }
}
