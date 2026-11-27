//! Owner-assigned publisher work and durable private forwarding.
use super::*;
use crate::{EnrollmentDelivery, FetchKind, InventoryPlan};

pub(super) const MAX_JOBS: usize = 1024;
pub(super) const MAX_TASK_BYTES: usize = 16 * 1024;

/// Exact owner-assigned publisher recipe. This authorizes access to its leased
/// offers; ordinary independent inventory/membership approval remains required.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationTask {
    #[serde(with = "super::wire::id")]
    id: Id,
    #[serde(with = "super::wire::id")]
    group: Id,
    #[serde(with = "super::wire::id")]
    publisher: Id,
    #[serde(with = "super::wire::id")]
    producer: Id,
    #[serde(with = "super::wire::bytes")]
    plan: Zeroizing<Vec<u8>>,
    tickets: u32,
}
impl std::fmt::Debug for PublicationTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicationTask([redacted])")
    }
}
impl PublicationTask {
    /// Construct a bounded private recipe under a stable caller-persisted ID.
    pub fn new(
        id: Id,
        group: Id,
        plan: &InventoryPlan,
        publisher: Id,
        producer: Id,
        tickets: u32,
    ) -> Result<Self> {
        let task = Self {
            id,
            group,
            publisher,
            producer,
            plan: Zeroizing::new(plan.to_private_bytes()),
            tickets,
        };
        task.validate()?;
        Ok(task)
    }
    /// Stable ID; never replace it after a lost reply or reuse it for other work.
    pub fn id(&self) -> Id {
        self.id
    }
    /// Independently pinned Coppice group.
    pub fn group(&self) -> Id {
        self.group
    }
    /// Only this admitted device may obtain offers and complete the job.
    pub fn publisher(&self) -> Id {
        self.publisher
    }
    /// Member receiving exclusive ticket assignment.
    pub fn producer(&self) -> Id {
        self.producer
    }
    /// Exact tickets per receiving scope.
    pub fn tickets(&self) -> u32 {
        self.tickets
    }
    /// The shared immutable cohort plan.
    pub fn plan(&self) -> Result<InventoryPlan> {
        InventoryPlan::from_private_bytes(&self.plan)
    }
    /// Exactly these holders' one-use offers are leased to this job.
    pub fn required_offers(&self) -> Result<Vec<Id>> {
        self.plan()?.required_offers(self.publisher, self.producer)
    }
    pub(super) fn validate(&self) -> Result<()> {
        let plan = self.plan()?;
        if [self.id, self.group, self.publisher, self.producer].contains(&[0; 32])
            || plan.members().len() > 128
            || plan.members().contains(&[0; 32])
            || self.tickets == 0
            || self.tickets > 32
            || self.plan.len() > 8192
        {
            return Err(Error::Limit);
        }
        self.required_offers()?;
        Ok(())
    }
    /// Canonical private recipe bytes, never public discovery or relay metadata.
    pub fn to_private_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::State)?);
        if bytes.len() > MAX_TASK_BYTES {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Decode bounded recipe bytes; the caller must authenticate the owner channel.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TASK_BYTES {
            return Err(Error::Limit);
        }
        let task: Self = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        task.validate()?;
        Ok(task)
    }
    /// Match the independently protected endpoint before executing this task.
    pub fn verify_endpoint(&self, group: Id, publisher: Id) -> Result<()> {
        self.validate()?;
        if self.group != group || self.publisher != publisher {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    /// Verify a retirement notice for this independently protected recipient.
    pub fn verify_member(&self, group: Id, member: Id) -> Result<()> {
        self.validate()?;
        if self.group != group || !self.required_offers()?.contains(&member) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn same_slot(&self, other: &Self) -> bool {
        self.plan == other.plan
            && self.publisher == other.publisher
            && self.producer == other.producer
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredPublication {
    pub(super) task: PublicationTask,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) channel_approval: Option<Id>,
    pub(super) result: Option<Vec<Id>>,
    #[serde(with = "super::wire::byte_list")]
    pub(super) pending: Vec<Zeroizing<Vec<u8>>>,
    pub(super) forwarded: bool,
    #[serde(default)]
    pub(super) cancelled: bool,
    #[serde(default)]
    pub(super) cleanup_done: bool,
    #[serde(default)]
    pub(super) retired: BTreeSet<Id>,
}
impl StoredPublication {
    pub(super) fn new(task: PublicationTask) -> Self {
        Self {
            task,
            channel_approval: None,
            result: None,
            pending: Vec::new(),
            forwarded: false,
            cancelled: false,
            cleanup_done: false,
            retired: BTreeSet::new(),
        }
    }
}
fn parse_deliveries(
    task: &PublicationTask,
    bytes: &[Zeroizing<Vec<u8>>],
) -> Result<(Vec<EnrollmentDelivery>, Vec<Id>)> {
    let required = task.required_offers()?;
    if bytes.len() != required.len() {
        return Err(Error::Unauthorized);
    }
    let mut deliveries = Vec::new();
    let mut ids = Vec::new();
    let mut unique = BTreeSet::new();
    for (bytes, recipient) in bytes.iter().zip(required) {
        if bytes.len() > 64 * 1024 {
            return Err(Error::Limit);
        }
        let item = PrivateEnrollment::from_private_bytes(bytes)?;
        let id = item.id();
        let PrivateEnrollment::Delivery(d) = item else {
            return Err(Error::Unauthorized);
        };
        if d.recipient != recipient
            || d.request.selector == [0; 32]
            || d.request.authorization == [0; 32]
            || d.request.kind != FetchKind::Object
            || !unique.insert(id)
        {
            return Err(Error::Unauthorized);
        }
        deliveries.push(d);
        ids.push(id);
    }
    Ok((deliveries, ids))
}
pub(super) fn validate_jobs(
    jobs: &[StoredPublication],
    scope: &EnrollmentScope,
    members: &BTreeSet<Id>,
) -> Result<()> {
    if jobs.len() > MAX_JOBS || jobs.iter().filter(|j| !j.forwarded && !j.cancelled).count() > 1 {
        return Err(Error::Limit);
    }
    let mut ids = BTreeSet::new();
    let mut slots = BTreeSet::new();
    let mut last = None;
    for job in jobs {
        job.task.validate()?;
        if job.task.group != scope.group
            || !ids.insert(job.task.id)
            || last.is_some_and(|id| id >= job.task.id)
            || !slots.insert((
                job.task.plan.as_slice(),
                job.task.publisher,
                job.task.producer,
            ))
            || job
                .task
                .plan()?
                .members()
                .iter()
                .any(|id| !members.contains(id))
            || (job.forwarded && (job.result.is_none() || !job.pending.is_empty()))
            || (job.result.is_none() && !job.pending.is_empty())
            || (job.cancelled && !job.pending.is_empty())
            || (!job.cancelled && (job.cleanup_done || !job.retired.is_empty()))
            || job
                .retired
                .iter()
                .any(|m| !job.task.required_offers().unwrap_or_default().contains(m))
        {
            return Err(Error::State);
        }
        last = Some(job.task.id);
        if let Some(result) = &job.result {
            if result.len() != job.task.required_offers()?.len()
                || result.contains(&[0; 32])
                || result.iter().collect::<BTreeSet<_>>().len() != result.len()
            {
                return Err(Error::State);
            }
            if !job.forwarded
                && !job.cancelled
                && parse_deliveries(&job.task, &job.pending)?.1 != *result
            {
                return Err(Error::State);
            }
        }
    }
    Ok(())
}
impl<A: Store, Q: Store> EnrollmentMailbox<A, Q> {
    /// Explicit local assignment. Persist the exact recipe before any offer lease.
    /// Only one unfinished job may own the coordinator at once. Assignment grants
    /// neither setup approval nor membership; retry the same recipe after errors.
    pub fn schedule_publication(&mut self, task: PublicationTask, now: u64) -> Result<()> {
        task.validate()?;
        let (rev, mut s) = self.load()?;
        if task.group != self.scope.group || cohorts::retired_plan(&s, &task.plan) {
            return Err(Error::Unauthorized);
        }
        for member in task.plan()?.members() {
            s.member(*member, now)?;
        }
        if let Some(prior) = s
            .publications
            .iter()
            .find(|j| j.task.id == task.id || j.task.same_slot(&task))
        {
            return if prior.task == task && !prior.cancelled {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if s.publications
            .iter()
            .any(|j| (!j.forwarded && !j.cancelled) || (j.cancelled && !j.cleanup_done))
            || cohorts::active(&s)
            || cohorts::reserved(&s, task.id())
        {
            return Err(Error::Conflict);
        }
        if cohorts::allocations(&s).len() >= MAX_JOBS {
            return Err(Error::Limit);
        }
        s.publications.push(StoredPublication::new(task));
        s.publications.sort_by_key(|j| j.task.id);
        s.clock = now;
        Self::commit(&mut self.auth, Some(rev), &s)
    }
    /// Local recovery/read of a durable assignment, including completed tombstones.
    pub fn publication_status(&self, id: Id) -> Result<Option<(PublicationTask, bool)>> {
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        Ok(self
            .load()?
            .1
            .publications
            .into_iter()
            .find(|j| j.task.id == id)
            .map(|j| (j.task, j.forwarded)))
    }
    /// Bounded private recovery scan. `member=None` is for the trusted local owner;
    /// remote callers are constrained to their authenticated publisher identity.
    pub fn publication_tasks(
        &self,
        member: Option<Id>,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<PublicationTask>> {
        if limit == 0 || limit > 16 || after == Some([0; 32]) || member == Some([0; 32]) {
            return Err(Error::Limit);
        }
        Ok(self
            .load()?
            .1
            .publications
            .into_iter()
            .filter(|j| {
                !j.forwarded
                    && !j.cancelled
                    && member.is_none_or(|m| m == j.task.publisher)
                    && after.is_none_or(|a| j.task.id > a)
            })
            .take(limit)
            .map(|j| j.task)
            .collect())
    }
    pub(super) fn publication_offers(
        &mut self,
        member: Id,
        id: Id,
        after: Option<Id>,
        limit: usize,
        now: u64,
    ) -> Result<Vec<u8>> {
        if limit == 0 || limit > 8 {
            return Err(Error::Limit);
        }
        let (_, s) = self.load()?;
        let job = s
            .publications
            .iter()
            .find(|j| j.task.id == id)
            .ok_or(Error::Unauthorized)?;
        if job.task.publisher != member || job.forwarded || job.cancelled {
            return Err(Error::Unauthorized);
        }
        for id in job.task.plan()?.members() {
            s.member(*id, now)?;
        }
        let required = job.task.required_offers()?;
        for recipient in &required {
            super::retirements::ready(&s, *recipient)?;
        }
        if after.is_some_and(|id| !required.contains(&id)) {
            return Err(Error::Unauthorized);
        }
        let start = required.partition_point(|id| after.is_some_and(|after| *id <= after));
        let mut offers = Vec::new();
        let mut size = job.task.to_private_bytes()?.len() + 1024;
        for recipient in required.iter().skip(start).take(limit) {
            let offer = self.queue.claim_offer(*recipient, id)?;
            let bytes = offer.to_private_bytes();
            if bytes.len() > 64 * 1024 {
                return Err(Error::Limit);
            }
            if size + bytes.len() * 2 + 128 > MAX_FRAME_BYTES {
                break;
            }
            size += bytes.len() * 2 + 128;
            offers.push(offer);
        }
        if offers.is_empty() && start < required.len() {
            return Err(Error::Limit);
        }
        let next = if start + offers.len() < required.len() {
            offers.last().map(JoinRequest::device_id)
        } else {
            None
        };
        wire::publication_offers(job.task.clone(), offers, next)
    }
    pub(super) fn complete_publication(
        &mut self,
        member: Id,
        id: Id,
        bytes: Vec<Zeroizing<Vec<u8>>>,
        now: u64,
    ) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let index = s
            .publications
            .iter()
            .position(|j| j.task.id == id)
            .ok_or(Error::Unauthorized)?;
        let job = &s.publications[index];
        if job.task.publisher != member || job.cancelled {
            return Err(Error::Unauthorized);
        }
        let (deliveries, result) = parse_deliveries(&job.task, &bytes)?;
        if job.result.as_ref().is_some_and(|r| r != &result) {
            return Err(Error::Conflict);
        }
        if job.forwarded {
            return Ok(());
        }
        for recipient in job.task.plan()?.members() {
            s.member(*recipient, now)?;
        }
        // Capture the exact output set before forwarding anything. Queue writes
        // may commit before a lost reply; a fresh proof resumes identical bytes.
        if s.publications[index].result.is_none() {
            s.publications[index].result = Some(result.clone());
            s.publications[index].pending = bytes;
            s.clock = now;
            Self::commit(&mut self.auth, Some(rev), &s)?;
        }
        let (rev, mut s) = self.load()?;
        let job = &s.publications[index];
        if job.task.id != id
            || job.result.as_ref() != Some(&result)
            || job.forwarded
            || job.cancelled
        {
            return Err(Error::Conflict);
        }
        for delivery in &deliveries {
            self.queue.deliver(delivery)?;
        }
        s.publications[index].pending.clear();
        s.publications[index].forwarded = true;
        s.clock = now;
        Self::commit(&mut self.auth, Some(rev), &s)
    }
    /// Trusted local recovery of an already authenticated, captured output set.
    /// No new output can be supplied here; current cohort authorization is rechecked.
    pub(super) fn resume_forwarding(&mut self, id: Id, now: u64) -> Result<()> {
        let (_, s) = self.load()?;
        let job = s
            .publications
            .iter()
            .find(|j| j.task.id() == id)
            .ok_or(Error::Unauthorized)?;
        if job.cancelled {
            return Err(Error::Unauthorized);
        }
        if job.forwarded {
            return Ok(());
        }
        if job.result.is_none() {
            return Err(Error::Inventory);
        }
        self.complete_publication(job.task.publisher(), id, job.pending.clone(), now)
    }
}
