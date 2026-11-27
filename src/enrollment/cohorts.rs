//! Complete, ordered enrollment plans on the member-held owner.
use super::*;
use crate::InventoryPlan;
use rand::{rngs::OsRng, RngCore};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cohort {
    #[serde(with = "super::wire::id")]
    id: Id,
    #[serde(with = "super::wire::bytes")]
    plan: Zeroizing<Vec<u8>>,
    tickets: u32,
    operations: Vec<Id>,
    completed: usize,
    #[serde(default)]
    cancelled: bool,
}
impl Cohort {
    fn plan(&self) -> Result<InventoryPlan> {
        InventoryPlan::from_private_bytes(&self.plan)
    }
    fn task(&self, group: Id, index: usize) -> Result<PublicationTask> {
        let plan = self.plan()?;
        let publishers = plan.publishers();
        let id = *self.operations.get(index).ok_or(Error::State)?;
        PublicationTask::new(
            id,
            group,
            &plan,
            publishers[index % publishers.len()],
            plan.members()[index / publishers.len()],
            self.tickets,
        )
    }
    fn finished(&self) -> bool {
        self.completed == self.operations.len()
    }
}

/// Durable cohort progress. Completion means all exact deliveries were acknowledged
/// by their authenticated recipients; membership and history still need consent.
pub struct CohortProgress {
    /// Stable caller-persisted cohort ID.
    pub id: Id,
    /// Original shared plan, retained across interruption; keep it private.
    pub plan: InventoryPlan,
    /// Tickets selected once for every job in this plan.
    pub tickets: u32,
    /// Total publisher/producer jobs reserved before the first assignment.
    pub total: usize,
    /// Jobs whose forwarding and exact recipient acknowledgments are committed.
    pub completed: usize,
    /// Permanently cancelled; completion still counts only acknowledged jobs.
    pub cancelled: bool,
    /// Current assigned job, or none before first advance/after completion.
    pub current: Option<PublicationTask>,
    /// Recipients still owing acknowledgments for the current forwarded job.
    /// Empty does not mean the whole cohort is finished: inspect `completed`.
    pub waiting: Vec<Id>,
}
impl std::fmt::Debug for CohortProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CohortProgress([redacted])")
    }
}

pub(super) fn active(s: &State) -> bool {
    s.cohorts.iter().any(|c| !c.finished() && !c.cancelled)
}
pub(super) fn has_cancellation(s: &State) -> bool {
    s.cohorts.iter().any(|c| c.cancelled)
}
pub(super) fn retired_plan(s: &State, plan: &[u8]) -> bool {
    s.cohorts
        .iter()
        .any(|c| c.cancelled && c.plan.as_slice() == plan)
}
pub(super) fn allocations(s: &State) -> BTreeSet<Id> {
    s.publications
        .iter()
        .map(|j| j.task.id())
        .chain(s.cohorts.iter().flat_map(|c| c.operations.iter().copied()))
        .collect()
}
pub(super) fn reserved(s: &State, id: Id) -> bool {
    s.cohorts
        .iter()
        .any(|c| c.id == id || c.operations.contains(&id))
}
pub(super) fn validate(s: &State) -> Result<()> {
    if s.cohorts.len() > jobs::MAX_JOBS
        || s.cohorts
            .iter()
            .filter(|c| !c.finished() && !c.cancelled)
            .count()
            > 1
        || allocations(s).len() > jobs::MAX_JOBS
    {
        return Err(Error::Limit);
    }
    let jobs = s
        .publications
        .iter()
        .map(|j| (j.task.id(), j))
        .collect::<BTreeMap<_, _>>();
    let members = s.members.iter().map(|m| m.member).collect::<BTreeSet<_>>();
    let mut ids = BTreeSet::new();
    let mut plans = BTreeSet::new();
    let mut operations = BTreeSet::new();
    let mut last = None;
    let mut current = None;
    for cohort in &s.cohorts {
        let plan = cohort.plan()?;
        let publishers = plan.publishers();
        let total = plan
            .members()
            .len()
            .checked_mul(publishers.len())
            .ok_or(Error::Limit)?;
        if cohort.id == [0; 32]
            || !ids.insert(cohort.id)
            || last.is_some_and(|id| id >= cohort.id)
            || !plans.insert(cohort.plan.as_slice())
            || cohort.operations.len() != total
            || total > jobs::MAX_JOBS
            || cohort.completed > total
            || (cohort.cancelled && cohort.finished())
            || plan.members().iter().any(|m| !members.contains(m))
        {
            return Err(Error::State);
        }
        last = Some(cohort.id);
        if cohort.completed > 0
            && !cohort.finished()
            && !jobs.contains_key(&cohort.operations[cohort.completed])
        {
            return Err(Error::State);
        }
        // This also checks all task bounds when no work has been issued yet.
        cohort.task(s.scope.group, 0)?;
        for (index, id) in cohort.operations.iter().enumerate() {
            if *id == [0; 32] || !operations.insert(*id) {
                return Err(Error::State);
            }
            match jobs.get(id) {
                Some(job)
                    if index < cohort.completed
                        || (!cohort.finished() && index == cohort.completed) =>
                {
                    if job.task != cohort.task(s.scope.group, index)?
                        || (index < cohort.completed && !job.forwarded)
                        || (job.cancelled != (cohort.cancelled && index == cohort.completed))
                    {
                        return Err(Error::State);
                    }
                }
                None if index >= cohort.completed => {}
                _ => return Err(Error::State),
            }
        }
        if !cohort.finished() && !cohort.cancelled {
            current = cohort.operations.get(cohort.completed).copied();
            if cohort.completed > 0 && current.is_none_or(|id| !jobs.contains_key(&id)) {
                return Err(Error::State);
            }
        }
    }
    if ids
        .iter()
        .any(|id| jobs.contains_key(id) || operations.contains(id))
    {
        return Err(Error::State);
    }
    if active(s)
        && s.publications
            .iter()
            .any(|j| !j.forwarded && !j.cancelled && Some(j.task.id()) != current)
    {
        return Err(Error::State);
    }
    Ok(())
}

impl<A: Store, Q: Store> EnrollmentMailbox<A, Q> {
    /// Save a complete selected cohort before any offer is leased or job issued.
    /// The owner creates the shared plan and all job IDs atomically. Retry the same
    /// ID, members and tickets after an uncertain result; no seed recovery is used.
    pub fn begin_cohort(
        &mut self,
        id: Id,
        members: &[Id],
        tickets: u32,
        now: u64,
    ) -> Result<CohortProgress> {
        if id == [0; 32]
            || members.is_empty()
            || members.len() > 128
            || members.contains(&[0; 32])
            || tickets == 0
            || tickets > 32
        {
            return Err(Error::Limit);
        }
        let mut members = members.to_vec();
        members.sort();
        if members.windows(2).any(|m| m[0] == m[1]) {
            return Err(Error::Malformed);
        }
        self.cleanup_cancellations(now)?;
        let (revision, mut s) = self.load()?;
        for member in &members {
            s.member(*member, now)?;
        }
        if let Some(cohort) = s.cohorts.iter().find(|c| c.id == id) {
            if cohort.plan()?.members() != members || cohort.tickets != tickets {
                return Err(Error::Conflict);
            }
            return self.progress(&s, cohort);
        }
        let mut used = allocations(&s);
        if active(&s)
            || s.publications.iter().any(|j| !j.forwarded && !j.cancelled)
            || used.contains(&id)
        {
            return Err(Error::Conflict);
        }
        let plan = InventoryPlan::new(&members)?;
        let publishers = plan.publishers();
        let total = publishers
            .len()
            .checked_mul(members.len())
            .ok_or(Error::Limit)?;
        if used.len().checked_add(total).ok_or(Error::Limit)? > jobs::MAX_JOBS {
            return Err(Error::Limit);
        }
        let mut holders = BTreeMap::<Id, usize>::new();
        let mut records = 0usize;
        for producer in &members {
            for publisher in &publishers {
                for member in plan.required_offers(*publisher, *producer)? {
                    *holders.entry(member).or_default() += 1;
                    records = records.checked_add(1).ok_or(Error::Limit)?;
                }
            }
        }
        self.queue
            .check_capacity(&holders.into_iter().collect::<Vec<_>>(), records)?;
        used.insert(id);
        used.extend(s.cohorts.iter().map(|c| c.id));
        let mut operations = Vec::with_capacity(total);
        for _ in 0..total {
            let mut operation = [0; 32];
            OsRng
                .try_fill_bytes(&mut operation)
                .map_err(|_| Error::Crypto)?;
            if operation == [0; 32] || !used.insert(operation) {
                return Err(Error::Crypto);
            }
            operations.push(operation);
        }
        s.cohorts.push(Cohort {
            id,
            plan: Zeroizing::new(plan.to_private_bytes()),
            tickets,
            operations,
            completed: 0,
            cancelled: false,
        });
        s.cohorts.sort_by_key(|c| c.id);
        s.clock = now;
        Self::commit(&mut self.auth, Some(revision), &s)?;
        self.cohort_status(id)?.ok_or(Error::State)
    }
    fn progress(&self, s: &State, cohort: &Cohort) -> Result<CohortProgress> {
        let current = cohort
            .operations
            .get(cohort.completed)
            .and_then(|id| s.publications.iter().find(|j| j.task.id() == *id));
        let waiting = match current {
            Some(job) if job.forwarded && !job.cancelled => {
                let ids = job.result.as_ref().ok_or(Error::State)?;
                let pending = self
                    .queue
                    .pending_acknowledgments(ids)?
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                job.task
                    .required_offers()?
                    .into_iter()
                    .zip(ids)
                    .filter_map(|(member, id)| pending.contains(id).then_some(member))
                    .collect()
            }
            _ => Vec::new(),
        };
        Ok(CohortProgress {
            id: cohort.id,
            plan: cohort.plan()?,
            tickets: cohort.tickets,
            total: cohort.operations.len(),
            completed: cohort.completed,
            cancelled: cohort.cancelled,
            current: current.map(|j| j.task.clone()),
            waiting,
        })
    }
    /// Read the original protected plan and current assignment without advancing it.
    pub fn cohort_status(&self, id: Id) -> Result<Option<CohortProgress>> {
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        let (_, s) = self.load()?;
        s.cohorts
            .iter()
            .find(|c| c.id == id)
            .map(|c| self.progress(&s, c))
            .transpose()
    }
    /// Recover unfinished plans locally. Pages are ordered, bounded and not snapshots.
    pub fn pending_cohorts(&self, after: Option<Id>, limit: usize) -> Result<Vec<CohortProgress>> {
        if after == Some([0; 32]) || limit == 0 || limit > 16 {
            return Err(Error::Limit);
        }
        let (_, s) = self.load()?;
        s.cohorts
            .iter()
            .filter(|c| !c.finished() && !c.cancelled && after.is_none_or(|id| c.id > id))
            .take(limit)
            .map(|c| self.progress(&s, c))
            .collect()
    }
    /// Issue at most one next job, after the preceding job's exact delivery set
    /// has been durably acknowledged. All devices must still be authorized. This
    /// never supplies setup/membership approval or assumes an offline import.
    pub fn advance_cohort(&mut self, id: Id, now: u64) -> Result<CohortProgress> {
        let (revision, mut s) = self.load()?;
        let index = s
            .cohorts
            .iter()
            .position(|c| c.id == id)
            .ok_or(Error::Unauthorized)?;
        let cohort = &s.cohorts[index];
        if cohort.cancelled {
            return Err(Error::Unauthorized);
        }
        for member in cohort.plan()?.members() {
            s.member(*member, now)?;
        }
        if cohort.finished() {
            return self.progress(&s, cohort);
        }
        if let Some(job) = s
            .publications
            .iter()
            .find(|j| j.task.id() == cohort.operations[cohort.completed])
        {
            if !job.forwarded && job.result.is_some() {
                self.resume_forwarding(job.task.id(), now)?;
                // A successful resume durably marks this one current job forwarded;
                // this second pass can only inspect acknowledgments/advance once.
                return self.advance_cohort(id, now);
            }
            if !job.forwarded
                || !self
                    .queue
                    .pending_acknowledgments(job.result.as_ref().ok_or(Error::State)?)?
                    .is_empty()
            {
                return self.progress(&s, cohort);
            }
            s.cohorts[index].completed += 1;
        }
        let cohort = &s.cohorts[index];
        if !cohort.finished() {
            let task = cohort.task(s.scope.group, cohort.completed)?;
            s.publications.push(StoredPublication::new(task));
            s.publications.sort_by_key(|j| j.task.id());
        }
        s.clock = now;
        Self::commit(&mut self.auth, Some(revision), &s)?;
        self.cohort_status(id)?.ok_or(Error::State)
    }
    /// Permanently stop this cohort and its current job. This is trusted local
    /// owner policy, available even if a selected device is revoked or offline.
    /// Retire queued outputs before permitting replacement work. Remote devices
    /// separately retire their leased keys/jobs; excluded devices need not respond.
    /// This never revokes issued certificates, imported pools or membership.
    pub fn cancel_cohort(&mut self, id: Id, now: u64) -> Result<CohortProgress> {
        let (revision, mut s) = self.load()?;
        s.time(now)?;
        let index = s
            .cohorts
            .iter()
            .position(|c| c.id == id)
            .ok_or(Error::Unauthorized)?;
        if s.cohorts[index].finished() {
            return Err(Error::Conflict);
        }
        if !s.cohorts[index].cancelled {
            stop(&mut s, index);
            s.clock = now;
            Self::commit(&mut self.auth, Some(revision), &s)?;
        }
        self.cleanup_cancellations(now)?;
        self.cohort_status(id)?.ok_or(Error::State)
    }
}

fn stop(s: &mut State, index: usize) {
    let cohort = &mut s.cohorts[index];
    cohort.cancelled = true;
    let operation = cohort.operations[cohort.completed];
    if let Some(job) = s.publications.iter_mut().find(|j| j.task.id() == operation) {
        job.cancelled = true;
        job.pending.clear();
    }
}

/// Cancel unfinished work that includes any removed member in the same
/// witnessed transaction that withdraws its mailbox access.
pub(super) fn cancel_removed(s: &mut State, removed: &BTreeSet<Id>) -> Result<()> {
    if removed.is_empty() {
        return Ok(());
    }
    for index in 0..s.cohorts.len() {
        let c = &s.cohorts[index];
        if !c.cancelled && !c.finished() && c.plan()?.members().iter().any(|m| removed.contains(m))
        {
            stop(s, index);
        }
    }
    for job in &mut s.publications {
        if !job.forwarded
            && !job.cancelled
            && job
                .task
                .plan()?
                .members()
                .iter()
                .any(|m| removed.contains(m))
        {
            job.cancelled = true;
            job.pending.clear();
        }
    }
    Ok(())
}
