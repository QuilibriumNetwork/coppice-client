//! Cancellation receipts are distinct from successful private delivery.
use super::*;

/// Authenticated owner instruction to retire one exact task and this holder's
/// optional permanent lease. Never interpret it as membership removal or import.
pub struct EnrollmentRetirement {
    /// Original immutable assignment.
    pub task: PublicationTask,
    /// Exact signed receiving offer leased to this job, if any.
    pub offer: Option<JoinRequest>,
}
impl std::fmt::Debug for EnrollmentRetirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrollmentRetirement([redacted])")
    }
}
pub(super) fn ready(s: &State, member: Id) -> Result<()> {
    for job in &s.publications {
        if job.cancelled
            && !job.retired.contains(&member)
            && job.task.required_offers()?.contains(&member)
        {
            return Err(Error::Inventory);
        }
    }
    Ok(())
}
impl<A: Store, Q: Store> EnrollmentMailbox<A, Q> {
    pub(super) fn cleanup_cancellations(&mut self, now: u64) -> Result<()> {
        let (revision, mut s) = self.load()?;
        s.time(now)?;
        let mut changed = false;
        for job in s
            .publications
            .iter_mut()
            .filter(|j| j.cancelled && !j.cleanup_done)
        {
            self.queue
                .discard_cancelled(job.result.as_deref().unwrap_or_default())?;
            job.cleanup_done = true;
            changed = true;
        }
        if changed {
            s.clock = now;
            Self::commit(&mut self.auth, Some(revision), &s)?;
        }
        Ok(())
    }
    pub(super) fn retirements(
        &self,
        member: Id,
        after: Option<Id>,
        limit: usize,
    ) -> Result<Vec<EnrollmentRetirement>> {
        let (_, s) = self.load()?;
        let mut result = Vec::new();
        for job in &s.publications {
            if job.cancelled
                && !job.retired.contains(&member)
                && after.is_none_or(|id| job.task.id() > id)
                && job.task.required_offers()?.contains(&member)
            {
                result.push(EnrollmentRetirement {
                    task: job.task.clone(),
                    offer: self.queue.leased_offer(member, job.task.id())?,
                });
                if result.len() == limit {
                    break;
                }
            }
        }
        Ok(result)
    }
    pub(super) fn acknowledge_retirement(&mut self, member: Id, id: Id, now: u64) -> Result<()> {
        let (revision, mut s) = self.load()?;
        let job = s
            .publications
            .iter_mut()
            .find(|j| j.task.id() == id)
            .ok_or(Error::Unauthorized)?;
        if !job.cancelled || !job.cleanup_done || !job.task.required_offers()?.contains(&member) {
            return Err(Error::Unauthorized);
        }
        if job.retired.insert(member) {
            s.clock = now;
            Self::commit(&mut self.auth, Some(revision), &s)?;
        }
        Ok(())
    }
}
