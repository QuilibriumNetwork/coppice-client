//! Local account admission on a member-held group owner.
use super::{cohorts, EnrollmentMailbox, EnrollmentScope, Error, Id, Result, Store, MAX_MEMBERS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

// A removed member keeps its identity reservation so old queues and signed
// offers can never become available to a later admission.
pub(super) const MAX_RETAINED: usize = 4096;
const MAX_REVISION: u64 = (1 << 53) - 1;

/// The current private account list for an owner-managed enrollment mailbox.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentAccounts {
    /// The witnessed revision of this account list, starting at one.
    pub revision: u64,
    /// Sorted permitted account IDs. Each device still needs explicit admission.
    pub accounts: Vec<Id>,
}
pub(super) type ManagedAccounts = EnrollmentAccounts;

/// A locally admitted endpoint whose account still authorizes its device and whose
/// original group credential the owner explicitly shared with the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedDevice {
    /// Coppice member identity used in an encryption roster.
    pub member: Id,
    /// Account root that signed the group binding.
    pub account: Id,
    /// Device on that account.
    pub device: Id,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChannelPlan {
    operation: Id,
    base: Option<Id>,
    members: Vec<Id>,
    tickets: u32,
}

impl ChannelPlan {
    pub(super) fn validate(&self, state: &super::State) -> Result<()> {
        if state.access.is_none()
            || self.operation == [0; 32]
            || self.base == Some([0; 32])
            || !(1..=32).contains(&self.tickets)
            || self.members.is_empty()
            || self.members.len() > MAX_MEMBERS
            || self.members[0] == [0; 32]
            || !self.members.windows(2).all(|p| p[0] < p[1])
        {
            return Err(Error::State);
        }
        Ok(())
    }
}

impl EnrollmentAccounts {
    pub(super) fn initial(scope: &EnrollmentScope) -> Result<Self> {
        let initial = Self {
            revision: 1,
            accounts: scope.accounts.clone(),
        };
        initial.validate(scope)?;
        Ok(initial)
    }

    pub(super) fn validate(&self, scope: &EnrollmentScope) -> Result<()> {
        if scope.accounts.len() != 1
            || !(1..=MAX_REVISION).contains(&self.revision)
            || self.accounts.is_empty()
            || self.accounts.len() > MAX_MEMBERS
            || self.accounts.contains(&[0; 32])
            || !self.accounts.windows(2).all(|p| p[0] < p[1])
            || self.accounts.binary_search(&scope.accounts[0]).is_err()
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

impl<A: Store, Q: Store> EnrollmentMailbox<A, Q> {
    /// Read the locally witnessed account list. A fixed DM or account-sync
    /// mailbox never accepts managed account operations.
    pub fn managed_accounts(&self) -> Result<EnrollmentAccounts> {
        self.load()?.1.access.ok_or(Error::Unauthorized)
    }

    /// Read the desired channel audience from one witnessed owner snapshot. A
    /// stale or missing root observation cannot silently remove an admitted
    /// device. Incomplete admissions await explicit sharing. The caller must
    /// still provision receiving keys and commit an authenticated membership.
    pub fn managed_roster(&self, now: u64) -> Result<(u64, Vec<AdmittedDevice>)> {
        let (_, state) = self.load()?;
        let access = state.access.as_ref().ok_or(Error::Unauthorized)?;
        state.time(now)?;
        let mut devices = Vec::new();
        for member in state
            .members
            .iter()
            .filter(|m| !m.removed && !m.paused && m.shared.is_some())
        {
            let statement = state.head(member.account, now)?;
            if statement.device(&member.device).is_some() {
                devices.push(AdmittedDevice {
                    member: member.member,
                    account: member.account,
                    device: member.device,
                });
            }
        }
        devices.sort_unstable_by_key(|d| d.member);
        Ok((access.revision, devices))
    }

    /// Advance receiving-key distribution for the founder's endpoint and the
    /// complete independently refreshed admission roster. Persist the operation
    /// before allocating keys. After a roster change only this channel's own
    /// obsolete plan can be cancelled. A device never has to rejoin to retry.
    /// `base` is the endpoint's authenticated previous era, or None at creation.
    /// Membership and earlier history require their own decisions.
    pub fn advance_managed_channel(
        &mut self,
        author: Id,
        base: Option<Id>,
        tickets: u32,
        now: u64,
    ) -> Result<super::CohortProgress> {
        if base == Some([0; 32]) || !(1..=32).contains(&tickets) {
            return Err(Error::Malformed);
        }
        let (_, roster) = self.managed_roster(now)?;
        if !roster
            .iter()
            .any(|d| d.member == author && d.account == self.scope.accounts[0])
        {
            return Err(Error::Unauthorized);
        }
        let members: Vec<_> = roster.into_iter().map(|d| d.member).collect();
        let (_, state) = self.load()?;
        if let Some(prior) = state.channel {
            let progress = self.cohort_status(prior.operation)?;
            if prior.base == base
                && prior.members == members
                && prior.tickets == tickets
                && !progress.as_ref().is_some_and(|c| c.cancelled)
            {
                if progress.is_none() {
                    self.begin_cohort(prior.operation, &members, tickets, now)?;
                }
                return self.advance_cohort(prior.operation, now);
            }
            if progress.is_some_and(|c| !c.cancelled && c.completed < c.total) {
                self.cancel_cohort(prior.operation, now)?;
            }
        }
        let (revision, mut state) = self.load()?;
        let operation = rand::random();
        state.channel = Some(ChannelPlan {
            operation,
            base,
            members: members.clone(),
            tickets,
        });
        state.clock = now;
        Self::commit(&mut self.auth, Some(revision), &state)?;
        self.begin_cohort(operation, &members, tickets, now)?;
        self.advance_cohort(operation, now)
    }

    /// Check the exact live assignment before an owner releases a decision for
    /// it. Already queued work never supplies its own authorization.
    pub fn managed_channel_progress(
        &self,
        author: Id,
        operation: Id,
        now: u64,
    ) -> Result<super::CohortProgress> {
        let (_, roster) = self.managed_roster(now)?;
        let (_, state) = self.load()?;
        let plan = state.channel.ok_or(Error::Unauthorized)?;
        if !roster
            .iter()
            .any(|d| d.account == self.scope.accounts[0] && d.member == author)
            || plan.operation != operation
            || !roster
                .iter()
                .map(|d| d.member)
                .eq(plan.members.iter().copied())
        {
            return Err(Error::Unauthorized);
        }
        let progress = self.cohort_status(operation)?.ok_or(Error::State)?;
        if progress.cancelled
            || progress.plan.members() != plan.members
            || progress.tickets != plan.tickets
        {
            return Err(Error::Unauthorized);
        }
        Ok(progress)
    }

    /// Reserve one verified setup request per publication. Reopening after a
    /// lost approval reply may grant that same request only.
    pub fn reserve_managed_inventory(
        &mut self,
        author: Id,
        operation: Id,
        request: &crate::SetupRequest,
        now: u64,
    ) -> Result<()> {
        let progress = self.managed_channel_progress(author, operation, now)?;
        let job = progress.current.ok_or(Error::Unauthorized)?;
        progress.plan.verify_setup_assignment(
            self.scope.group,
            job.publisher(),
            job.producer(),
            progress.tickets,
            request,
        )?;
        let id = crate::Approval::Inventory(request).commitment();
        let (revision, mut state) = self.load()?;
        let stored = state
            .publications
            .iter_mut()
            .find(|p| p.task.id() == job.id() && !p.cancelled && !p.forwarded)
            .ok_or(Error::Unauthorized)?;
        match stored.channel_approval {
            Some(prior) if prior == id => Ok(()),
            Some(_) => Err(Error::Conflict),
            None => {
                stored.channel_approval = Some(id);
                state.clock = now;
                Self::commit(&mut self.auth, Some(revision), &state)
            }
        }
    }

    /// Commit an exact, locally approved replacement of the account list. On
    /// removal, old bound devices lose private mailbox access permanently and
    /// work for an excluded cohort is cancelled. Readmission requires a fresh
    /// group endpoint and current account evidence. Coppice membership still
    /// requires its own signed transition and new receiving keys.
    pub fn replace_accounts(
        &mut self,
        expected: u64,
        accounts: Vec<Id>,
        now: u64,
    ) -> Result<EnrollmentAccounts> {
        let (revision, mut state) = self.load()?;
        state.time(now)?;
        let current = state.access.as_ref().ok_or(Error::Unauthorized)?;
        if expected == 0 || expected > MAX_REVISION {
            return Err(Error::Malformed);
        }
        if current.accounts == accounts
            && (expected == current.revision || expected.checked_add(1) == Some(current.revision))
        {
            let result = current.clone();
            self.cleanup_cancellations(now)?;
            return Ok(result);
        }
        if expected != current.revision {
            return Err(Error::Conflict);
        }
        let next = EnrollmentAccounts {
            revision: expected.checked_add(1).ok_or(Error::Limit)?,
            accounts,
        };
        next.validate(&self.scope)?;
        let mut removed = BTreeSet::new();
        for member in &mut state.members {
            if !member.removed && next.accounts.binary_search(&member.account).is_err() {
                member.removed = true;
                member.paused = false;
                member.shared = None;
                removed.insert(member.member);
            }
        }
        for head in &mut state.heads {
            if next
                .accounts
                .binary_search(&head.statement.account_id())
                .is_err()
            {
                head.fresh_until = 0;
            }
        }
        cohorts::cancel_removed(&mut state, &removed)?;
        state.access = Some(next.clone());
        state.clock = now;
        Self::commit(&mut self.auth, Some(revision), &state)?;
        self.cleanup_cancellations(now)?;
        Ok(next)
    }

    /// Leave one admitted device out of later receiving-key rounds while it is
    /// unreachable, so the rest of the audience can advance without it. Its
    /// account stays allowed, and the device keeps its member record and private
    /// mailbox, so `readmit_member` restores it to the roster; until then it
    /// receives no new channel keys. Unfinished work that includes it is
    /// cancelled in the same commit. The owner's author device cannot be paused.
    /// Returns the paused devices.
    pub fn pause_member(&mut self, author: Id, member: Id, now: u64) -> Result<Vec<AdmittedDevice>> {
        let (revision, mut state) = self.load()?;
        state.time(now)?;
        if state.access.is_none() || member == author {
            return Err(Error::Unauthorized);
        }
        if !state.members.iter().any(|m| {
            !m.removed && !m.paused && m.member == author && m.account == self.scope.accounts[0]
        }) {
            return Err(Error::Unauthorized);
        }
        let target = state
            .members
            .iter_mut()
            .find(|m| !m.removed && m.member == member && m.shared.is_some())
            .ok_or(Error::Unauthorized)?;
        if !target.paused {
            target.paused = true;
            cohorts::cancel_removed(&mut state, &BTreeSet::from([member]))?;
            state.clock = now;
            Self::commit(&mut self.auth, Some(revision), &state)?;
            self.cleanup_cancellations(now)?;
        }
        self.paused_members()
    }

    /// Let a paused device back in. A device left out of a round cannot rejoin later
    /// rounds with its old endpoint, so this retires the paused member record: the
    /// old endpoint loses its private mailbox, and the same account device can enroll
    /// a fresh endpoint through the ordinary admission. The account stays allowed.
    /// Returns the devices still paused.
    pub fn readmit_member(&mut self, member: Id, now: u64) -> Result<Vec<AdmittedDevice>> {
        let (revision, mut state) = self.load()?;
        state.time(now)?;
        if state.access.is_none() {
            return Err(Error::Unauthorized);
        }
        let target = state
            .members
            .iter_mut()
            .find(|m| !m.removed && m.member == member && m.paused)
            .ok_or(Error::Unauthorized)?;
        target.paused = false;
        target.removed = true;
        target.shared = None;
        cohorts::cancel_removed(&mut state, &BTreeSet::from([member]))?;
        state.clock = now;
        Self::commit(&mut self.auth, Some(revision), &state)?;
        self.cleanup_cancellations(now)?;
        self.paused_members()
    }

    /// The devices the owner has paused, in member order.
    pub fn paused_members(&self) -> Result<Vec<AdmittedDevice>> {
        let (_, state) = self.load()?;
        state.access.as_ref().ok_or(Error::Unauthorized)?;
        let mut devices: Vec<_> = state
            .members
            .iter()
            .filter(|m| !m.removed && m.paused)
            .map(|m| AdmittedDevice {
                member: m.member,
                account: m.account,
                device: m.device,
            })
            .collect();
        devices.sort_unstable_by_key(|d| d.member);
        Ok(devices)
    }
}
