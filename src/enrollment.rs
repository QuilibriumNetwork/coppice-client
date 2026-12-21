//! Account-authenticated private enrollment mailboxes on member-held owner devices.
//!
//! This is an application protocol inside the existing sealed governance channel;
//! delivery infrastructure sees only opaque owner RPCs. Local admission, root refresh,
//! work assignment remain trusted local operations. A remote publisher can obtain
//! only the offers assigned to its job and submit that job's exact delivery set.
//! Admission here grants mailbox access only, not Coppice membership or history.
mod access;
mod cohorts;
mod jobs;
mod retirements;
mod wire;
use access::ManagedAccounts;
pub use access::{AdmittedDevice, EnrollmentAccounts};
use cohorts::Cohort;
pub use cohorts::CohortProgress;
pub use jobs::PublicationTask;
use jobs::StoredPublication;
pub use retirements::EnrollmentRetirement;
pub use wire::{exchange, request_frame, MailboxRequest, MailboxResponse, MAX_FRAME_BYTES};

use crate::{
    identity::{AccountStatement, GroupDeviceBinding, RequestProof},
    EnrollmentExchange, EnrollmentLimits, Error, Id, JoinRequest, PrivateEnrollment, Result,
    Snapshot, Store, StoredEnrollment,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Maximum trusted root-discovery freshness interval, in seconds.
pub const MAX_ROOT_AGE: u64 = 300;
const MAX_STATE: usize = 8 * 1024 * 1024;
const MAX_MEMBERS: usize = 128;
const MAX_NONCES: usize = 4096;
const MIN_ACCOUNT_NONCE_BUDGET: usize = 256;

/// Domain-separated proof target from independently verified group/owner routing.
pub fn signing_target(group: Id, owner_route: Id) -> Result<String> {
    if group == [0; 32] || owner_route == [0; 32] {
        return Err(Error::Malformed);
    }
    Ok(format!(
        "/coppice/private-enrollment/1/{}/{}",
        hex::encode(group),
        hex::encode(owner_route)
    ))
}

/// Immutable, independently chosen mailbox scope. Supply the same value on reopen.
/// Fixed mailboxes pin every account here. An owner-managed mailbox pins its one
/// founding account here and journals subsequent admission decisions separately.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentScope {
    /// Application's account-identity namespace.
    pub application: String,
    /// Independently pinned deployment identity.
    pub deployment: Id,
    /// Coppice group whose private offers and messages are being coordinated.
    pub group: Id,
    /// Independently verified owner contact route; also bound by every caller proof.
    pub owner_route: Id,
    /// Sorted, distinct account roots approved by the application (1..=128).
    pub accounts: Vec<Id>,
}
/// Protected account pin for independently fetching the next discovery revisions.
pub struct EnrollmentPin {
    /// Highest verified root-statement revision.
    pub revision: u64,
    /// Canonical statement digest at that revision.
    pub digest: Id,
    /// Original freshness deadline; zero marks incomplete catch-up with access blocked.
    pub fresh_until: u64,
}
impl EnrollmentScope {
    fn validate(&self) -> Result<()> {
        if self.application.is_empty()
            || self.application.len() > 64
            || !self
                .application
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || [self.deployment, self.group, self.owner_route].contains(&[0; 32])
            || self.accounts.is_empty()
            || self.accounts.len() > MAX_MEMBERS
            || self.accounts.contains(&[0; 32])
            || !self.accounts.windows(2).all(|p| p[0] < p[1])
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
    /// Domain-separated signing target. Sign `POST`, this target and the exact
    /// `MailboxRequest::to_bytes()` using the currently authorized account device.
    pub fn target(&self) -> Result<String> {
        self.validate()?;
        signing_target(self.group, self.owner_route)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    statement: AccountStatement,
    fresh_until: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    member: Id,
    account: Id,
    device: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared: Option<MemberRecord>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
    /// Left out of receiving-key rounds by the owner while unreachable. The
    /// account stays allowed and the device keeps its record and mailbox.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    paused: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberRecord {
    binding: GroupDeviceBinding,
    #[serde(with = "wire::bytes")]
    offer: Zeroizing<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Nonce {
    account: Id,
    nonce: Id,
    expires: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    ready: bool,
    scope: EnrollmentScope,
    clock: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access: Option<ManagedAccounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    channel: Option<access::ChannelPlan>,
    heads: Vec<Head>,
    members: Vec<Member>,
    nonces: Vec<Nonce>,
    #[serde(default)]
    publications: Vec<StoredPublication>,
    #[serde(default)]
    cohorts: Vec<Cohort>,
}
impl State {
    fn accounts(&self) -> &[Id] {
        self.access
            .as_ref()
            .map_or(&self.scope.accounts, |a| &a.accounts)
    }
    fn head(&self, account: Id, now: u64) -> Result<&AccountStatement> {
        self.time(now)?;
        if self.accounts().binary_search(&account).is_err() {
            return Err(Error::Unauthorized);
        }
        let h = self
            .heads
            .iter()
            .find(|h| h.statement.account_id() == account)
            .ok_or(Error::Unauthorized)?;
        if now >= h.fresh_until {
            return Err(Error::Unauthorized);
        }
        Ok(&h.statement)
    }
    fn member(&self, id: Id, now: u64) -> Result<&Member> {
        let m = self
            .members
            .iter()
            .find(|m| !m.removed && m.member == id)
            .ok_or(Error::Unauthorized)?;
        self.head(m.account, now)?
            .device(&m.device)
            .ok_or(Error::Unauthorized)?;
        Ok(m)
    }
    fn time(&self, now: u64) -> Result<()> {
        if now == 0 || now < self.clock {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        if let Some(access) = &self.access {
            access.validate(&self.scope)?;
        }
        if let Some(plan) = &self.channel {
            plan.validate(self)?;
        }
        let slots = if self.access.is_some() {
            access::MAX_RETAINED
        } else {
            MAX_MEMBERS
        };
        if self.version != if self.access.is_some() { 5 } else { 4 }
            || self.heads.len() > slots
            || self.members.len() > slots
            || self.members.iter().filter(|m| !m.removed).count() > MAX_MEMBERS
            || self.nonces.len() > MAX_NONCES
        {
            return Err(Error::State);
        }
        let mut roots = BTreeSet::new();
        for h in &self.heads {
            let id = h.statement.account_id();
            if (self.access.is_none() && !self.scope.accounts.contains(&id))
                || !roots.insert(id)
                || h.statement.application != self.scope.application
                || h.statement.deployment != self.scope.deployment
                || h.fresh_until > self.clock.saturating_add(MAX_ROOT_AGE)
            {
                return Err(Error::State);
            }
        }
        let mut members = BTreeSet::new();
        let mut devices = BTreeSet::new();
        for m in &self.members {
            if m.member == [0; 32]
                || m.device == [0; 32]
                || !roots.contains(&m.account)
                || !members.insert(m.member)
                || (m.removed && (self.access.is_none() || m.shared.is_some()))
                || (m.paused && (m.removed || self.access.is_none() || m.shared.is_none()))
                || (!m.removed
                    && (self.accounts().binary_search(&m.account).is_err()
                        || !devices.insert((m.account, m.device))))
                || m.shared.as_ref().is_some_and(|r| {
                    r.binding.member != m.member
                        || r.binding.account != m.account
                        || r.binding.device != m.device
                        || r.binding.group != self.scope.group
                        || r.offer.is_empty()
                        || r.offer.len() > 64 * 1024
                })
            {
                return Err(Error::State);
            }
        }
        jobs::validate_jobs(&self.publications, &self.scope, &members)?;
        cohorts::validate(self)?;
        let mut nonces = BTreeSet::new();
        for n in &self.nonces {
            if !roots.contains(&n.account)
                || n.nonce == [0; 32]
                || n.expires > self.clock.saturating_add(600)
                || !nonces.insert((n.account, n.nonce))
            {
                return Err(Error::State);
            }
        }
        Ok(())
    }
}

/// Durable caller authorization plus Coppice's durable one-use offer/queue store.
/// Give each store its own encrypted, independently witnessed scope on the trusted
/// owner device. Never clone, restore, share with a relay or silently recreate either.
/// Serialize all local and remote operations on the same worker.
pub struct EnrollmentMailbox<A: Store, Q: Store> {
    auth: A,
    queue: StoredEnrollment<Q>,
    scope: EnrollmentScope,
    owner_managed: bool,
}
impl<A: Store, Q: Store> EnrollmentMailbox<A, Q> {
    /// Create both new stores. The authorization reservation precedes queue creation;
    /// interrupted initialization refuses reopen/recreation instead of losing leases.
    pub fn create(
        auth: A,
        queue: Q,
        scope: EnrollmentScope,
        limits: EnrollmentLimits,
    ) -> Result<Self> {
        Self::initialize(auth, queue, scope, limits, false)
    }
    /// Create an owner-managed mailbox anchored to one founding account. Only
    /// the local owner handle may change the private set of permitted accounts.
    pub fn create_managed(
        auth: A,
        queue: Q,
        scope: EnrollmentScope,
        limits: EnrollmentLimits,
    ) -> Result<Self> {
        Self::initialize(auth, queue, scope, limits, true)
    }
    fn initialize(
        mut auth: A,
        queue: Q,
        scope: EnrollmentScope,
        limits: EnrollmentLimits,
        owner_managed: bool,
    ) -> Result<Self> {
        scope.validate()?;
        let access = if owner_managed {
            Some(ManagedAccounts::initial(&scope)?)
        } else {
            None
        };
        if auth.load()?.is_some() || queue.load()?.is_some() {
            return Err(Error::Conflict);
        }
        let mut state = State {
            version: if owner_managed { 5 } else { 4 },
            access,
            channel: None,
            ready: false,
            scope: scope.clone(),
            clock: 0,
            heads: Vec::new(),
            members: Vec::new(),
            nonces: Vec::new(),
            publications: Vec::new(),
            cohorts: Vec::new(),
        };
        Self::commit(&mut auth, None, &state)?;
        let queue = StoredEnrollment::create(queue, scope.group, limits)?;
        state.ready = true;
        Self::commit(&mut auth, Some(1), &state)?;
        Ok(Self {
            auth,
            queue,
            scope,
            owner_managed,
        })
    }
    /// Open the original stores under an independently saved scope. Missing,
    /// incomplete, foreign or rolled-back state must be treated as lost state.
    pub fn open(
        auth: A,
        queue: Q,
        scope: EnrollmentScope,
        limits: EnrollmentLimits,
    ) -> Result<Self> {
        Self::restore(auth, queue, scope, limits, false)
    }
    /// Reopen the same owner-managed group. A fixed mailbox cannot be converted.
    pub fn open_managed(
        auth: A,
        queue: Q,
        scope: EnrollmentScope,
        limits: EnrollmentLimits,
    ) -> Result<Self> {
        Self::restore(auth, queue, scope, limits, true)
    }
    fn restore(
        auth: A,
        queue: Q,
        scope: EnrollmentScope,
        limits: EnrollmentLimits,
        owner_managed: bool,
    ) -> Result<Self> {
        scope.validate()?;
        let result = Self {
            owner_managed,
            auth,
            queue: StoredEnrollment::open(queue, limits)?,
            scope,
        };
        let (_, state) = result.load()?;
        for h in &state.heads {
            h.statement
                .verify(&result.scope.application, &result.scope.deployment)?;
        }
        Ok(result)
    }
    fn load(&self) -> Result<(u64, State)> {
        let snapshot = self.auth.load()?.ok_or(Error::State)?;
        if snapshot.bytes.len() > MAX_STATE {
            return Err(Error::Limit);
        }
        let mut state: State = serde_json::from_slice(&snapshot.bytes).map_err(|_| Error::State)?;
        if state.version == 1 || state.version == 2 {
            if (state.version == 1 && !state.publications.is_empty()) || !state.cohorts.is_empty() {
                return Err(Error::State);
            }
            state.version = 3;
        }
        if state.version == 3 {
            if state
                .publications
                .iter()
                .any(|j| j.cancelled || j.cleanup_done || !j.retired.is_empty())
                || cohorts::has_cancellation(&state)
            {
                return Err(Error::State);
            }
            state.version = 4;
        }
        state.validate()?;
        if !state.ready
            || state.scope != self.scope
            || state.access.is_some() != self.owner_managed
            || self.queue.group_id()? != self.scope.group
        {
            return Err(Error::Unauthorized);
        }
        Ok((snapshot.revision, state))
    }
    fn commit(auth: &mut A, expected: Option<u64>, state: &State) -> Result<()> {
        state.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(state).map_err(|_| Error::State)?);
        if bytes.len() > MAX_STATE {
            return Err(Error::Limit);
        }
        auth.commit(
            expected,
            Snapshot {
                revision: expected.unwrap_or(0).checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )
    }
    /// Refresh a root from independent authenticated current-account discovery.
    /// The first head may be current; later heads must be identical or consecutive.
    /// `now` is trusted local Unix time. `fresh_until` must reflect the original
    /// lookup's freshness, not the time a cached result was handed to this method.
    /// This operation is local-only; never accept a remote-supplied current head.
    pub fn observe(
        &mut self,
        statement: AccountStatement,
        now: u64,
        fresh_until: u64,
    ) -> Result<()> {
        self.observe_chain(&[statement], now, Some(fresh_until))
    }
    /// Read a protected pin for an allowed root. `None` means this reserved root
    /// has not been observed; missing authorization state is always an error.
    pub fn account_pin(&self, account: Id) -> Result<Option<EnrollmentPin>> {
        let (_, s) = self.load()?;
        if s.accounts().binary_search(&account).is_err() {
            return Err(Error::Unauthorized);
        }
        s.heads
            .iter()
            .find(|h| h.statement.account_id() == account)
            .map(|h| {
                Ok(EnrollmentPin {
                    revision: h.statement.revision,
                    digest: h.statement.digest()?,
                    fresh_until: h.fresh_until,
                })
            })
            .transpose()
    }
    /// Atomically advance through 1..=128 consecutive, independently verified root
    /// statements. Only the last statement becomes visible. Supply a freshness
    /// deadline only when that last head was independently confirmed current; `None`
    /// persists an intermediate catch-up pin with mailbox access blocked, even after
    /// restart. Retry an uncertain batch unchanged; overlap with the stored pin is
    /// accepted, while rollback, forks and gaps are rejected. This is local-only.
    pub fn observe_chain(
        &mut self,
        statements: &[AccountStatement],
        now: u64,
        fresh_until: Option<u64>,
    ) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.time(now)?;
        let maximum = now.checked_add(MAX_ROOT_AGE).ok_or(Error::Limit)?;
        if fresh_until.is_some_and(|until| until <= now || until > maximum) {
            return Err(Error::Unauthorized);
        }
        if statements.is_empty() || statements.len() > 128 {
            return Err(Error::Limit);
        }
        let mut bytes = 0usize;
        for (i, statement) in statements.iter().enumerate() {
            bytes = bytes
                .checked_add(statement.encode()?.len())
                .ok_or(Error::Limit)?;
            if bytes > MAX_STATE {
                return Err(Error::Limit);
            }
            statement.verify(&self.scope.application, &self.scope.deployment)?;
            if i > 0 {
                statement.follows(&statements[i - 1])?;
            }
        }
        let last = statements.last().ok_or(Error::State)?;
        let account = last.account_id();
        if s.accounts().binary_search(&account).is_err() {
            return Err(Error::Unauthorized);
        }
        let head = Head {
            statement: last.clone(),
            fresh_until: fresh_until.unwrap_or(0),
        };
        if let Some(prior) = s
            .heads
            .iter_mut()
            .find(|h| h.statement.account_id() == account)
        {
            let pin = prior.statement.digest()?;
            let overlaps = statements
                .iter()
                .map(AccountStatement::digest)
                .collect::<Result<Vec<_>>>()?
                .contains(&pin);
            if !overlaps {
                statements[0].follows(&prior.statement)?;
            }
            *prior = head;
        } else {
            s.heads.push(head);
        }
        s.clock = now;
        Self::commit(&mut self.auth, Some(rev), &s)
    }
    /// Explicit local mailbox admission after application enrollment review.
    /// A signed offer alone is insufficient. The binding, current account device,
    /// offer signature and group are checked; identity mappings are never replaced.
    /// Each account device can bind only one Coppice member in this mailbox.
    pub fn admit(
        &mut self,
        binding: &GroupDeviceBinding,
        offer: &JoinRequest,
        now: u64,
    ) -> Result<()> {
        let (rev, mut s) = self.load()?;
        offer.verify(&self.scope.group)?;
        binding.verify(
            s.head(binding.account, now)?,
            &self.scope.group,
            &offer.device_id(),
            &offer.to_private_bytes(),
        )?;
        let member = offer.device_id();
        if let Some(prior) = s.members.iter().find(|m| {
            m.member == member
                || (!m.removed && m.account == binding.account && m.device == binding.device)
        }) {
            if prior.removed
                || prior.member != member
                || prior.account != binding.account
                || prior.device != binding.device
            {
                return Err(Error::Conflict);
            }
        } else {
            s.members.push(Member {
                member,
                account: binding.account,
                device: binding.device,
                shared: None,
                removed: false,
                paused: false,
            });
        }
        s.clock = now;
        Self::commit(&mut self.auth, Some(rev), &s)
    }
    /// Let this admitted device exchange its original identity evidence with
    /// other devices explicitly selected for the same exchange. This is a
    /// trusted local decision, independent of mailbox admission and inventory
    /// leases. Renewed one-use offers are never returned by this operation.
    pub fn share_member_record(
        &mut self,
        binding: &GroupDeviceBinding,
        offer: &JoinRequest,
        now: u64,
    ) -> Result<()> {
        let (rev, mut state) = self.load()?;
        let member = state.member(offer.device_id(), now)?;
        if member.account != binding.account || member.device != binding.device {
            return Err(Error::Unauthorized);
        }
        offer.verify(&self.scope.group)?;
        let bytes = Zeroizing::new(offer.to_private_bytes());
        binding.verify(
            state.head(binding.account, now)?,
            &self.scope.group,
            &member.member,
            &bytes,
        )?;
        let member = state
            .members
            .iter_mut()
            .find(|m| m.member == binding.member)
            .ok_or(Error::Unauthorized)?;
        if let Some(prior) = &member.shared {
            if prior.offer != bytes {
                return Err(Error::Conflict);
            }
        } else {
            member.shared = Some(MemberRecord {
                binding: binding.clone(),
                offer: bytes,
            });
        }
        state.clock = now;
        Self::commit(&mut self.auth, Some(rev), &state)
    }

    /// Handle only this protocol's distinct private frame. Pass this as the
    /// application closure of `OwnerGovernance::handle_with`; `None` delegates
    /// ordinary governance. `now` must come from the trusted local host clock.
    pub fn dispatch(&mut self, bytes: &[u8], now: u64) -> Option<Result<Vec<u8>>> {
        wire::recognizes(bytes).then(|| self.handle(bytes, now))
    }
    fn handle(&mut self, bytes: &[u8], now: u64) -> Result<Vec<u8>> {
        let (proof, body) = wire::decode_frame(bytes)?;
        let command = MailboxRequest::from_bytes(body)?;
        let (rev, mut s) = self.load()?;
        let member = s.member(command.member(), now)?;
        if proof.account != member.account || proof.device != member.device {
            return Err(Error::Unauthorized);
        }
        proof.verify(
            s.head(proof.account, now)?,
            "POST",
            &self.scope.target()?,
            body,
            now,
        )?;
        Self::consume(&mut s, &proof, now)?;
        // A lost reply or failed queue commit consumes this proof. Retry the same
        // operation with a fresh proof; queue/lease idempotency is independently durable.
        Self::commit(&mut self.auth, Some(rev), &s)?;
        self.cleanup_cancellations(now)?;
        if matches!(
            command,
            MailboxRequest::Publish { .. }
                | MailboxRequest::Pending { .. }
                | MailboxRequest::PublicationTasks { .. }
                | MailboxRequest::PublicationOffers { .. }
        ) {
            retirements::ready(&s, command.member())?;
        }
        match command {
            MailboxRequest::ConfirmRoster { member, members } => {
                if s.member(member, now)?.shared.is_none() {
                    return Err(Error::Unauthorized);
                }
                let (_, admitted) = self.managed_roster(now)?;
                // A delivery membership may trail the owner's roster only while a newly
                // enrolled device has not supplied its receiving keys yet. Any non-empty
                // subset containing the caller never reaches a removed, paused, or revoked
                // device because managed_roster excludes all three.
                let allowed: BTreeSet<Id> = admitted.into_iter().map(|d| d.member).collect();
                wire::roster_confirmed(
                    !members.is_empty() && members.iter().all(|id| allowed.contains(id)),
                )
            }
            MailboxRequest::MemberRecord { member, subject } => {
                if s.member(member, now)?.shared.is_none() {
                    return Err(Error::Unauthorized);
                }
                let record = s
                    .member(subject, now)?
                    .shared
                    .as_ref()
                    .ok_or(Error::Unauthorized)?;
                wire::member_record(record)
            }
            MailboxRequest::Retirements {
                member,
                after,
                limit,
            } => wire::retirements(self.retirements(member, after, limit + 1)?, limit),
            MailboxRequest::AcknowledgeRetirement { member, id } => {
                self.acknowledge_retirement(member, id, now)?;
                wire::retirement_acknowledged(id)
            }
            MailboxRequest::Publish { member, offer } => {
                let offer = JoinRequest::from_private_bytes(&offer)?;
                if offer.device_id() != member {
                    return Err(Error::Unauthorized);
                }
                self.queue.publish_offer(&offer)?;
                wire::published()
            }
            MailboxRequest::Pending {
                member,
                after,
                limit,
            } => wire::pending(self.queue.pending(member, after, limit + 1)?, limit),
            MailboxRequest::Acknowledge { member, id } => {
                self.queue.acknowledge(member, id)?;
                wire::acknowledged()
            }
            MailboxRequest::PublicationTasks {
                member,
                after,
                limit,
            } => wire::publication_tasks(self.publication_tasks(Some(member), after, limit)?),
            MailboxRequest::PublicationOffers {
                member,
                id,
                after,
                limit,
            } => self.publication_offers(member, id, after, limit, now),
            MailboxRequest::CompletePublication {
                member,
                id,
                deliveries,
            } => {
                self.complete_publication(member, id, deliveries, now)?;
                wire::publication_completed(id)
            }
        }
    }
    fn consume(s: &mut State, proof: &RequestProof, now: u64) -> Result<()> {
        // Expiry is inclusive in RequestProof::verify. Keep the nonce at the boundary;
        // the persisted monotonic clock makes later pruning safe against clock rewind.
        s.nonces.retain(|n| n.expires >= now);
        if s.nonces
            .iter()
            .any(|n| n.account == proof.account && n.nonce == proof.nonce)
        {
            return Err(Error::Replay);
        }
        // The current audience determines each root's share. A two-root mailbox
        // leaves half the bounded replay log available to the other participant.
        let account_budget = (MAX_NONCES / s.accounts().len()).max(MIN_ACCOUNT_NONCE_BUDGET);
        if s.nonces.len() >= MAX_NONCES
            || s.nonces
                .iter()
                .filter(|n| n.account == proof.account)
                .count()
                >= account_budget
        {
            return Err(Error::Limit);
        }
        s.nonces.push(Nonce {
            account: proof.account,
            nonce: proof.nonce,
            expires: proof.timestamp.checked_add(300).ok_or(Error::Limit)?,
        });
        s.clock = now;
        Ok(())
    }
    fn checkpoint_member(&mut self, member: Id, now: u64) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.member(member, now)?;
        s.clock = now;
        Self::commit(&mut self.auth, Some(rev), &s)
    }
    /// Trusted scheduler only: atomically lease a fresh offer to this stable work ID.
    /// Retry the same pair after uncertain storage. This never admits membership.
    pub fn claim_offer(&mut self, member: Id, work: Id, now: u64) -> Result<JoinRequest> {
        if work == [0; 32] {
            return Err(Error::Malformed);
        }
        if cohorts::active(&self.load()?.1) {
            return Err(Error::Conflict);
        }
        let (_, s) = self.load()?;
        if cohorts::reserved(&s, work) || s.publications.iter().any(|j| j.task.id() == work) {
            return Err(Error::Conflict);
        }
        retirements::ready(&s, member)?;
        self.checkpoint_member(member, now)?;
        self.queue.claim_offer(member, work)
    }
    /// Trusted scheduler only: queue exact private work/delivery for a current admitted
    /// device. The receiver must verify and durably process it before acknowledging.
    /// Coppice's existing setup/membership approval still applies during processing.
    pub fn deliver(&mut self, item: &PrivateEnrollment, now: u64) -> Result<()> {
        // Refuse a permanently unreadable item before saving it to the bounded inbox.
        if item.to_private_bytes().len() > wire::MAX_ITEM_BYTES {
            return Err(Error::Limit);
        }
        if self.load()?.1.publications.iter().any(|j| {
            j.cancelled
                && j.result
                    .as_ref()
                    .is_some_and(|ids| ids.contains(&item.id()))
        }) {
            return Err(Error::Unauthorized);
        }
        self.checkpoint_member(item.recipient(), now)?;
        match item {
            PrivateEnrollment::Work(work) => self.queue.deliver_work(work),
            PrivateEnrollment::Delivery(delivery) => self.queue.deliver(delivery),
        }
    }
    /// Recover the independently witnessed providers at shutdown, never for backup.
    pub fn into_stores(self) -> (A, Q) {
        (self.auth, self.queue.into_store())
    }
}
impl<A: Store, Q: Store> std::fmt::Debug for EnrollmentMailbox<A, Q> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrollmentMailbox([redacted])")
    }
}
