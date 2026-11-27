//! Immutable, shared tree provisioning plans. Each fixed audience has one publisher.
mod durable;
use crate::{
    codec::{wire_struct, Wire},
    crypto, Error, Fetch, Id, Result,
};
pub use durable::{EnrollmentLimits, PrivateEnrollment, StoredEnrollment};
use std::collections::BTreeSet;
/// Private enrollment plan. Distribute once to the authenticated cohort; collect fresh
/// single-use offers before each publisher's ceremony. No ancestor derives a child pool.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct InventoryPlan {
    pub(crate) generation: Id,
    members: Vec<Id>,
}
wire_struct!(InventoryPlan {
    generation,
    members
});
impl InventoryPlan {
    /// Create a fixed, sorted cohort of up to 4096 distinct devices.
    pub fn new(members: &[Id]) -> Result<Self> {
        let mut members = members.to_vec();
        members.sort();
        if members.is_empty() || members.len() > 4096 || members.windows(2).any(|p| p[0] == p[1]) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            generation: crypto::random(),
            members,
        })
    }
    /// Encode for the private authenticated setup channel.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Decode a bounded plan and validate its canonical cohort.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        let plan = Self::decode(bytes)?;
        if plan.members.is_empty()
            || plan.members.len() > 4096
            || !plan.members.windows(2).all(|p| p[0] < p[1])
        {
            return Err(Error::Malformed);
        }
        Ok(plan)
    }
    /// Devices participating in the fixed cohort.
    pub fn members(&self) -> &[Id] {
        &self.members
    }
    /// Verify a private setup proposal against a single assigned ceremony before making a
    /// durable owner decision. Both purposes must have exactly the planned holders and reserves.
    pub fn verify_setup_assignment(
        &self,
        group: Id,
        publisher: Id,
        producer: Id,
        tickets: u32,
        request: &crate::SetupRequest,
    ) -> Result<()> {
        let catalog = &request.catalog;
        // The public catalog carries the two operator credentials. Recipient offers
        // were used privately and their exact audiences are checked on the nodes.
        let operators = BTreeSet::from([publisher, producer]);
        if tickets == 0
            || catalog.group != group
            || catalog.generation != self.generation
            || catalog.publisher != publisher
            || self.members.binary_search(&producer).is_err()
            || catalog
                .members
                .iter()
                .map(|m| m.credential.id)
                .collect::<BTreeSet<_>>()
                != operators
        {
            return Err(Error::Unauthorized);
        }
        let mut expected = BTreeSet::new();
        for holders in self.scopes_for(publisher) {
            expected.insert((holders.clone(), 0));
            expected.insert((holders, 1));
        }
        if expected.is_empty() || catalog.nodes.len() != expected.len() {
            return Err(Error::Unauthorized);
        }
        for node in &catalog.nodes {
            if node.producer != producer
                || node.tickets.len() != tickets as usize
                || !expected.remove(&(node.audience.clone(), node.purpose))
            {
                return Err(Error::Unauthorized);
            }
        }
        catalog.validate()
    }
    /// Holders who publish one or more scopes; each must complete one ceremony per producer.
    pub fn publishers(&self) -> Vec<Id> {
        self.scopes()
            .into_iter()
            .map(|(p, _)| p)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    /// Devices whose enrollment keys this publisher's ceremony consumes. The private
    /// coordinator collects their fresh offers again after successful imports.
    pub fn affected_members(&self, publisher: Id) -> Result<Vec<Id>> {
        let members: BTreeSet<_> = self.scopes_for(publisher).into_iter().flatten().collect();
        if members.is_empty() {
            return Err(Error::Unauthorized);
        }
        Ok(members.into_iter().collect())
    }
    /// Fresh offers to forward privately to one publisher: its affected holders and the
    /// assigned producer. Other members' public-key offers need not be redistributed.
    pub fn required_offers(&self, publisher: Id, producer: Id) -> Result<Vec<Id>> {
        if self.members.binary_search(&producer).is_err() {
            return Err(Error::Unauthorized);
        }
        let mut ids: BTreeSet<_> = self.affected_members(publisher)?.into_iter().collect();
        ids.insert(producer);
        Ok(ids.into_iter().collect())
    }
    pub(crate) fn scopes_for(&self, publisher: Id) -> Vec<Vec<Id>> {
        self.scopes()
            .into_iter()
            .filter(|(p, _)| *p == publisher)
            .map(|(_, a)| a)
            .collect()
    }
    fn scopes(&self) -> Vec<(Id, Vec<Id>)> {
        fn visit(
            ids: &[Id],
            start: usize,
            width: usize,
            out: &mut Vec<(Id, Vec<Id>)>,
            seen: &mut BTreeSet<Vec<Id>>,
        ) {
            if start >= ids.len() {
                return;
            }
            let audience = ids[start..(start + width).min(ids.len())].to_vec();
            if seen.insert(audience.clone()) {
                let publisher = audience[out.len() % audience.len()];
                out.push((publisher, audience));
            }
            if width > 1 {
                visit(ids, start, width / 2, out, seen);
                visit(ids, start + width / 2, width / 2, out, seen);
            }
        }
        let mut out = Vec::new();
        visit(
            &self.members,
            0,
            self.members.len().next_power_of_two(),
            &mut out,
            &mut BTreeSet::new(),
        );
        out
    }
}
/// A ready-to-forward private enrollment delivery. Send only to `recipient` over the
/// authenticated setup channel; the recipient passes `request` to `Driver::accept_inventory`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct EnrollmentDelivery {
    /// Authenticated destination device, used only by the private setup coordinator.
    pub recipient: Id,
    /// Opaque delivery request; pool contents and control records are handled by the library.
    pub request: Fetch,
}
wire_struct!(EnrollmentDelivery { recipient, request });
impl EnrollmentDelivery {
    /// Encode the private setup message without interpreting any protocol internals.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded private setup message.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

/// Locally observed complete-cover reserves. Counts never assume an offline holder imported
/// newly queued keys. Other producers' in-flight work cannot be inferred from a gossip count.
#[derive(Clone, Debug)]
pub struct InventoryStatus {
    /// Current producing device.
    pub producer: Id,
    /// Locally usable complete entry covers, capped by the requested forecast depth.
    pub entry_rounds: u32,
    /// Locally usable complete entropy covers, capped by the requested forecast depth.
    pub contribution_rounds: u32,
    /// Unconsumed private receiving keys across retained cohorts.
    pub private_tickets: usize,
    /// Prepublished one-use enrollment keys still awaiting a private setup delivery.
    pub enrollment_reserves: usize,
    /// Catalogs removed from selection for future publications.
    pub retired_catalogs: usize,
    /// Unallocated stable roster slots before the next explicit growth boundary.
    pub free_slots: u64,
}
/// Resource policy for initiating replenishment while installed receiving reserves still exist.
#[derive(Clone, Debug)]
pub struct InventoryPolicy {
    /// Start a new ceremony when either complete-cover count reaches this threshold.
    pub low_water: u32,
    /// Independent receiving tickets per node/purpose in the replacement cohort.
    pub target_tickets: u32,
    /// Maximum cover rounds examined by a status/maintenance pass (1..=256).
    pub forecast: u32,
}
impl Default for InventoryPolicy {
    fn default() -> Self {
        Self {
            low_water: 2,
            target_tickets: 8,
            forecast: 32,
        }
    }
}
/// Explicit choice about old unread receiving capabilities during cohort retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    /// Stop future use but keep all unread private keys until consumption/explicit abandonment.
    PreserveUnread,
    /// Erase unused private keys now; old pending wrappers may become permanently unreadable.
    AbandonUnread,
}
/// Signed, recipient-addressed private instruction for one pool publisher. The host forwards
/// bytes; the remote driver obtains offers, authorizes setup and emits delivery records.
#[derive(Clone)]
pub struct InventoryWork {
    pub(crate) plan: InventoryPlan,
    pub(crate) producer: Id,
    pub(crate) publisher: Id,
    pub(crate) base: Id,
    pub(crate) tickets: u32,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(InventoryWork {
    plan,
    producer,
    publisher,
    base,
    tickets,
    signature
});
impl InventoryWork {
    /// Private destination device. Do not publish this routing identity in server gossip.
    pub fn recipient(&self) -> Id {
        self.publisher
    }
    /// Immutable idempotency key for reserving enrollment offers and retrying private work.
    pub fn id(&self) -> Id {
        crypto::hash(b"inventory work", &[&self.body()])
    }
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut w = self.clone();
        w.signature.clear();
        w.encode()
    }
    /// Encode for authenticated private enrollment transport only.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded instruction. The receiving client verifies current membership/signature.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
/// Private enrollment exchange. Implementations atomically lease each signed one-use offer to
/// one work ID and durably queue delivery. They must not attach these identities to chat traffic.
pub trait EnrollmentExchange {
    /// Durably route a ready private publisher instruction. Optional unless using automatic directory compaction.
    fn deliver_work(&mut self, _work: &InventoryWork) -> Result<()> {
        Err(Error::State)
    }
    /// Return the same signed offer on retry of `(member, work)`, and lease it to no other work.
    /// Cached prepublished offers support offline queuing; missing reserves defer the ceremony.
    fn claim_offer(&mut self, member: Id, work: Id) -> Result<crate::JoinRequest>;
    /// Queue an already prepared private delivery. Retry bytes unchanged until acceptance.
    fn deliver(&mut self, delivery: &EnrollmentDelivery) -> Result<()>;
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(bytes: &[u8]) {
    durable::fuzz_decode(bytes);
}
