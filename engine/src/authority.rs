//! Explicitly trusted membership authority, separate from anonymous delivery.
use crate::{
    codec::{args, wire_struct, Wire},
    crypto::{self, Secret},
    model::*,
    Error, Id, Result,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
mod updates;
pub use updates::OwnerUpdatePage;
pub(crate) use updates::{page as owner_edge_page, OwnerEdge};
mod approvals;
pub use approvals::{ApprovalIntent, MembershipIntent, StoredApprovals};
mod compact;
pub(crate) mod rotation;
pub use compact::CompactProposal;
pub use rotation::{
    OwnerCandidate, OwnerChange, OwnerEndorsement, OwnerHandoff, OwnerTransition, PagedOwnerHandoff,
};
/// Private authorization request. Send only to the independently trusted membership authority.
/// Calling `TrustedAuthority::approve` represents an explicit external membership decision.
#[derive(Clone)]
pub struct FinalizationRequest {
    pub(crate) checkpoint: Checkpoint,
    pub(crate) catalogs: Vec<CatalogState>,
    pub(crate) signature: Vec<u8>,
    pub(crate) evidence: Vec<CatalogEvidence>,
    pub(crate) base: Option<Checkpoint>,
    pub(crate) confirmed: BTreeSet<(Id, Id)>,
}
#[derive(Clone)]
pub(crate) struct CatalogEvidence {
    catalog: Id,
    ready: crate::shared::Map<Id, Vec<u8>>,
}
wire_struct!(CatalogEvidence { catalog, ready });
impl Wire for FinalizationRequest {
    fn put(&self, w: &mut Vec<u8>) {
        self.checkpoint.put(w);
        self.checkpoint.roster.put(w);
        self.checkpoint.cover.put(w);
        let evidence = if self.evidence.is_empty() {
            self.catalogs
                .iter()
                .map(|c| CatalogEvidence {
                    catalog: c.catalog.id(),
                    ready: c.ready.clone(),
                })
                .collect()
        } else {
            self.evidence.clone()
        };
        evidence.put(w);
        self.signature.put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let mut checkpoint = Checkpoint::get(r)?;
        checkpoint.roster = Wire::get(r)?;
        checkpoint.cover = Wire::get(r)?;
        Ok(Self {
            checkpoint,
            catalogs: Vec::new(),
            base: None,
            confirmed: BTreeSet::new(),
            evidence: Wire::get(r)?,
            signature: Wire::get(r)?,
        })
    }
}
impl FinalizationRequest {
    pub(crate) fn validate_intent(&self) -> Result<()> {
        let cp = &self.checkpoint;
        let ids: Vec<_> = cp.roster.iter().map(|c| c.id).collect();
        if ids.is_empty()
            || !sorted(&ids)
            || cp.active_count != ids.len() as u64
            || cp.next_slot > cp.capacity
            || cp.roster.iter().any(|c| c.slot >= cp.next_slot)
            || cp.cover_count != cp.cover.len() as u64
            || cp.cover_root != crate::directory::cover_root(&cp.group, &cp.cover)?
        {
            return Err(Error::Unauthorized);
        }
        crate::directory::checkpoint_tree(cp)?;
        let author = cp
            .roster
            .iter()
            .find(|c| c.id == cp.author)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &author.pk,
            &cp.group,
            b"proposal",
            &cp.encode(),
            &self.signature,
        )
    }
    /// Encode for the private membership authorization channel. Never submit to delivery storage.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Decode a bounded private authorization request.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
    /// Proposed complete roster, for the application's independent membership authorization UI.
    pub fn members(&self) -> Vec<Id> {
        self.checkpoint.roster.iter().map(|c| c.id).collect()
    }
    /// Group routing identity for independent membership policy checks.
    pub fn group_id(&self) -> Id {
        self.checkpoint.group
    }
    /// Authenticated retained author requesting this membership decision.
    pub fn author(&self) -> Id {
        self.checkpoint.author
    }
    /// Proposed authenticated history policy.
    pub fn policy(&self) -> &Policy {
        &self.checkpoint.policy
    }
    /// Whether this proposal explicitly binds fresh receiving scopes to a compacted layout.
    pub fn is_directory_compaction(&self) -> bool {
        self.checkpoint.next_slot == self.checkpoint.active_count
            && self
                .checkpoint
                .roster
                .iter()
                .enumerate()
                .all(|(i, c)| c.slot == i as u64)
            && !self.catalogs.is_empty()
            && self
                .catalogs
                .iter()
                .all(|c| c.catalog.generation == self.checkpoint.nonce)
    }
    /// Proposed historical stable-slot capacity, for independently authorizing directory growth.
    pub fn directory_capacity(&self) -> u64 {
        self.checkpoint.capacity
    }
    /// Monotonic checkpoint sequence under the pinned authority.
    pub fn sequence(&self) -> u64 {
        self.checkpoint.sequence
    }
    /// Immutable checkpoint identifier signed by finality.
    pub fn checkpoint(&self) -> Id {
        self.checkpoint.id()
    }
}
/// High-level purpose of a receiving-key scope presented for independent approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceivingPurpose {
    /// Decrypt a later membership entry.
    Entry,
    /// Receive a later same-era entropy contribution.
    Entropy,
    /// Unsupported untrusted request; application policy should reject this scope.
    Unsupported(u8),
}
/// Complete receiving permissions for one immutable scope, without cryptographic internals.
#[derive(Clone, Debug)]
pub struct ReceivingScope {
    /// Device assigned to publish into this scope.
    pub producer: Id,
    /// Fixed device audience holding its receiving keys.
    pub holders: Vec<Id>,
    /// Entry or entropy use, requiring separate single-use keys.
    pub purpose: ReceivingPurpose,
    /// Number of independent one-use receiving tickets.
    pub tickets: usize,
}
/// Private request to authorize immutable receiving scopes before key import.
#[derive(Clone)]
pub struct SetupRequest {
    pub(crate) catalog: Catalog,
}
wire_struct!(SetupRequest { catalog });
impl SetupRequest {
    /// Encode for the private scope authorization channel.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Decode a bounded private scope authorization request.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
    /// Group whose immutable receiving scopes are being authorized.
    pub fn group_id(&self) -> Id {
        self.catalog.group
    }
    /// Opaque catalog commitment for independent approval records.
    pub fn commitment(&self) -> Id {
        self.catalog.id()
    }
    /// Proposed pool publisher.
    pub fn publisher(&self) -> Id {
        self.catalog.publisher
    }
    /// Independently approve which devices may spend these assigned receiving tickets.
    pub fn producers(&self) -> Vec<Id> {
        self.catalog
            .nodes
            .iter()
            .map(|n| n.producer)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    /// Complete fixed audiences, assigned publishers, purposes and reserve counts.
    pub fn receiving_scopes(&self) -> Vec<ReceivingScope> {
        self.catalog
            .nodes
            .iter()
            .map(|n| ReceivingScope {
                producer: n.producer,
                holders: n.audience.clone(),
                purpose: match n.purpose {
                    0 => ReceivingPurpose::Entry,
                    1 => ReceivingPurpose::Entropy,
                    p => ReceivingPurpose::Unsupported(p),
                },
                tickets: n.tickets.len(),
            })
            .collect()
    }
    /// Proposed pool holders.
    pub fn members(&self) -> Vec<Id> {
        self.catalog
            .nodes
            .iter()
            .flat_map(|n| n.audience.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}
/// Authorization for one fixed pool catalog; contains no secret receiving keys.
#[derive(Clone)]
pub struct SetupApproval {
    pub(crate) catalog: Id,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(SetupApproval { catalog, signature });
impl SetupApproval {
    /// Encode an authority response for the setup publisher.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse an authority response.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
/// Signed finalized checkpoint. This alone does not establish freshness.
#[derive(Clone, Serialize, Deserialize)]
pub struct FinalityCertificate {
    pub(crate) group: Id,
    pub(crate) sequence: u64,
    pub(crate) checkpoint: Id,
    pub(crate) delivery_commit: Id,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(FinalityCertificate {
    group,
    sequence,
    checkpoint,
    delivery_commit,
    signature
});
impl FinalityCertificate {
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.signature.clear();
        c.encode()
    }
    pub(crate) fn verify(&self, pk: &[u8], group: &Id) -> Result<()> {
        if &self.group != group {
            return Err(Error::Unauthorized);
        }
        crypto::verify(pk, group, b"finality", &self.body(), &self.signature)
    }
    /// Encode for transport to the endpoint that prepared the era.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse bounded canonical certificate bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        Self::decode(b)
    }
}
/// Freshness challenge; no device identity is included.
#[derive(Clone)]
pub struct HeadRequest {
    pub(crate) group: Id,
    pub(crate) challenge: Id,
}
wire_struct!(HeadRequest { group, challenge });
impl HeadRequest {
    /// Encode a nonidentifying freshness query.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a freshness query.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
/// Fresh challenge-bound response from the pinned consistency authority.
#[derive(Clone)]
pub struct HeadResponse {
    pub(crate) certificate: FinalityCertificate,
    pub(crate) challenge: Id,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(HeadResponse {
    certificate,
    challenge,
    signature
});
impl HeadResponse {
    /// Encode a fresh head response.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded head response.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
/// Research adapter for an explicitly trusted, consistent, post-quantum membership log.
///
/// This object is an independent authority and must never run at the delivery service
/// with an identity-linked stream of chat submissions. It deliberately does not implement
/// consensus. Persist its identity and history in a deployment; this in-memory adapter is
/// intended for experiments. `approve*` calls require independent operator authorization.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrustedAuthority {
    pk: Vec<u8>,
    sk: Secret,
    heads: BTreeMap<Id, Checkpoint>,
    certs: BTreeMap<Id, FinalityCertificate>,
    history: BTreeMap<Id, (Checkpoint, FinalityCertificate)>,
    approved_catalogs: BTreeMap<Id, Catalog>,
}
impl Default for TrustedAuthority {
    fn default() -> Self {
        Self::new()
    }
}
impl TrustedAuthority {
    /// Generate the authority's independent Falcon identity.
    pub fn new() -> Self {
        let (pk, sk) = crypto::signing_keypair();
        Self {
            pk,
            sk,
            heads: BTreeMap::new(),
            certs: BTreeMap::new(),
            history: BTreeMap::new(),
            approved_catalogs: BTreeMap::new(),
        }
    }
    /// Pin this public key in the group's bootstrap configuration.
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }
    /// Authorize pool scopes after independent membership approval.
    pub fn approve_setup(&mut self, request: &SetupRequest) -> Result<SetupApproval> {
        request.catalog.validate()?;
        let id = request.catalog.id();
        self.approved_catalogs.insert(id, request.catalog.clone());
        Ok(SetupApproval {
            catalog: id,
            signature: crypto::sign(&self.sk, &request.catalog.group, b"pool authorization", &id)?,
        })
    }
    fn review_intent(&self, request: &FinalizationRequest) -> Result<FinalizationRequest> {
        request.validate_intent()?;
        let mut ready = BTreeMap::new();
        if request.evidence.is_empty() {
            for c in &request.catalogs {
                if ready.insert(c.catalog.id(), c.ready.clone()).is_some() {
                    return Err(Error::Malformed);
                }
            }
        } else {
            let ids: Vec<_> = request.evidence.iter().map(|e| e.catalog).collect();
            if !sorted(&ids) {
                return Err(Error::Malformed);
            }
            for e in &request.evidence {
                if ready.insert(e.catalog, e.ready.clone()).is_some() {
                    return Err(Error::Malformed);
                }
            }
        }
        let ids: BTreeSet<_> = request.checkpoint.cover.iter().map(|c| c.catalog).collect();
        let mut reviewed = request.clone();
        reviewed.catalogs = ids
            .into_iter()
            .map(|id| {
                let catalog = self.approved_catalogs.get(&id).ok_or(Error::Missing(id))?;
                Ok(CatalogState {
                    catalog: catalog.clone().into(),
                    approval: crypto::sign(&self.sk, &catalog.group, b"pool authorization", &id)?,
                    ready: ready.remove(&id).ok_or(Error::Missing(id))?,
                })
            })
            .collect::<Result<_>>()?;
        // Canonical catalog data comes from the owner log; redundant unreferenced evidence
        // cannot make the UI misclassify an actual fresh-scope compaction.
        reviewed.evidence.clear();
        Ok(reviewed)
    }
    /// Authorize and finalize a complete, already-prepared era after independent approval.
    /// It is the caller's responsibility to authorize joins, removals, recovery, and policy.
    pub fn approve(&mut self, request: &FinalizationRequest) -> Result<FinalityCertificate> {
        let cp = &request.checkpoint;
        if crate::directory::RosterTree::new_salted(cp.group, cp.capacity, &cp.roster, &cp.nonce)?
            .root()
            != cp.roster_root
            && self
                .heads
                .get(&cp.group)
                .is_none_or(|old| old.id() != cp.id())
        {
            return Err(Error::Unauthorized);
        }
        let catalogs = if request.evidence.is_empty() {
            request.catalogs.clone()
        } else {
            let ids: Vec<_> = request.evidence.iter().map(|e| e.catalog).collect();
            if !sorted(&ids) {
                return Err(Error::Malformed);
            }
            request
                .evidence
                .iter()
                .map(|e| {
                    let catalog = self
                        .approved_catalogs
                        .get(&e.catalog)
                        .ok_or(Error::Missing(e.catalog))?;
                    Ok(CatalogState {
                        catalog: catalog.clone().into(),
                        approval: crypto::sign(
                            &self.sk,
                            &catalog.group,
                            b"pool authorization",
                            &catalog.id(),
                        )?,
                        ready: e.ready.clone(),
                    })
                })
                .collect::<Result<Vec<_>>>()?
        };
        validate_checkpoint_known(cp, &catalogs, &self.pk, &request.confirmed)?;
        let author = cp
            .roster
            .iter()
            .find(|c| c.id == cp.author)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &author.pk,
            &cp.group,
            b"proposal",
            &cp.encode(),
            &request.signature,
        )?;
        if let Some(old) = self.heads.get(&cp.group) {
            if old.id() == cp.id() {
                return Ok(self.certs[&cp.group].clone());
            }
            if cp.sequence != old.sequence.checked_add(1).ok_or(Error::Limit)?
                || cp.prior != old.id()
                || !old.roster.iter().any(|c| c.id == cp.author)
            {
                return Err(Error::Conflict);
            }
            let compact = self.directory_compaction(cp, &catalogs, old)?;
            if !compact {
                if cp.capacity < old.capacity || cp.next_slot < old.next_slot {
                    return Err(Error::Unauthorized);
                }
                if (old.capacity != cp.capacity
                    || old
                        .roster
                        .iter()
                        .map(|c| c.id)
                        .ne(cp.roster.iter().map(|c| c.id)))
                    && old.nonce == cp.nonce
                {
                    return Err(Error::Unauthorized);
                }
                let mut fresh = Vec::new();
                for m in &cp.roster {
                    if let Some(prior) = old.roster.iter().find(|c| c.id == m.id) {
                        if m.encode() != prior.encode() {
                            return Err(Error::Unauthorized);
                        }
                    } else {
                        if m.slot < old.next_slot {
                            return Err(Error::Unauthorized);
                        }
                        fresh.push(m.slot);
                    }
                }
                fresh.sort();
                if fresh != (old.next_slot..cp.next_slot).collect::<Vec<_>>() {
                    return Err(Error::Unauthorized);
                }
            }
        } else if cp.sequence != 0 || cp.prior != [0; 32] {
            return Err(Error::Conflict);
        }
        let mut cert = FinalityCertificate {
            group: cp.group,
            sequence: cp.sequence,
            checkpoint: cp.id(),
            delivery_commit: cp.delivery_commit,
            signature: Vec::new(),
        };
        cert.signature = crypto::sign(&self.sk, &cp.group, b"finality", &cert.body())?;
        self.history.insert(cp.id(), (cp.clone(), cert.clone()));
        self.heads.insert(cp.group, cp.clone());
        self.certs.insert(cp.group, cert.clone());
        Ok(cert)
    }
    /// Read the finalized private membership view for an authoring or governance operation.
    /// Exchange it on the private authorization channel, never as a delivery-service object.
    pub fn membership_view(&self, group: Id) -> Result<MembershipView> {
        let checkpoint = self.heads.get(&group).ok_or(Error::State)?.clone();
        Ok(MembershipView {
            checkpoint,
            certificate: self.certs[&group].clone(),
        })
    }
    /// Return the current head bound to this caller's unpredictable challenge.
    pub fn latest(&self, request: &HeadRequest) -> Result<HeadResponse> {
        let certificate = self.certs.get(&request.group).ok_or(Error::State)?.clone();
        let signature = crypto::sign(
            &self.sk,
            &request.group,
            b"fresh head",
            &args(&[&request.challenge, &certificate.encode()]),
        )?;
        Ok(HeadResponse {
            certificate,
            challenge: request.challenge,
            signature,
        })
    }
}
pub(crate) fn validate_checkpoint(
    cp: &Checkpoint,
    catalogs: &[CatalogState],
    pk: &[u8],
) -> Result<()> {
    validate_checkpoint_known(cp, catalogs, pk, &BTreeSet::new())
}
fn validate_checkpoint_known(
    cp: &Checkpoint,
    catalogs: &[CatalogState],
    pk: &[u8],
    known: &BTreeSet<(Id, Id)>,
) -> Result<()> {
    if matches!(cp.policy, Policy::Window { eras: 0 }) {
        return Err(Error::Malformed);
    }
    let ids: Vec<_> = cp.roster.iter().map(|c| c.id).collect();
    if ids.is_empty()
        || !sorted(&ids)
        || cp.capacity == 0
        || !cp.capacity.is_power_of_two()
        || cp.capacity < ids.len() as u64
        || cp.capacity > crate::MAX_DIRECTORY_CAPACITY
    {
        return Err(Error::Malformed);
    }
    if cp.active_count != cp.roster.len() as u64
        || cp.cover_count != cp.cover.len() as u64
        || cp.cover_root != crate::directory::cover_root(&cp.group, &cp.cover)?
    {
        return Err(Error::Unauthorized);
    }
    if crate::directory::checkpoint_tree(cp).is_err()
        || cp.next_slot > cp.capacity
        || cp.roster.iter().any(|m| m.slot >= cp.next_slot)
    {
        return Err(Error::Malformed);
    }
    for m in &cp.roster {
        m.validate(&cp.group)?;
    }
    validate_cover_known(
        &cp.group, &cp.roster, cp.author, &cp.cover, catalogs, pk, 0, known,
    )
}
pub(crate) fn validate_cover(
    group: &Id,
    credentials: &[Credential],
    producer: Id,
    cover: &[Cover],
    catalogs: &[CatalogState],
    pk: &[u8],
    purpose: u8,
) -> Result<()> {
    validate_cover_known(
        group,
        credentials,
        producer,
        cover,
        catalogs,
        pk,
        purpose,
        &BTreeSet::new(),
    )
}
#[allow(clippy::too_many_arguments)]
fn validate_cover_known(
    group: &Id,
    credentials: &[Credential],
    producer: Id,
    cover: &[Cover],
    catalogs: &[CatalogState],
    pk: &[u8],
    purpose: u8,
    known: &BTreeSet<(Id, Id)>,
) -> Result<()> {
    let members: Vec<_> = credentials.iter().map(|c| c.id).collect();
    let mut covered = BTreeSet::new();
    let mut last = None;
    for c in cover {
        if last.is_some_and(|n| n >= c.node) {
            return Err(Error::Malformed);
        }
        last = Some(c.node);
        let state = catalogs
            .iter()
            .find(|s| s.catalog.id() == c.catalog)
            .ok_or(Error::Missing(c.catalog))?;
        state.catalog.validate()?;
        if &state.catalog.group != group {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            pk,
            group,
            b"pool authorization",
            &c.catalog,
            &state.approval,
        )?;
        let n = state
            .catalog
            .nodes
            .iter()
            .find(|n| n.id == c.node)
            .ok_or(Error::Unauthorized)?;
        if n.producer != producer
            || n.purpose != purpose
            || !n.tickets.iter().any(|t| t.id == c.ticket)
        {
            return Err(Error::Unauthorized);
        }
        for id in &n.audience {
            if !members.contains(id) || !covered.insert(*id) {
                return Err(Error::Unauthorized);
            }
            if known.contains(&(c.catalog, *id)) {
                continue;
            }
            let sig = state.ready.get(id).ok_or(Error::Missing(c.catalog))?;
            let member = credentials
                .iter()
                .find(|c| c.id == *id)
                .ok_or(Error::Unauthorized)?;
            let ready = Ready {
                public: Vec::new(),
                catalog: c.catalog,
                member: *id,
                signature: Vec::new(),
            };
            crypto::verify(&member.pk, group, b"pool ready", &ready.body(), sig)?;
        }
    }
    if covered.len() != members.len() {
        return Err(Error::Inventory);
    }
    Ok(())
}

/// Finalized full membership for operations that need global cover validation. Ordinary era
/// return and messaging use compact proofs and do not download this management view.
#[derive(Clone)]
pub struct MembershipView {
    pub(crate) checkpoint: Checkpoint,
    pub(crate) certificate: FinalityCertificate,
}
impl Wire for MembershipView {
    fn put(&self, w: &mut Vec<u8>) {
        self.checkpoint.put(w);
        self.checkpoint.roster.put(w);
        self.certificate.put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let mut checkpoint = Checkpoint::get(r)?;
        checkpoint.roster = Wire::get(r)?;
        Ok(Self {
            checkpoint,
            certificate: Wire::get(r)?,
        })
    }
}
impl MembershipView {
    /// Encode for the authenticated private membership service channel.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded private management response; the client verifies its commitments.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
    /// Complete finalized member identities, for application membership UI.
    pub fn members(&self) -> Vec<Id> {
        self.checkpoint.roster.iter().map(|c| c.id).collect()
    }
}

/// Application-supplied membership/finality connection. Operations contain no chat plaintext,
/// and private author-bearing requests must be sent over the private governance channel.
pub trait MembershipService {
    /// Update opaque governance routing after an independently verified owner succession.
    fn owner_changed(&mut self, _contact: &crate::GovernanceContact, _anchor: &[u8]) -> Result<()> {
        Ok(())
    }
    /// Expand a compact proposal using independently stored finalized history. Default fails closed.
    fn expand_proposal(&mut self, _request: &CompactProposal) -> Result<FinalizationRequest> {
        Err(Error::Unauthorized)
    }
    /// Resolve displayable proposal details against independently approved scopes before
    /// application authorization. Reference owners verify roster/root/author bindings and
    /// derive compaction intent from exactly the referenced catalogs. Custom owners must
    /// implement this to be wrapped by AuthorityServer; the default fails closed.
    fn review_proposal(&mut self, _request: &FinalizationRequest) -> Result<FinalizationRequest> {
        Err(Error::Unauthorized)
    }
    /// Independently authorize fixed receiving scopes.
    fn authorize_setup(&mut self, request: &SetupRequest) -> Result<SetupApproval>;
    /// Independently authorize and durably finalize a prepared membership/policy decision.
    fn finalize(&mut self, request: &FinalizationRequest) -> Result<FinalityCertificate>;
    /// Obtain a challenge-bound head without sender-account authentication.
    fn head(&mut self, request: &HeadRequest) -> Result<HeadResponse>;
    /// Obtain full management metadata authorized by that era's shared live capability.
    fn membership(&mut self, group: Id, live_capability: Id) -> Result<MembershipView>;
    /// Obtain a roster only after authenticating a member of its exact era. Delivery tokens
    /// alone are known to untrusted servers and must not authorize this remote operation.
    fn authenticated_membership(&mut self, _request: &MembershipRequest) -> Result<MembershipView> {
        Err(Error::Unauthorized)
    }
}
/// Member-signed request for private roster evidence. Created by `Client`, not by transport.
#[derive(Clone)]
pub struct MembershipRequest {
    pub(crate) group: Id,
    pub(crate) capability: Id,
    pub(crate) era: Id,
    pub(crate) member: Id,
    pub(crate) nonce: Id,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(MembershipRequest {
    group,
    capability,
    era,
    member,
    nonce,
    signature
});
impl MembershipRequest {
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut r = self.clone();
        r.signature.clear();
        r.encode()
    }
    /// Private, author-bearing bytes; encrypt them end to end to the member-held owner.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded request. The owner independently verifies membership and signature.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
impl MembershipService for TrustedAuthority {
    fn review_proposal(&mut self, r: &FinalizationRequest) -> Result<FinalizationRequest> {
        self.review_intent(r)
    }
    fn expand_proposal(&mut self, r: &CompactProposal) -> Result<FinalizationRequest> {
        self.expand_compact(r)
    }
    fn authenticated_membership(&mut self, r: &MembershipRequest) -> Result<MembershipView> {
        let view = self.membership(r.group, r.capability)?;
        if view.checkpoint.id() != r.era {
            return Err(Error::Unauthorized);
        }
        let member = view
            .checkpoint
            .roster
            .iter()
            .find(|c| c.id == r.member)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &member.pk,
            &r.group,
            b"private membership request/1",
            &r.body(),
            &r.signature,
        )?;
        Ok(view)
    }
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.approve_setup(r)
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        self.approve(r)
    }
    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.latest(r)
    }
    fn membership(&mut self, group: Id, cap: Id) -> Result<MembershipView> {
        let commitment = crypto::hash(b"live delivery capability", &[&cap]);
        let (checkpoint, certificate) = self
            .history
            .values()
            .find(|(cp, cert)| cp.group == group && cert.delivery_commit == commitment)
            .ok_or(Error::Unauthorized)?;
        Ok(MembershipView {
            checkpoint: checkpoint.clone(),
            certificate: certificate.clone(),
        })
    }
}
impl<T: MembershipService> MembershipService for std::sync::Arc<std::sync::Mutex<T>> {
    fn review_proposal(&mut self, r: &FinalizationRequest) -> Result<FinalizationRequest> {
        self.lock().map_err(|_| Error::State)?.review_proposal(r)
    }
    fn owner_changed(&mut self, contact: &crate::GovernanceContact, anchor: &[u8]) -> Result<()> {
        self.lock()
            .map_err(|_| Error::State)?
            .owner_changed(contact, anchor)
    }
    fn expand_proposal(&mut self, r: &CompactProposal) -> Result<FinalizationRequest> {
        self.lock().map_err(|_| Error::State)?.expand_proposal(r)
    }
    fn authenticated_membership(&mut self, r: &MembershipRequest) -> Result<MembershipView> {
        self.lock()
            .map_err(|_| Error::State)?
            .authenticated_membership(r)
    }
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.lock().map_err(|_| Error::State)?.authorize_setup(r)
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        self.lock().map_err(|_| Error::State)?.finalize(r)
    }
    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.lock().map_err(|_| Error::State)?.head(r)
    }
    fn membership(&mut self, g: Id, c: Id) -> Result<MembershipView> {
        self.lock().map_err(|_| Error::State)?.membership(g, c)
    }
}
/// A persistent trusted authority using the same opaque, atomic storage boundary as endpoints.
/// Approval methods still require an independent application decision; use `AuthorityServer`
/// to enforce that policy on every remote mutation before dispatch.
pub struct DurableAuthority<S: crate::Store> {
    pub(crate) store: S,
    public: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct AuthorityState {
    version: u32,
    authority: TrustedAuthority,
}
fn authority_codec() -> impl bincode::Options {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_big_endian()
        .with_limit(128 * 1024 * 1024)
        .reject_trailing_bytes()
}
impl<S: crate::Store> DurableAuthority<S> {
    /// Create and durably save a fresh authority identity before exposing its public key.
    pub fn create(mut store: S) -> Result<Self> {
        use bincode::Options;
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        let authority = TrustedAuthority::new();
        let public = authority.pk.clone();
        let bytes = zeroize::Zeroizing::new(
            authority_codec()
                .serialize(&AuthorityState {
                    version: 2,
                    authority,
                })
                .map_err(|e| Error::Storage(e.to_string()))?,
        );
        store.commit(None, crate::Snapshot { revision: 1, bytes }, &[])?;
        Ok(Self { store, public })
    }
    /// Reopen the same authority after rollback-witness verification by its storage provider.
    pub fn open(store: S) -> Result<Self> {
        use bincode::Options;
        let snapshot = store.load()?.ok_or(Error::State)?;
        let state: AuthorityState = authority_codec()
            .deserialize(&snapshot.bytes)
            .map_err(|_| Error::Storage("invalid authority snapshot".into()))?;
        if state.version != 2
            || rotation::valid_anchor(&state.authority.pk).is_err()
            || state.authority.sk.0.len() != 1281
        {
            return Err(Error::Storage("invalid authority identity/version".into()));
        }
        Ok(Self {
            store,
            public: state.authority.pk,
        })
    }
    /// Public trust anchor to pin independently during enrollment.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }
    pub(crate) fn sign_group_document(&self, group: Id, body: &[u8]) -> Result<Vec<u8>> {
        crypto::sign(
            &self.read()?.1.authority.sk,
            &group,
            crate::governance::GROUP_DOCUMENT_DOMAIN,
            body,
        )
    }
    pub(crate) fn sign_child_group(&self, group: Id, body: &[u8]) -> Result<Vec<u8>> {
        crypto::sign(
            &self.read()?.1.authority.sk,
            &group,
            crate::governance::CHILD_GROUP_DOMAIN,
            body,
        )
    }
    pub(crate) fn sign_host_lease(&self, group: Id, body: &[u8]) -> Result<Vec<u8>> {
        crypto::sign(
            &self.read()?.1.authority.sk,
            &group,
            b"owner relay lease/1",
            body,
        )
    }
    pub(crate) fn sign_governance_contact(&self, body: &[u8]) -> Result<Vec<u8>> {
        crypto::sign(
            &self.read()?.1.authority.sk,
            &[0; 32],
            b"owner governance contact/1",
            body,
        )
    }
    /// Return the storage provider for application shutdown or keystore lifecycle management.
    pub fn into_store(self) -> S {
        self.store
    }
    fn read(&self) -> Result<(u64, AuthorityState)> {
        let _metric = crate::metrics::Span::new("owner.read");
        use bincode::Options;
        let snapshot = self.store.load()?.ok_or(Error::State)?;
        let state: AuthorityState = authority_codec()
            .deserialize(&snapshot.bytes)
            .map_err(|_| Error::Storage("invalid authority snapshot".into()))?;
        if state.version != 2 || state.authority.pk != self.public {
            return Err(Error::Storage("authority identity changed".into()));
        }
        Ok((snapshot.revision, state))
    }
    fn mutate<T>(&mut self, f: impl FnOnce(&mut TrustedAuthority) -> Result<T>) -> Result<T> {
        let _metric = crate::metrics::Span::new("owner.mutate");
        use bincode::Options;
        let (revision, mut state) = self.read()?;
        let result = f(&mut state.authority)?;
        let bytes = zeroize::Zeroizing::new(
            authority_codec()
                .serialize(&state)
                .map_err(|e| Error::Storage(e.to_string()))?,
        );
        self.store.commit(
            Some(revision),
            crate::Snapshot {
                revision: revision.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )?;
        Ok(result)
    }
}
impl<S: crate::Store> MembershipService for DurableAuthority<S> {
    fn review_proposal(&mut self, r: &FinalizationRequest) -> Result<FinalizationRequest> {
        self.read()?.1.authority.review_intent(r)
    }
    fn expand_proposal(&mut self, r: &CompactProposal) -> Result<FinalizationRequest> {
        self.read()?.1.authority.expand_compact(r)
    }
    fn authenticated_membership(&mut self, r: &MembershipRequest) -> Result<MembershipView> {
        self.read()?.1.authority.authenticated_membership(r)
    }
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.mutate(|a| a.approve_setup(r))
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        self.mutate(|a| a.approve(r))
    }
    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.read()?.1.authority.latest(r)
    }
    fn membership(&mut self, g: Id, c: Id) -> Result<MembershipView> {
        self.read()?.1.authority.membership(g, c)
    }
}
/// A high-level decision presented to independent application governance.
pub enum Approval<'a> {
    /// Explicitly authorize initial encrypted bootstrap for an independently verified recipient.
    Bootstrap(&'a crate::BootstrapApproval),
    /// Authorize fixed receiving scopes and participants, independently of their signing keys.
    Inventory(&'a SetupRequest),
    /// Authorize the complete roster, policy and checkpoint commitment.
    Membership(&'a FinalizationRequest),
    /// Approve a member-proven successor for every group in this owner log.
    OwnerReplacement(&'a OwnerChange),
}
/// Independent approval policy. Never implement this by merely checking that a requester has
/// a device signing key; joins/removals/recovery require separate application authorization.
pub trait ApprovalPolicy {
    /// Return success only for an independently approved decision.
    fn authorize(&mut self, decision: Approval<'_>) -> Result<()>;
}
impl<F> ApprovalPolicy for F
where
    F: for<'a> FnMut(Approval<'a>) -> Result<()>,
{
    fn authorize(&mut self, d: Approval<'_>) -> Result<()> {
        self(d)
    }
}
/// Governance service that enforces independent approval before every mutation.
pub struct AuthorityServer<A: MembershipService, P: ApprovalPolicy> {
    pub(crate) authority: A,
    policy: P,
}
impl<A: MembershipService, P: ApprovalPolicy> AuthorityServer<A, P> {
    /// Attach the application's independent authorization policy to an authority implementation.
    pub fn new(authority: A, policy: P) -> Self {
        Self { authority, policy }
    }
    /// Process a bounded private RPC. The host supplies authenticated private transport;
    /// this handler never constructs a sender-account-authenticated delivery submission.
    pub fn handle(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let frame = AuthorityFrame::decode(crate::codec::rpc_decode(bytes)?)?;
        let response = match frame.kind {
            0 => {
                let r = SetupRequest::decode(&frame.body)?;
                Ok(self.authorize_setup(&r)?.encode())
            }
            1 => {
                let r = FinalizationRequest::decode(&frame.body)?;
                Ok(self.finalize(&r)?.encode())
            }
            2 => {
                let r = HeadRequest::decode(&frame.body)?;
                Ok(self.head(&r)?.encode())
            }
            5 => {
                let compact = CompactProposal::decode(&frame.body)?;
                let full = self.expand_proposal(&compact)?;
                Ok(self.finalize(&full)?.encode())
            }
            3 => return Err(Error::Unauthorized),
            4 => {
                let r = MembershipRequest::decode(&frame.body)?;
                Ok(self.authenticated_membership(&r)?.encode())
            }
            _ => Err(Error::Malformed),
        }?;
        crate::codec::rpc_encode(&response)
    }
    /// Trusted local access for updating explicit approval decisions. Never expose this as
    /// an unauthenticated relay RPC.
    pub fn approval_policy_mut(&mut self) -> &mut P {
        &mut self.policy
    }
    /// Recover the service and policy for application lifecycle management.
    pub fn into_parts(self) -> (A, P) {
        (self.authority, self.policy)
    }
}
impl<A: MembershipService, P: ApprovalPolicy> MembershipService for AuthorityServer<A, P> {
    fn review_proposal(&mut self, r: &FinalizationRequest) -> Result<FinalizationRequest> {
        self.authority.review_proposal(r)
    }
    fn expand_proposal(&mut self, r: &CompactProposal) -> Result<FinalizationRequest> {
        self.authority.expand_proposal(r)
    }
    fn authenticated_membership(&mut self, r: &MembershipRequest) -> Result<MembershipView> {
        self.authority.authenticated_membership(r)
    }
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.policy.authorize(Approval::Inventory(r))?;
        self.authority.authorize_setup(r)
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        let reviewed = self.authority.review_proposal(r)?;
        self.policy.authorize(Approval::Membership(&reviewed))?;
        self.authority.finalize(&reviewed)
    }
    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.authority.head(r)
    }
    fn membership(&mut self, g: Id, c: Id) -> Result<MembershipView> {
        self.authority.membership(g, c)
    }
}
struct AuthorityFrame {
    kind: u8,
    body: Vec<u8>,
}
wire_struct!(AuthorityFrame { kind, body });
struct MembershipQuery {
    group: Id,
    capability: Id,
}
wire_struct!(MembershipQuery { group, capability });
/// Opaque private-governance request/response channel; implementations need not parse RPC data.
pub trait AuthorityTransport {
    /// Switch only the opaque owner route; the sealed adapter authenticates the successor.
    fn owner_route_changed(&mut self, _route: Id) -> Result<()> {
        Ok(())
    }
    /// Accept a verified public owner contact. Most transports need only route updates.
    fn owner_changed(&mut self, _contact: &crate::GovernanceContact, _anchor: &[u8]) -> Result<()> {
        Ok(())
    }
    /// Send private governance bytes and return the complete bounded response.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>>;
}
/// A runtime-independent remote membership adapter for any private RPC transport.
pub struct RemoteMembership<T: AuthorityTransport> {
    transport: T,
    known_ready: BTreeSet<(Id, Id)>,
}
impl<T: AuthorityTransport> RemoteMembership<T> {
    /// Wrap a private governance transport. The client separately pins its authority public key.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            known_ready: BTreeSet::new(),
        }
    }
    fn call<R: Wire>(&mut self, kind: u8, body: Vec<u8>) -> Result<R> {
        let response = self.transport.exchange(&crate::codec::rpc_encode(
            &AuthorityFrame { kind, body }.encode(),
        )?)?;
        R::decode(crate::codec::rpc_decode(&response)?)
    }
}
impl<T: AuthorityTransport> MembershipService for RemoteMembership<T> {
    fn owner_changed(&mut self, contact: &crate::GovernanceContact, anchor: &[u8]) -> Result<()> {
        self.known_ready.clear();
        self.transport.owner_changed(contact, anchor)
    }
    fn authenticated_membership(&mut self, r: &MembershipRequest) -> Result<MembershipView> {
        self.call(4, r.encode())
    }
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.call(0, r.encode())
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        let certificate = match r.compact_proposal(&self.known_ready)? {
            Some(compact) => self.call::<FinalityCertificate>(5, compact.encode())?,
            None => self.call::<FinalityCertificate>(1, r.encode())?,
        };
        if certificate.group != r.checkpoint.group
            || certificate.checkpoint != r.checkpoint.id()
            || certificate.sequence != r.checkpoint.sequence
        {
            return Err(Error::Crypto);
        }
        for c in &r.checkpoint.cover {
            if let Some(node) = r
                .catalogs
                .iter()
                .find(|s| s.catalog.id() == c.catalog)
                .and_then(|s| s.catalog.nodes.iter().find(|n| n.id == c.node))
            {
                self.known_ready
                    .extend(node.audience.iter().map(|id| (c.catalog, *id)));
            }
        }
        Ok(certificate)
    }

    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.call(2, r.encode())
    }
    fn membership(&mut self, g: Id, c: Id) -> Result<MembershipView> {
        self.call(
            3,
            MembershipQuery {
                group: g,
                capability: c,
            }
            .encode(),
        )
    }
}

impl<A: MembershipService, P: ApprovalPolicy> AuthorityServer<A, P> {
    pub(crate) fn authorize_bootstrap(&mut self, r: &crate::BootstrapApproval) -> Result<()> {
        self.policy.authorize(Approval::Bootstrap(r))
    }
}
impl<S: crate::Store> DurableAuthority<S> {
    pub(crate) fn sign_bootstrap(&self, group: Id, body: &[u8]) -> Result<Vec<u8>> {
        crypto::sign(
            &self.read()?.1.authority.sk,
            &group,
            b"initial group setup/1",
            body,
        )
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_approvals_decode(bytes: &[u8]) {
    approvals::fuzz_decode(bytes);
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_approvals_stateful(bytes: &[u8]) {
    approvals::fuzz_stateful(bytes);
}
