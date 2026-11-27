use crate::{
    codec::{wire_struct, Wire},
    crypto::{self, Secret},
    Error, Id, Result,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
/// Authenticated history policy. All variants retain forward-secret live ratchets.
pub enum Policy {
    /// No retained archive capabilities or history grants.
    None,
    /// Future admissions may receive history from this many preceding authenticated eras.
    Window {
        /// Nonzero era-window width, independent of service timestamps.
        eras: u64,
    },
    /// Future admissions may receive all content still retained under its original policy.
    AllRetained,
}
impl Wire for Policy {
    fn put(&self, w: &mut Vec<u8>) {
        match self {
            Self::None => 0u8.put(w),
            Self::Window { eras } => {
                1u8.put(w);
                eras.put(w)
            }
            Self::AllRetained => 2u8.put(w),
        }
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        match u8::get(r)? {
            0 => Ok(Self::None),
            1 => {
                let eras = u64::get(r)?;
                if eras == 0 {
                    return Err(Error::Malformed);
                }
                Ok(Self::Window { eras })
            }
            2 => Ok(Self::AllRetained),
            _ => Err(Error::Malformed),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
/// An immutable encrypted service record, ready to upload through anonymous transport.
pub struct Outbound {
    /// Ciphertext content identifier used for idempotent retry and acknowledgment.
    pub id: Id,
    /// Opaque service lookup/delivery selector. It never identifies an individual sender.
    pub selector: Id,
    /// Shared group delivery capability; never replace it with account authentication.
    pub authorization: [u8; 32],
    /// Optional shared mailbox notification; services index bytes by id and selector as well.
    pub mailbox: Option<Id>,
    /// Opaque dependency identifiers/selectors for dependency-preserving service retention.
    pub dependencies: Vec<Id>,
    /// Optional shared retention bucket, independent of sender identity and lane.
    pub retention: Option<Id>,
    /// Exact wire bytes. Retry these bytes without re-encryption.
    pub bytes: Vec<u8>,
}
wire_struct!(Outbound {
    id,
    selector,
    authorization,
    mailbox,
    dependencies,
    retention,
    bytes
});
impl Outbound {
    /// Opaque fetch request for a private enrollment/history notification. Live messages
    /// normally use their shared mailbox instead.
    pub fn retrieval_request(&self) -> Fetch {
        Fetch {
            selector: self.selector,
            authorization: self.authorization,
            kind: FetchKind::Object,
        }
    }
    /// Encode a ready-to-upload anonymous service request.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded service upload and verify the immutable ciphertext identifier.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let out = Self::decode(bytes)?;
        let record = Record::decode(&out.bytes)?;
        if out.id != record.id() {
            return Err(Error::Crypto);
        }
        record.validate(&record.group)?;
        Ok(out)
    }
}
/// The service executes these requests without holding any member credential or decryption key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FetchKind {
    /// Retrieve immutable records by the full selector or identifier.
    Object,
    /// Search a prepared-wrapper selector; an empty result is normal during discovery.
    Discovery,
    /// Cold bootstrap: find an unassigned local slot using only blinded candidate hashes.
    RosterSearch {
        /// Opaque group route.
        group: Id,
        /// Finalized roster root.
        root: Id,
        /// Fixed power-of-two slot capacity.
        capacity: u64,
        /// One blinded candidate leaf per possible slot; contains no credential or public key.
        candidates: Vec<Id>,
    },
    /// Assemble an index-bound proof using only blinded directory hash nodes.
    RosterProof {
        /// Opaque group route.
        group: Id,
        /// Authenticated roster root.
        root: Id,
        /// Fixed roster slot capacity.
        capacity: u64,
        /// Stable recipient slot; contains no identity.
        slot: u64,
    },
}
impl Wire for FetchKind {
    fn put(&self, w: &mut Vec<u8>) {
        match self {
            Self::Object => 0u8.put(w),
            Self::Discovery => 2u8.put(w),
            Self::RosterSearch {
                group,
                root,
                capacity,
                candidates,
            } => {
                3u8.put(w);
                group.put(w);
                root.put(w);
                capacity.put(w);
                candidates.put(w);
            }
            Self::RosterProof {
                group,
                root,
                capacity,
                slot,
            } => {
                1u8.put(w);
                group.put(w);
                root.put(w);
                capacity.put(w);
                slot.put(w);
            }
        }
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        match u8::get(r)? {
            0 => Ok(Self::Object),
            2 => Ok(Self::Discovery),
            3 => {
                let group = Wire::get(r)?;
                let root = Wire::get(r)?;
                let capacity = Wire::get(r)?;
                let candidates = Vec::<Id>::get(r)?;
                if !crate::directory::capacity_valid(capacity)
                    || candidates.len() as u64 != capacity
                {
                    return Err(Error::Malformed);
                }
                Ok(Self::RosterSearch {
                    group,
                    root,
                    capacity,
                    candidates,
                })
            }
            1 => {
                let group = Wire::get(r)?;
                let root = Wire::get(r)?;
                let capacity = Wire::get(r)?;
                let slot = Wire::get(r)?;
                if !crate::directory::capacity_valid(capacity) || slot >= capacity {
                    return Err(Error::Malformed);
                }
                Ok(Self::RosterProof {
                    group,
                    root,
                    capacity,
                    slot,
                })
            }
            _ => Err(Error::Malformed),
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Opaque dependency retrieval request. Return retrieved bytes to `Client::receive`.
pub struct Fetch {
    /// Full selector (wrapper discovery) or ciphertext identifier (dependency retrieval).
    pub selector: Id,
    /// Shared retrieval capability. Never substitute a member account credential.
    pub authorization: [u8; 32],
    /// Requested opaque object or blinded membership proof.
    pub kind: FetchKind,
}
wire_struct!(Fetch {
    selector,
    authorization,
    kind
});
impl Fetch {
    /// Canonical anonymous retrieval request bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded retrieval request.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetch")
            .field("selector", &self.selector)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Credential {
    pub id: Id,
    pub pk: Vec<u8>,
    pub blind: Id,
    pub slot: u64,
}
wire_struct!(Credential {
    id,
    pk,
    blind,
    slot
});
impl Credential {
    pub fn validate(&self, group: &Id) -> Result<()> {
        if self.pk.len() != 897 || self.id != crypto::hash(b"device", &[group, &self.pk]) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Offer {
    pub credential: Credential,
    pub enrollment: Vec<u8>,
    pub nonce: Id,
    pub history: Vec<u8>,
    pub history_nonce: Id,
    pub signature: Vec<u8>,
}
wire_struct!(Offer {
    credential,
    enrollment,
    nonce,
    history,
    history_nonce,
    signature
});
impl Offer {
    pub fn body(&self) -> Vec<u8> {
        let mut b = self.clone();
        b.signature.clear();
        b.encode()
    }
    pub fn validate(&self, group: &Id) -> Result<()> {
        self.credential.validate(group)?;
        if self.enrollment.len() != 930
            || self.history.len() != 930
            || self.enrollment == self.history
        {
            return Err(Error::Malformed);
        }
        crypto::verify(
            &self.credential.pk,
            group,
            b"enrollment",
            &self.body(),
            &self.signature,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ticket {
    pub id: Id,
    pub index: u64,
    pub pk: Vec<u8>,
}
wire_struct!(Ticket { id, index, pk });
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Node {
    pub id: Id,
    pub audience: Vec<Id>,
    pub producer: Id,
    pub purpose: u8,
    pub nonce: Id,
    pub tickets: Vec<Ticket>,
}
wire_struct!(Node {
    id,
    audience,
    producer,
    purpose,
    nonce,
    tickets
});
impl Node {
    pub fn scope(&self, group: &Id, generation: &Id) -> Vec<u8> {
        let mut b = Vec::new();
        group.put(&mut b);
        generation.put(&mut b);
        self.audience.put(&mut b);
        self.producer.put(&mut b);
        self.purpose.put(&mut b);
        self.nonce.put(&mut b);
        b
    }
    pub fn validate(&self, group: &Id, generation: &Id) -> Result<()> {
        if self.audience.is_empty()
            || !sorted(&self.audience)
            || self.purpose > 1
            || self.tickets.is_empty()
            || self.id != crypto::hash(b"receiving node", &[&self.scope(group, generation)])
        {
            return Err(Error::Malformed);
        }
        for (i, t) in self.tickets.iter().enumerate() {
            if t.index != i as u64
                || t.pk.len() != 930
                || t.id != crypto::hash(b"ticket", &[&self.id, &t.index.to_be_bytes(), &t.pk])
            {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Catalog {
    pub group: Id,
    pub generation: Id,
    pub publisher: Id,
    pub members: Vec<Offer>,
    pub nodes: Vec<Node>,
}
wire_struct!(Catalog {
    group,
    generation,
    publisher,
    members,
    nodes
});
impl Catalog {
    pub fn id(&self) -> Id {
        crypto::hash(b"catalog", &[&self.encode()])
    }
    pub fn validate(&self) -> Result<()> {
        if self.members.is_empty() || self.members.len() > 4096 || self.nodes.len() > 32768 {
            return Err(Error::Limit);
        }
        let ids: Vec<_> = self.members.iter().map(|m| m.credential.id).collect();
        if !sorted(&ids) || ids.binary_search(&self.publisher).is_err() {
            return Err(Error::Unauthorized);
        }
        for m in &self.members {
            m.validate(&self.group)?;
        }
        let node_ids: Vec<_> = self.nodes.iter().map(|n| n.id).collect();
        if !sorted(&node_ids) {
            return Err(Error::Malformed);
        }
        let mut keys = BTreeSet::new();
        for n in &self.nodes {
            n.validate(&self.group, &self.generation)?;
            if !n.audience.contains(&self.publisher) {
                // Publisher must hold every pool it creates.
                return Err(Error::Unauthorized);
            }
            if ids.binary_search(&n.producer).is_err() {
                return Err(Error::Unauthorized);
            }
            for t in &n.tickets {
                if !keys.insert(t.pk.as_slice()) {
                    return Err(Error::Conflict);
                }
            }
        }
        Ok(())
    }
}
pub(crate) fn sorted(ids: &[Id]) -> bool {
    ids.windows(2).all(|p| p[0] < p[1])
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PrivateTicket {
    pub id: Id,
    pub key: Secret,
}
wire_struct!(PrivateTicket { id, key });
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PoolRef {
    pub node: Id,
    pub object: Id,
    pub key: Secret,
}
wire_struct!(PoolRef { node, object, key });
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PoolPrivate {
    pub catalog: Id,
    pub node: Id,
    pub keys: Vec<PrivateTicket>,
}
wire_struct!(PoolPrivate {
    catalog,
    node,
    keys
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Provision {
    pub catalog: Id,
    pub recipient: Id,
    pub enrollment_nonce: Id,
    pub boxes: Vec<PoolRef>,
}
wire_struct!(Provision {
    catalog,
    recipient,
    enrollment_nonce,
    boxes
});
#[derive(Clone)]
pub(crate) struct NodeMetadata {
    pub node: Id,
    pub key: Secret,
}
wire_struct!(NodeMetadata { node, key });
#[derive(Clone)]
pub(crate) struct ScopedProvision {
    pub provision: Provision,
    pub catalog_key: Secret,
    pub nodes: Vec<NodeMetadata>,
}
wire_struct!(ScopedProvision {
    provision,
    catalog_key,
    nodes
});
#[derive(Clone)]
pub(crate) struct ScopedEntropy {
    pub entropy: Entropy,
    pub catalogs: Vec<CatalogState>,
}
wire_struct!(ScopedEntropy { entropy, catalogs });
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ready {
    pub public: Vec<u8>,
    pub catalog: Id,
    pub member: Id,
    pub signature: Vec<u8>,
}
wire_struct!(Ready {
    public,
    catalog,
    member,
    signature
});
impl Ready {
    pub fn body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.catalog.put(&mut out);
        self.member.put(&mut out);
        out
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Cover {
    pub catalog: Id,
    pub node: Id,
    pub ticket: Id,
}
wire_struct!(Cover {
    catalog,
    node,
    ticket
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Checkpoint {
    pub group: Id,
    pub sequence: u64,
    pub prior: Id,
    pub roster: crate::shared::Value<Vec<Credential>>,
    pub capacity: u64,
    pub next_slot: u64,
    pub roster_root: Id,
    pub policy: Policy,
    pub nonce: Id,
    pub state: Id,
    pub delivery_commit: Id,
    pub cover: crate::shared::Value<Vec<Cover>>,
    pub author: Id,
    pub active_count: u64,
    pub cover_root: Id,
    pub cover_count: u64,
}
// Full roster/cover fields are private authoring caches, never part of checkpoint wire bytes.
impl Wire for Checkpoint {
    fn put(&self, w: &mut Vec<u8>) {
        self.group.put(w);
        self.sequence.put(w);
        self.prior.put(w);
        self.capacity.put(w);
        self.next_slot.put(w);
        self.roster_root.put(w);
        self.active_count.put(w);
        self.policy.put(w);
        self.nonce.put(w);
        self.state.put(w);
        self.delivery_commit.put(w);
        self.cover_root.put(w);
        self.cover_count.put(w);
        self.author.put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        Ok(Self {
            group: Wire::get(r)?,
            sequence: Wire::get(r)?,
            prior: Wire::get(r)?,
            capacity: Wire::get(r)?,
            next_slot: Wire::get(r)?,
            roster_root: Wire::get(r)?,
            active_count: Wire::get(r)?,
            policy: Wire::get(r)?,
            nonce: Wire::get(r)?,
            state: Wire::get(r)?,
            delivery_commit: Wire::get(r)?,
            cover_root: Wire::get(r)?,
            cover_count: Wire::get(r)?,
            author: Wire::get(r)?,
            roster: Vec::new().into(),
            cover: Vec::new().into(),
        })
    }
}
impl Checkpoint {
    pub fn compact(&self) -> Self {
        let mut cp = self.clone();
        cp.roster.clear();
        cp.cover.clear();
        cp
    }
    pub fn id(&self) -> Id {
        crypto::hash(b"checkpoint", &[&self.encode()])
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Common {
    pub checkpoint: Checkpoint,
    pub author: crate::directory::CredentialProof,
    pub directory: Secret,
    pub sender: Secret,
    pub metadata: Secret,
    pub delivery: Secret,
    pub signature: Vec<u8>,
}
wire_struct!(Common {
    checkpoint,
    author,
    directory,
    sender,
    metadata,
    delivery,
    signature
});
impl Common {
    pub fn commitment(&self) -> Id {
        crypto::hash(
            b"era state",
            &[
                &self.sender.0,
                &self.metadata.0,
                &self.delivery.0,
                &self.directory.0,
                &self.checkpoint.cover_root,
            ],
        )
    }
    pub fn body(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut b = self.clone();
        b.signature.clear();
        zeroize::Zeroizing::new(b.encode())
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Wrapper {
    pub checkpoint: Id,
    pub certificate: Vec<u8>,
    pub catalog: Id,
    pub node: Id,
    pub ticket: Id,
    pub common: Id,
    pub kem: Vec<u8>,
    pub capsule: Vec<u8>,
    pub proof: crate::directory::Proof,
}
wire_struct!(Wrapper {
    checkpoint,
    certificate,
    catalog,
    node,
    ticket,
    common,
    kem,
    capsule,
    proof
});
impl Wrapper {
    pub fn context(&self, group: &Id) -> Vec<u8> {
        crate::codec::args(&[
            crypto::SUITE,
            group,
            b"era entry",
            &self.checkpoint,
            &self.node,
            &self.ticket,
            &self.common,
        ])
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub magic: [u8; 8],
    pub suite: Id,
    pub group: Id,
    pub kind: u8,
    pub era: Id,
    pub key: Id,
    pub metadata: Id,
    pub salt: Id,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
}
wire_struct!(Record {
    magic,
    suite,
    group,
    kind,
    era,
    key,
    metadata,
    salt,
    first,
    second
});
impl Record {
    pub fn new(group: Id, kind: u8, era: Id, key: Id) -> Self {
        Self {
            magic: *b"CoppR4D1",
            suite: crypto::hash(b"suite", &[crypto::SUITE]),
            group,
            kind,
            era,
            key,
            metadata: era,
            salt: crypto::random(),
            first: Vec::new(),
            second: Vec::new(),
        }
    }
    pub fn public(&self) -> Vec<u8> {
        crate::codec::args(&[
            &self.magic,
            &self.suite,
            &self.group,
            &[self.kind],
            &self.era,
            &self.key,
            &self.metadata,
            &self.salt,
        ])
    }
    pub fn validate(&self, group: &Id) -> Result<()> {
        if (self.magic != *b"CoppR4D1" && self.magic != *b"CoppR4D2")
            || self.suite != crypto::hash(b"suite", &[crypto::SUITE])
            || &self.group != group
            || self.kind > 24
            || (matches!(self.kind, 20..=24) && self.magic != *b"CoppR4D2")
            || self.first.len() < 16
            || (self.kind == 3 && self.second.len() < 16)
            || (self.kind != 3 && !self.second.is_empty())
        {
            Err(Error::Malformed)
        } else {
            Ok(())
        }
    }
    pub fn id(&self) -> Id {
        crypto::hash(b"record", &[&self.encode()])
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Header {
    pub sender: Id,
    pub update: Id,
    pub generation: u64,
    pub counter: u64,
}
wire_struct!(Header {
    sender,
    update,
    generation,
    counter
});
#[derive(Clone, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct Content {
    pub message: Vec<u8>,
    pub archive: Vec<u8>,
    pub signature: Vec<u8>,
}
wire_struct!(Content {
    message,
    archive,
    signature
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Update {
    pub era: Id,
    pub sender: Id,
    pub generation: u64,
    pub predecessor: Id,
    pub final_counter: u64,
    pub empty: u8,
    pub contributions: Vec<Id>,
    pub nonce: Id,
    pub signature: Vec<u8>,
}
wire_struct!(Update {
    era,
    sender,
    generation,
    predecessor,
    final_counter,
    empty,
    contributions,
    nonce,
    signature
});
impl Update {
    pub fn body(&self) -> Vec<u8> {
        let mut b = self.clone();
        b.signature.clear();
        b.encode()
    }
    pub fn id(&self) -> Id {
        crypto::hash(b"sender update", &[&self.body()])
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Entropy {
    pub era: Id,
    pub producer: Id,
    pub sequence: u64,
    pub predecessor: Id,
    pub nonce: Id,
    pub cover: Vec<Cover>,
    pub delta: Secret,
    pub signature: Vec<u8>,
}
wire_struct!(Entropy {
    era,
    producer,
    sequence,
    predecessor,
    nonce,
    cover,
    delta,
    signature
});
impl Entropy {
    pub fn body(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut b = self.clone();
        b.signature.clear();
        zeroize::Zeroizing::new(b.encode())
    }
    pub fn id(&self) -> Id {
        crypto::hash(b"contribution", &[&self.body()])
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CatalogState {
    pub catalog: crate::shared::Value<Catalog>,
    pub approval: Vec<u8>,
    pub ready: crate::shared::Map<Id, Vec<u8>>,
}
wire_struct!(CatalogState {
    catalog,
    approval,
    ready
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Prepared {
    pub checkpoint: Checkpoint,
    pub common: Outbound,
    pub wrappers: Vec<Wrapper>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Setup {
    pub catalog: Catalog,
    pub records: Vec<PreparedEnrollment>,
    pub boxes: Vec<Outbound>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PreparedEnrollment {
    pub recipient: Id,
    pub nonce: Id,
    pub kem: Vec<u8>,
    pub cipher: Vec<u8>,
}
#[derive(Clone)]
pub(crate) struct Package {
    pub catalog_id: Id,
    pub recipient: Id,
    pub enrollment_nonce: Id,
    pub kem: Vec<u8>,
    pub cipher: Vec<u8>,
    pub approval: Vec<u8>,
    pub signature: Vec<u8>,
}
wire_struct!(Package {
    catalog_id,
    recipient,
    enrollment_nonce,
    kem,
    cipher,
    approval,
    signature
});
impl Package {
    pub fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        self.catalog_id.put(&mut b);
        self.recipient.put(&mut b);
        self.enrollment_nonce.put(&mut b);
        self.kem.put(&mut b);
        self.cipher.put(&mut b);
        self.approval.put(&mut b);
        b
    }
    pub fn signed_body(&self, group: &Id) -> Vec<u8> {
        let payload = crate::codec::args(&[
            group,
            &self.catalog_id,
            &self.recipient,
            &self.enrollment_nonce,
            &self.kem,
        ]);
        crate::codec::args(&[&payload, &self.body()])
    }
}

#[derive(Clone)]
pub(crate) struct RetirementNotice {
    pub catalog: Id,
    pub producer: Id,
    pub reserved: Vec<Id>,
    pub signature: Vec<u8>,
}
wire_struct!(RetirementNotice {
    catalog,
    producer,
    reserved,
    signature
});
impl RetirementNotice {
    pub fn body(&self) -> Vec<u8> {
        let mut notice = self.clone();
        notice.signature.clear();
        notice.encode()
    }
}
