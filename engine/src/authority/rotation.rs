//! Owner-authorized key succession. Historical keys are limited to frozen certificates/scopes.
use super::*;
use crate::{GovernanceContact, KeyStore};
use bincode::Options;
mod checkpoint;
mod paged;
pub(crate) use paged::is_retired;
pub use paged::PagedOwnerHandoff;
const MAX_STEPS: usize = 16;
#[derive(Clone)]
struct Cutover {
    checkpoints: BTreeMap<Id, u64>,
    certificates: BTreeMap<Id, Id>,
    catalogs: Vec<Id>,
}
wire_struct!(Cutover {
    checkpoints,
    certificates,
    catalogs
});
/// A new owner's public contact. Generate its private keys on the successor's device.
#[derive(Clone)]
pub struct OwnerCandidate {
    pub(crate) signing: Vec<u8>,
    pub(crate) kem: Vec<u8>,
    pub(crate) nonce: Id,
    pub(crate) contact: Vec<u8>,
}
wire_struct!(OwnerCandidate {
    signing,
    kem,
    nonce,
    contact
});
impl OwnerCandidate {
    /// Private authenticated setup bytes, ready to send to the current owner/member devices.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse and verify possession of the successor signing key.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        let c = Self::decode(bytes)?;
        c.validate()?;
        Ok(c)
    }
    /// Stable request identity for approvals and private routing.
    pub fn id(&self) -> Id {
        crypto::hash(
            b"owner candidate/1",
            &[&self.signing, &self.kem, &self.nonce],
        )
    }
    fn validate(&self) -> Result<()> {
        if self.signing.len() != 897 || self.kem.len() != 930 {
            return Err(Error::Malformed);
        }
        let contact = GovernanceContact::from_public_bytes(&self.contact, &self.signing)?;
        if !contact.matches_kem(&self.kem) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
/// A member's binding of its group identity to the proposed successor owner keys.
#[derive(Clone)]
pub struct OwnerEndorsement {
    pub(crate) group: Id,
    pub(crate) era: Id,
    pub(crate) member: Id,
    pub(crate) candidate: Id,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(OwnerEndorsement {
    group,
    era,
    member,
    candidate,
    signature
});
impl OwnerEndorsement {
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut p = self.clone();
        p.signature.clear();
        p.encode()
    }
    /// Forward over the authenticated private owner channel.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded endorsement. The current owner verifies exact current membership.
    pub fn from_private_bytes(b: &[u8]) -> Result<Self> {
        Self::decode(b)
    }
}
/// Public succession proof. It contains opaque finalized checkpoint/catalog commitments,
/// successor infrastructure keys and the CURRENT owner's signature, not member identities.
#[derive(Clone)]
pub struct OwnerTransition {
    format: u8,
    previous: Id,
    successor: OwnerCandidate,
    scopes: BTreeMap<Id, Cutover>,
    log: Id,
    signature: Vec<u8>,
}
impl Wire for OwnerTransition {
    fn put(&self, w: &mut Vec<u8>) {
        if self.format == 2 {
            b"CoppTr02".put(w);
        }
        self.previous.put(w);
        self.successor.put(w);
        self.scopes.put(w);
        self.log.put(w);
        self.signature.put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let format = if r.starts_with(b"CoppTr02") {
            let _ = <[u8; 8]>::get(r)?;
            2
        } else {
            1
        };
        Ok(Self {
            format,
            previous: Wire::get(r)?,
            successor: Wire::get(r)?,
            scopes: Wire::get(r)?,
            log: Wire::get(r)?,
            signature: Wire::get(r)?,
        })
    }
}
impl OwnerTransition {
    fn domain(&self) -> &'static [u8] {
        if self.format == 2 {
            b"owner succession/2"
        } else {
            b"owner succession/1"
        }
    }
    fn body(&self) -> Vec<u8> {
        let mut p = self.clone();
        p.signature.clear();
        p.encode()
    }
    /// Immutable transition identity.
    pub fn id(&self) -> Id {
        crypto::hash(b"owner transition/1", &[&self.encode()])
    }
    /// Public authenticated bytes, ready for the member driver to publish.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded transition. Acceptance requires its preceding pinned owner anchor.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        Self::decode(b)
    }
    /// Successor owner routing contact, verified against the newly authorized anchor.
    pub fn contact(&self) -> Result<GovernanceContact> {
        GovernanceContact::from_public_bytes(&self.successor.contact, &self.successor.signing)
    }
    pub(crate) fn next_anchor(&self, previous: &[u8]) -> Result<Vec<u8>> {
        if self.previous != anchor_id(previous) {
            return Err(Error::Conflict);
        }
        self.successor.validate()?;
        let current = active_key(previous)?;
        crypto::verify(
            &current,
            &[0; 32],
            self.domain(),
            &self.body(),
            &self.signature,
        )?;
        if self.format == 2 {
            return checkpoint::advance(previous, self);
        }
        let mut keys = Keys::parse(previous)?;
        if keys.steps.len() >= MAX_STEPS {
            return Err(Error::Limit);
        }
        keys.steps.push(self.clone());
        let encoded = keys.encode();
        if encoded.len() > crate::codec::MAX_WIRE - 2048 {
            return Err(Error::Limit);
        }
        Ok(encoded)
    }
    pub(crate) fn allows_checkpoint(&self, group: Id, id: Id, sequence: u64) -> bool {
        self.scopes
            .get(&group)
            .is_some_and(|s| s.checkpoints.get(&id) == Some(&sequence))
    }
}
#[derive(Clone)]
struct Keys {
    magic: [u8; 8],
    root: Vec<u8>,
    steps: Vec<OwnerTransition>,
}
wire_struct!(Keys { magic, root, steps });
fn anchor_id(pk: &[u8]) -> Id {
    crypto::hash(b"owner anchor/1", &[pk])
}
impl Keys {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() == 897 {
            return Ok(Self {
                magic: *b"CoppAu01",
                root: bytes.to_vec(),
                steps: Vec::new(),
            });
        }
        let k = Self::decode(bytes)?;
        if k.magic != *b"CoppAu01"
            || k.root.len() != 897
            || k.steps.is_empty()
            || k.steps.len() > MAX_STEPS
        {
            return Err(Error::Malformed);
        }
        let mut prefix = Self {
            magic: k.magic,
            root: k.root.clone(),
            steps: Vec::new(),
        };
        let mut current = k.root.clone();
        for step in &k.steps {
            if step.format != 1 {
                return Err(Error::Malformed);
            }
            let previous = if prefix.steps.is_empty() {
                prefix.root.clone()
            } else {
                prefix.encode()
            };
            if step.previous != anchor_id(&previous) {
                return Err(Error::Conflict);
            }
            step.successor.validate()?;
            for scope in step.scopes.values() {
                if scope.checkpoints.keys().ne(scope.certificates.keys())
                    || scope.catalogs.windows(2).any(|w| w[0] >= w[1])
                {
                    return Err(Error::Malformed);
                }
            }
            crypto::verify(
                &current,
                &[0; 32],
                b"owner succession/1",
                &step.body(),
                &step.signature,
            )?;
            current = step.successor.signing.clone();
            prefix.steps.push(step.clone());
        }
        Ok(k)
    }
}
pub(crate) fn valid_anchor(bytes: &[u8]) -> Result<()> {
    checkpoint::view(bytes).map(|_| ())
}
pub(crate) fn active_key(bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(checkpoint::view(bytes)?.active)
}
pub(crate) fn extends(new: &[u8], old: &[u8]) -> bool {
    if new == old {
        return true;
    }
    if new.starts_with(b"CoppAu02") {
        return checkpoint::view(new)
            .ok()
            .and_then(|v| v.last)
            .is_some_and(|proof| proof.next_anchor(old).is_ok_and(|value| value == new));
    }
    Keys::parse(new).is_ok_and(|k| k.steps.iter().any(|step| step.previous == anchor_id(old)))
}
pub(crate) fn verify(
    pk: &[u8],
    group: &Id,
    domain: &[u8],
    body: &[u8],
    signature: &[u8],
) -> Result<()> {
    let view = checkpoint::view(pk)?;
    if crypto::verify(&view.active, group, domain, body, signature).is_ok() {
        return Ok(());
    }
    for frozen in &view.retired {
        let allowed = match domain {
            b"pool authorization" => frozen
                .scopes
                .get(group)
                .is_some_and(|s| s.catalogs.iter().any(|id| body == id)),
            b"finality" => FinalityCertificate::decode(body).is_ok_and(|c| {
                c.group == *group
                    && frozen.scopes.get(group).is_some_and(|s| {
                        s.checkpoints.get(&c.checkpoint) == Some(&c.sequence)
                            && s.certificates.get(&c.checkpoint)
                                == Some(&crypto::hash(b"frozen finality body/1", &[body]))
                    })
            }),
            _ => false,
        };
        if allowed && crypto::verify(&frozen.key, group, domain, body, signature).is_ok() {
            return Ok(());
        }
    }
    Err(Error::Crypto)
}
/// Independent local approval of a successor which proved current membership in every group.
#[derive(Clone)]
pub struct OwnerChange {
    candidate: OwnerCandidate,
    members: BTreeMap<Id, Id>,
    context: Id,
}
wire_struct!(OwnerChange {
    candidate,
    members,
    context
});
impl OwnerChange {
    pub(crate) fn commitment(&self) -> Id {
        crypto::hash(
            b"approve owner replacement/1",
            &[&self.candidate.id(), &self.members.encode(), &self.context],
        )
    }
    /// Successor key identity for an application approval UI.
    pub fn candidate(&self) -> Id {
        self.candidate.id()
    }
    /// Current group/member identities authorizing receipt of their owner log.
    pub fn members(&self) -> Vec<(Id, Id)> {
        self.members.iter().map(|(g, m)| (*g, *m)).collect()
    }
}
struct Signing {
    public: Vec<u8>,
    private: Secret,
    nonce: Id,
    claim: Option<Id>,
}
wire_struct!(Signing {
    public,
    private,
    nonce,
    claim
});
/// Encrypted transfer of the signing LOG, with no preceding owner signing/decryption key.
/// Activation uses private keys generated only on the successor device.
#[derive(Clone)]
pub struct OwnerHandoff {
    transition: OwnerTransition,
    kem: Vec<u8>,
    cipher: Vec<u8>,
}
wire_struct!(OwnerHandoff {
    transition,
    kem,
    cipher
});
impl OwnerHandoff {
    fn context(&self) -> Vec<u8> {
        args(&[b"owner log handoff/1", &self.transition.id(), &self.kem])
    }
    /// Encrypted private transfer bytes, ready to forward to the approved successor.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded encrypted transfer. Activation verifies the current owner's signature.
    pub fn from_private_bytes(b: &[u8]) -> Result<Self> {
        Self::decode(b)
    }
    /// Public proof for existing member endpoints and relay configuration updates.
    pub fn transition(&self) -> OwnerTransition {
        self.transition.clone()
    }
    /// Recover the exact transfer after an uncertain predecessor retirement commit.
    pub fn resume(store: &impl crate::Store) -> Result<Self> {
        let snapshot = store.load()?.ok_or(Error::State)?;
        let retired = Retired::decode(&snapshot.bytes)?;
        if retired.magic != *b"CoppOwn1" {
            return Err(Error::State);
        }
        Ok(retired.packet)
    }
}
struct Retired {
    magic: [u8; 8],
    packet: OwnerHandoff,
}
wire_struct!(Retired { magic, packet });
struct Activation {
    magic: [u8; 8],
    packet: Id,
    claim: Id,
}
wire_struct!(Activation {
    magic,
    packet,
    claim
});
fn cutovers(authority: &TrustedAuthority) -> BTreeMap<Id, Cutover> {
    authority
        .heads
        .keys()
        .map(|group| {
            (
                *group,
                Cutover {
                    checkpoints: authority
                        .history
                        .iter()
                        .filter(|(_, (cp, _))| cp.group == *group)
                        .map(|(id, (cp, _))| (*id, cp.sequence))
                        .collect(),
                    certificates: authority
                        .history
                        .iter()
                        .filter(|(_, (cp, _))| cp.group == *group)
                        .map(|(id, (_, cert))| {
                            (
                                *id,
                                crypto::hash(b"frozen finality body/1", &[&cert.body()]),
                            )
                        })
                        .collect(),
                    catalogs: authority
                        .approved_catalogs
                        .iter()
                        .filter(|(_, c)| c.group == *group)
                        .map(|(id, _)| *id)
                        .collect(),
                },
            )
        })
        .collect()
}
impl TrustedAuthority {
    fn owner_change(
        &self,
        candidate: &OwnerCandidate,
        endorsements: &[OwnerEndorsement],
    ) -> Result<OwnerChange> {
        candidate.validate()?;
        if self.heads.is_empty() {
            return Err(Error::State);
        }
        let mut members = BTreeMap::new();
        for proof in endorsements {
            if proof.candidate != candidate.id() || members.contains_key(&proof.group) {
                return Err(Error::Unauthorized);
            }
            let head = self.heads.get(&proof.group).ok_or(Error::Unauthorized)?;
            if head.id() != proof.era {
                return Err(Error::Conflict);
            }
            let member = head
                .roster
                .iter()
                .find(|c| c.id == proof.member)
                .ok_or(Error::Unauthorized)?;
            crypto::verify(
                &member.pk,
                &proof.group,
                b"owner candidate endorsement/1",
                &proof.body(),
                &proof.signature,
            )?;
            members.insert(proof.group, proof.member);
        }
        if members.keys().ne(self.heads.keys()) {
            return Err(Error::Unauthorized);
        }
        Ok(OwnerChange {
            candidate: candidate.clone(),
            members,
            context: crypto::hash(
                b"owner approval context/1",
                &[&self.pk, &cutovers(self).encode()],
            ),
        })
    }
}
impl<S: crate::Store, P: ApprovalPolicy> AuthorityServer<DurableAuthority<S>, P> {
    pub(crate) fn handoff(
        &mut self,
        candidate: &OwnerCandidate,
        endorsements: &[OwnerEndorsement],
    ) -> Result<OwnerHandoff> {
        let (revision, mut state) = self.authority.read()?;
        let change = state.authority.owner_change(candidate, endorsements)?;
        self.policy.authorize(Approval::OwnerReplacement(&change))?;
        let mut data = state.authority.clone();
        data.sk = Secret(Vec::new());
        let plain = zeroize::Zeroizing::new(
            authority_codec()
                .serialize(&data)
                .map_err(|e| Error::Storage(e.to_string()))?,
        );
        let mut transition = OwnerTransition {
            format: 2,
            previous: anchor_id(&state.authority.pk),
            successor: candidate.clone(),
            scopes: cutovers(&state.authority),
            log: crypto::hash(b"owner public log/1", &[&plain]),
            signature: Vec::new(),
        };
        transition.signature = crypto::sign(
            &state.authority.sk,
            &[0; 32],
            transition.domain(),
            &transition.body(),
        )?;
        transition.next_anchor(&state.authority.pk)?;
        if plain
            .len()
            .checked_add(transition.encode().len())
            .and_then(|n| n.checked_add(2048))
            .is_none_or(|n| n > crate::codec::MAX_WIRE)
        {
            return Err(Error::Limit);
        }
        let (kem, key) = crypto::encapsulate(&candidate.kem)?;
        let mut packet = OwnerHandoff {
            transition,
            kem,
            cipher: Vec::new(),
        };
        packet.cipher =
            crypto::seal_derived(&key, b"owner log handoff/1", &packet.context(), &plain)?;
        // Erase every loaded old signing capability before advancing the retirement witness.
        state.authority.sk = Secret(Vec::new());
        drop(state);
        drop(data);
        drop(plain);
        let bytes = zeroize::Zeroizing::new(
            Retired {
                magic: *b"CoppOwn1",
                packet: packet.clone(),
            }
            .encode(),
        );
        if bytes.len() > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        self.authority.store.commit(
            Some(revision),
            crate::Snapshot {
                revision: revision.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )?;
        Ok(packet)
    }
}
impl OwnerCandidate {
    pub(crate) fn prepare(keys: &mut impl KeyStore, name: &str) -> Result<Self> {
        let label = format!("{name}/signing");
        let signing = match keys.read(&label)? {
            Some(v) => Signing::decode(&v.secret)?,
            None => {
                let (public, private) = crypto::signing_keypair();
                let s = Signing {
                    public,
                    private,
                    nonce: crypto::random(),
                    claim: None,
                };
                let bytes = zeroize::Zeroizing::new(s.encode());
                if !keys.compare_exchange(&label, None, &bytes)? {
                    return Err(Error::Conflict);
                }
                s
            }
        };
        let kem = crate::governance::prepare_candidate_kem(keys, &format!("{name}/kem"))?;
        let contact = GovernanceContact::create(&signing.public, &signing.private, &kem)?;
        Ok(Self {
            signing: signing.public,
            kem,
            nonce: signing.nonce,
            contact: contact.to_public_bytes(),
        })
    }
}
impl<S: crate::Store> DurableAuthority<S> {
    pub(crate) fn accept_handoff(
        store: S,
        keys: &mut impl KeyStore,
        name: &str,
        packet: &OwnerHandoff,
        pinned: &[u8],
    ) -> Result<Self> {
        let digest = crypto::hash(b"owner activation packet/1", &[&packet.encode()]);
        Self::activate_payload(
            store,
            keys,
            name,
            &packet.transition,
            pinned,
            digest,
            |private| {
                let key = crypto::decapsulate(private, &packet.kem)?;
                crypto::open_derived(
                    &key,
                    b"owner log handoff/1",
                    &packet.context(),
                    &packet.cipher,
                )
            },
        )
    }
    fn activate_payload(
        mut store: S,
        keys: &mut impl KeyStore,
        name: &str,
        transition: &OwnerTransition,
        pinned: &[u8],
        digest: Id,
        load: impl FnOnce(&Secret) -> Result<Secret>,
    ) -> Result<Self> {
        let next_anchor = transition.next_anchor(pinned)?;
        let snapshot = store.load()?;
        if let Some(snapshot) = &snapshot {
            if let Ok(state) = authority_codec().deserialize::<AuthorityState>(&snapshot.bytes) {
                if state.version != 2
                    || state.authority.pk != next_anchor
                    || state.authority.sk.0.len() != 1281
                {
                    return Err(Error::Conflict);
                }
                drop(state);
                cleanup_candidate(keys, name, &next_anchor)?;
                return Ok(Self {
                    store,
                    public: next_anchor,
                });
            }
        }
        // Authenticate/decrypt the entire transfer BEFORE a reservation or candidate claim.
        // A relay's altered capsule must not lock a legitimate successor out of activation.
        let kem = crate::governance::load_candidate_kem(keys, &format!("{name}/kem"))?;
        if kem.0 != transition.successor.kem {
            return Err(Error::Unauthorized);
        }
        let plain = load(&kem.1)?;
        if crypto::hash(b"owner public log/1", &[&plain.0]) != transition.log {
            return Err(Error::Crypto);
        }
        let mut authority: TrustedAuthority = authority_codec()
            .deserialize(&plain.0)
            .map_err(|_| Error::Malformed)?;
        if !authority.sk.0.is_empty()
            || authority.pk != pinned
            || cutovers(&authority).encode() != transition.scopes.encode()
        {
            return Err(Error::Unauthorized);
        }
        drop(plain);
        let reservation = match &snapshot {
            None => Activation {
                magic: *b"CoppAct1",
                packet: digest,
                claim: crypto::random(),
            },
            Some(snapshot) => {
                let r = Activation::decode(&snapshot.bytes)?;
                if r.magic != *b"CoppAct1" || r.packet != digest {
                    return Err(Error::Conflict);
                }
                r
            }
        };
        let label = format!("{name}/signing");
        let entry = keys.read(&label)?.ok_or(Error::State)?;
        let mut signing = Signing::decode(&entry.secret)?;
        if signing.public != transition.successor.signing
            || signing.nonce != transition.successor.nonce
            || signing.claim.is_some_and(|id| id != reservation.claim)
        {
            return Err(Error::Unauthorized);
        }
        let proof = crypto::sign(
            &signing.private,
            &[0; 32],
            b"successor key possession/1",
            &digest,
        )?;
        crypto::verify(
            &signing.public,
            &[0; 32],
            b"successor key possession/1",
            &digest,
            &proof,
        )?;
        if snapshot.is_none() {
            store.commit(
                None,
                crate::Snapshot {
                    revision: 1,
                    bytes: zeroize::Zeroizing::new(reservation.encode()),
                },
                &[],
            )?;
        }
        drop(snapshot);
        if signing.claim.is_none() {
            signing.claim = Some(reservation.claim);
            if !keys.compare_exchange(
                &label,
                Some(entry.version),
                &zeroize::Zeroizing::new(signing.encode()),
            )? {
                return Err(Error::Conflict);
            }
        }
        drop(entry);
        authority.pk = next_anchor.clone();
        authority.sk = signing.private;
        let snapshot = store.load()?.ok_or(Error::State)?;
        let bytes = zeroize::Zeroizing::new(
            authority_codec()
                .serialize(&AuthorityState {
                    version: 2,
                    authority,
                })
                .map_err(|e| Error::Storage(e.to_string()))?,
        );
        store.commit(
            Some(snapshot.revision),
            crate::Snapshot {
                revision: snapshot.revision.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )?;
        cleanup_candidate(keys, name, &next_anchor)?;
        Ok(Self {
            store,
            public: next_anchor,
        })
    }
}

pub(crate) fn known_transition(anchor: &[u8], id: Id) -> Result<bool> {
    Ok(checkpoint::view(anchor)?
        .retired
        .iter()
        .any(|r| r.transition == id))
}
pub(crate) fn transitions(anchor: &[u8]) -> Result<Vec<Vec<u8>>> {
    if anchor.starts_with(b"CoppAu02") {
        return Ok(checkpoint::view(anchor)?
            .last
            .into_iter()
            .map(|s| s.to_bytes())
            .collect());
    }
    Ok(Keys::parse(anchor)?
        .steps
        .into_iter()
        .map(|s| s.to_bytes())
        .collect())
}
pub(crate) fn current_anchor_id(anchor: &[u8]) -> Id {
    anchor_id(anchor)
}
pub(crate) fn transition_previous(bytes: &[u8]) -> Result<Id> {
    Ok(OwnerTransition::from_bytes(bytes)?.previous)
}
pub(crate) fn transition_path(new: &[u8], old: &[u8]) -> Result<Vec<Vec<u8>>> {
    if new == old {
        return Ok(Vec::new());
    }
    if new.starts_with(b"CoppAu02") {
        let edge = checkpoint::view(new)?.last.ok_or(Error::State)?;
        if edge.next_anchor(old)? != new {
            return Err(Error::Conflict);
        }
        return Ok(vec![edge.to_bytes()]);
    }
    let steps = Keys::parse(new)?.steps;
    let start = steps
        .iter()
        .position(|s| s.previous == anchor_id(old))
        .ok_or(Error::Conflict)?;
    Ok(steps[start..]
        .iter()
        .map(OwnerTransition::to_bytes)
        .collect())
}

pub(crate) fn cleanup_candidate(keys: &mut impl KeyStore, name: &str, anchor: &[u8]) -> Result<()> {
    let label = format!("{name}/signing");
    if let Some(entry) = keys.read(&label)? {
        let signing = Signing::decode(&entry.secret)?;
        if signing.public != active_key(anchor)? || signing.claim.is_none() {
            return Err(Error::Unauthorized);
        }
        let version = entry.version;
        drop(signing);
        drop(entry);
        if !keys.delete(&label, version)? {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(bytes: &[u8]) {
    let _ = OwnerCandidate::from_private_bytes(bytes);
    let _ = OwnerEndorsement::from_private_bytes(bytes);
    let _ = OwnerTransition::from_bytes(bytes);
    let _ = OwnerHandoff::from_private_bytes(bytes);
    let _ = Keys::parse(bytes);
    let _ = checkpoint::view(bytes);
}

#[cfg(feature = "fuzzing")]
pub(crate) fn synthetic_rotate(authority: &mut TrustedAuthority) -> Result<OwnerTransition> {
    if checkpoint::view(&authority.pk)?.retired.len() >= 2 {
        return Err(Error::Limit);
    }
    let mut keys = crate::MemoryKeyStore::default();
    let candidate = OwnerCandidate::prepare(&mut keys, "public synthetic fuzz owner")?;
    let mut transition = OwnerTransition {
        format: 2,
        previous: anchor_id(&authority.pk),
        successor: candidate,
        scopes: cutovers(authority),
        log: crypto::hash(b"synthetic owner log/1", &[]),
        signature: Vec::new(),
    };
    transition.signature = crypto::sign(
        &authority.sk,
        &[0; 32],
        transition.domain(),
        &transition.body(),
    )?;
    let anchor = transition.next_anchor(&authority.pk)?;
    let signing = Signing::decode(
        &keys
            .read("public synthetic fuzz owner/signing")?
            .ok_or(Error::State)?
            .secret,
    )?;
    authority.sk = signing.private;
    authority.pk = anchor;
    Ok(transition)
}

pub(crate) fn initial_checkpoint_edge(anchor: &[u8]) -> Result<Option<Vec<u8>>> {
    if anchor.starts_with(b"CoppAu02") {
        return Ok(checkpoint::view(anchor)?.last.map(|s| s.to_bytes()));
    }
    Ok(None)
}
pub(crate) fn legacy_root(anchor: &[u8]) -> Result<Vec<u8>> {
    Ok(Keys::parse(anchor)?.root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Client, Driver, DriverOptions, GroupConfig, InventoryPlan, Limits, MemoryDelivery,
        MemoryKeyStore, MemoryStore, Policy, ReceivedMessage, Snapshot, Store,
    };
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    };
    #[derive(Default, Clone)]
    struct FaultStore {
        inner: Arc<Mutex<MemoryStore>>,
        fail: Arc<AtomicU64>,
    }
    impl Store for FaultStore {
        fn load(&self) -> Result<Option<Snapshot>> {
            self.inner.lock().unwrap().load()
        }
        fn commit(
            &mut self,
            expected: Option<u64>,
            next: Snapshot,
            messages: &[ReceivedMessage<'_>],
        ) -> Result<()> {
            let rev = next.revision;
            self.inner
                .lock()
                .unwrap()
                .commit(expected, next, messages)?;
            if self.fail.load(Ordering::SeqCst) == rev {
                return Err(Error::Storage("uncertain committed witness fixture".into()));
            }
            Ok(())
        }
    }
    #[test]
    fn uncertain_retirement_and_activation_resume_without_duplicating_owner_capabilities() {
        let store = FaultStore::default();
        let fail = store.fail.clone();
        let authority = DurableAuthority::create(store).unwrap();
        let pinned = authority.public_key().to_vec();
        let config = GroupConfig::new(&pinned, Limits::default()).unwrap();
        let delivery = MemoryDelivery::default();
        delivery.register_group(config.delivery_config()).unwrap();
        let mut d = Driver::new(
            Client::create(MemoryStore::default(), config).unwrap(),
            delivery,
            authority,
            DriverOptions::default(),
        )
        .unwrap();
        let offer = d.join_request().unwrap();
        let id = offer.device_id();
        let plan = InventoryPlan::new(&[id]).unwrap();
        let (private, _) = d.provision_inventory(&plan, &[offer], id, 4).unwrap();
        d.accept_inventory(&[private[0].request.clone()]).unwrap();
        d.poll().unwrap();
        d.change_members(&[id], Policy::None).unwrap();
        let (mut client, _, authority) = d.into_parts();
        let before = authority.read().unwrap().1.authority;
        let old_certificate = client.delivery_registration().unwrap().unwrap().certificate;
        let mut keys = MemoryKeyStore::default();
        let candidate = OwnerCandidate::prepare(&mut keys, "candidate").unwrap();
        let endorsement = client.endorse_owner_candidate(&candidate).unwrap();
        let mut server = AuthorityServer::new(authority, |_: Approval<'_>| Ok(()));
        let rev = server.authority.store.load().unwrap().unwrap().revision;
        fail.store(rev + 1, Ordering::SeqCst);
        assert!(server.handoff(&candidate, &[endorsement]).is_err());
        let packet = OwnerHandoff::resume(&server.authority.store).unwrap();
        assert!(server
            .authority
            .head(&client.begin_sync().unwrap())
            .is_err());
        let destination = FaultStore::default();
        let retry = destination.clone();
        let destination_fail = destination.fail.clone();
        destination_fail.store(2, Ordering::SeqCst);
        assert!(DurableAuthority::accept_handoff(
            destination,
            &mut keys,
            "candidate",
            &packet,
            &pinned
        )
        .is_err());
        // A fresh destination cannot claim the already reserved successor key.
        assert!(DurableAuthority::accept_handoff(
            FaultStore::default(),
            &mut keys,
            "candidate",
            &packet,
            &pinned
        )
        .is_err());
        destination_fail.store(0, Ordering::SeqCst);
        let mut successor =
            DurableAuthority::accept_handoff(retry, &mut keys, "candidate", &packet, &pinned)
                .unwrap();
        assert!(keys.read("candidate/signing").unwrap().is_none());
        client
            .accept_owner_transition(&packet.transition.to_bytes())
            .unwrap();
        let request = client.begin_sync().unwrap();
        assert!(
            client
                .finish_sync(before.latest(&request).unwrap())
                .is_err(),
            "retired owner cannot answer new freshness challenges"
        );
        let request = client.begin_sync().unwrap();
        client
            .finish_sync(successor.head(&request).unwrap())
            .unwrap();
        let next = packet.transition.next_anchor(&pinned).unwrap();
        old_certificate
            .verify(&next, &old_certificate.group)
            .unwrap();
        let mut wrong_capability = old_certificate.clone();
        wrong_capability.delivery_commit = [7; 32];
        wrong_capability.signature = crypto::sign(
            &before.sk,
            &wrong_capability.group,
            b"finality",
            &wrong_capability.body(),
        )
        .unwrap();
        assert!(wrong_capability
            .verify(&next, &wrong_capability.group)
            .is_err());
        let mut forged = old_certificate.clone();
        forged.sequence += 1;
        forged.checkpoint = [8; 32];
        forged.signature =
            crypto::sign(&before.sk, &forged.group, b"finality", &forged.body()).unwrap();
        assert!(forged.verify(&next, &forged.group).is_err());
        let unknown = [9; 32];
        let signature =
            crypto::sign(&before.sk, &forged.group, b"pool authorization", &unknown).unwrap();
        assert!(crypto::verify(
            &next,
            &forged.group,
            b"pool authorization",
            &unknown,
            &signature
        )
        .is_err());
        for (catalog, public) in &before.approved_catalogs {
            let signature =
                crypto::sign(&before.sk, &public.group, b"pool authorization", catalog).unwrap();
            crypto::verify(
                &next,
                &public.group,
                b"pool authorization",
                catalog,
                &signature,
            )
            .unwrap();
        }
        let mut altered = packet.transition.clone();
        altered.log[0] ^= 1;
        assert!(altered.next_anchor(&pinned).is_err());
    }
}
