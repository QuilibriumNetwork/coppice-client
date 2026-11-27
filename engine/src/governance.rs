//! Governance lives on a member-held owner endpoint. Adversarial infrastructure transports
//! only authenticated encrypted RPCs and never receives owner keys or private rosters.
use crate::{
    authority::*,
    codec::{args, wire_struct, Wire, MAX_WIRE},
    crypto::{self, Secret},
    Error, Id, KeyStore, Result, Store,
};
use zeroize::Zeroizing;
mod child;
mod document;
mod host;
pub use child::ChildGroupScope;
pub(crate) use child::CHILD_GROUP_DOMAIN;
pub use document::GroupDocument;
pub(crate) use document::GROUP_DOCUMENT_DOMAIN;
pub use host::{OwnerHostLease, OwnerHostScope};

/// Public owner contact, authenticated by the independently pinned Falcon owner key.
#[derive(Clone, Debug)]
pub struct GovernanceContact {
    signing: Vec<u8>,
    kem: Vec<u8>,
    route: Id,
    signature: Vec<u8>,
}
wire_struct!(GovernanceContact {
    signing,
    kem,
    route,
    signature
});
impl GovernanceContact {
    pub(crate) fn create(signing: &[u8], private: &Secret, kem: &[u8]) -> Result<Self> {
        let mut c = Self {
            signing: signing.to_vec(),
            kem: kem.to_vec(),
            route: crypto::hash(b"owner route/1", &[signing, kem]),
            signature: Vec::new(),
        };
        c.signature = crypto::sign(private, &[0; 32], b"owner governance contact/1", &c.body())?;
        Ok(c)
    }

    fn body(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.signature.clear();
        c.encode()
    }
    fn verify(&self, pinned: &[u8]) -> Result<()> {
        if self.signing != crate::authority::rotation::active_key(pinned)?
            || self.signing.len() != 897
            || self.kem.len() != 930
            || self.route != crypto::hash(b"owner route/1", &[&self.signing, &self.kem])
        {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            pinned,
            &[0; 32],
            b"owner governance contact/1",
            &self.body(),
            &self.signature,
        )
    }
    pub(crate) fn matches_kem(&self, kem: &[u8]) -> bool {
        self.kem == kem
    }
    /// Opaque owner route for relay selection. It is not a member/account identifier.
    pub fn route(&self) -> Id {
        self.route
    }
    /// Serialize public contact information; verify against the pinned owner key on import.
    pub fn to_public_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Import only if signed by the owner's independently authenticated Falcon trust anchor.
    pub fn from_public_bytes(bytes: &[u8], pinned: &[u8]) -> Result<Self> {
        let c = Self::decode(bytes)?;
        c.verify(pinned)?;
        Ok(c)
    }
}
struct OwnerKem {
    public: Vec<u8>,
    private: Secret,
}
wire_struct!(OwnerKem { public, private });
struct Envelope {
    magic: [u8; 8],
    route: Id,
    id: Id,
    kem: Vec<u8>,
    cipher: Vec<u8>,
}
wire_struct!(Envelope {
    magic,
    route,
    id,
    kem,
    cipher
});
impl Envelope {
    fn context(&self) -> Vec<u8> {
        args(&[
            b"Coppice owner request/1",
            &self.magic,
            &self.route,
            &self.id,
            &self.kem,
        ])
    }
}
struct Response {
    salt: Id,
    cipher: Vec<u8>,
}
wire_struct!(Response { salt, cipher });
struct Outcome {
    status: u8,
    bytes: Vec<u8>,
}
wire_struct!(Outcome { status, bytes });
fn response_context(envelope: &Envelope, salt: &Id) -> Vec<u8> {
    args(&[
        b"Coppice owner response/1",
        &envelope.route,
        &envelope.id,
        &crypto::hash(b"owner request digest/1", &[&envelope.encode()]),
        salt,
    ])
}

/// Opaque E2EE adapter for `RemoteMembership`. The wrapped transport may consist entirely
/// of malicious servers. Contact keys are accepted only against the group's pinned owner key.
pub struct SealedAuthorityTransport<T: AuthorityTransport> {
    transport: T,
    contact: GovernanceContact,
}
impl<T: AuthorityTransport> SealedAuthorityTransport<T> {
    /// Bind a public owner contact to the independent Falcon anchor from private group setup.
    pub fn new(mut transport: T, contact: GovernanceContact, pinned_owner: &[u8]) -> Result<Self> {
        contact.verify(pinned_owner)?;
        transport.owner_route_changed(contact.route())?;
        Ok(Self { transport, contact })
    }
    /// Recover the opaque relay adapter without exporting any request/session keys.
    pub fn into_inner(self) -> T {
        self.transport
    }
}
impl<T: AuthorityTransport> AuthorityTransport for SealedAuthorityTransport<T> {
    fn owner_changed(&mut self, contact: &GovernanceContact, anchor: &[u8]) -> Result<()> {
        contact.verify(anchor)?;
        self.transport.owner_route_changed(contact.route())?;
        self.contact = contact.clone();
        Ok(())
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > MAX_WIRE - 2048 {
            return Err(Error::Limit);
        }
        let (kem, key) = crypto::encapsulate(&self.contact.kem)?;
        let mut envelope = Envelope {
            magic: *b"CoppGv01",
            route: self.contact.route,
            id: crypto::random(),
            kem,
            cipher: Vec::new(),
        };
        envelope.cipher =
            crypto::seal_derived(&key, b"owner request/1", &envelope.context(), request)?;
        let bytes = self
            .transport
            .exchange(&crate::codec::rpc_encode(&envelope.encode())?)?;
        let response = Response::decode(crate::codec::rpc_decode(&bytes)?)?;
        let plain = crypto::open_derived(
            &key,
            b"owner response/1",
            &response_context(&envelope, &response.salt),
            &response.cipher,
        )?;
        let outcome = Outcome::decode(&plain.0)?;
        match outcome.status {
            0 => Ok(outcome.bytes),
            1 if outcome.bytes.is_empty() => Err(Error::Unauthorized),
            _ => Err(Error::Malformed),
        }
    }
}

fn candidate_kem(keys: &mut impl KeyStore, name: &str, create: bool) -> Result<OwnerKem> {
    let value = match keys.read(name)? {
        Some(v) => v.secret,
        None if create => {
            let (public, private) = crypto::kem_keypair();
            let pair = OwnerKem { public, private };
            let bytes = Zeroizing::new(pair.encode());
            if keys.compare_exchange(name, None, &bytes)? {
                bytes
            } else {
                keys.read(name)?.ok_or(Error::State)?.secret
            }
        }
        None => return Err(Error::Storage("owner encryption key missing".into())),
    };
    let pair = OwnerKem::decode(&value)?;
    if pair.public.len() != 930 || pair.private.0.len() != 1234 {
        return Err(Error::Malformed);
    }
    let (cipher, key) = crypto::encapsulate(&pair.public)?;
    if crypto::decapsulate(&pair.private, &cipher)?.0 != key.0 {
        return Err(Error::Crypto);
    }
    Ok(pair)
}
pub(crate) fn prepare_candidate_kem(keys: &mut impl KeyStore, name: &str) -> Result<Vec<u8>> {
    Ok(candidate_kem(keys, name, true)?.public)
}
pub(crate) fn load_candidate_kem(
    keys: &mut impl KeyStore,
    name: &str,
) -> Result<(Vec<u8>, Secret)> {
    let k = candidate_kem(keys, name, false)?;
    Ok((k.public, k.private))
}

/// Member-held owner endpoint. Keep this and its Store/KeyStore on the owner's trusted
/// device, never on delivery infrastructure. Servers only forward its sealed byte messages.
pub struct OwnerGovernance<S: Store, P: ApprovalPolicy> {
    service: AuthorityServer<DurableAuthority<S>, P>,
    kem: OwnerKem,
    contact: GovernanceContact,
}
impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    fn load_kem(keys: &mut impl KeyStore, name: &str, create: bool) -> Result<OwnerKem> {
        candidate_kem(keys, name, create)
    }
    fn finish(authority: DurableAuthority<S>, kem: OwnerKem, policy: P) -> Result<Self> {
        let signing = crate::authority::rotation::active_key(authority.public_key())?;
        let mut contact = GovernanceContact {
            route: crypto::hash(b"owner route/1", &[&signing, &kem.public]),
            signing,
            kem: kem.public.clone(),
            signature: Vec::new(),
        };
        contact.signature = authority.sign_governance_contact(&contact.body())?;
        Ok(Self {
            service: AuthorityServer::new(authority, policy),
            kem,
            contact,
        })
    }
    /// Create an independently stored owner signing log and OS-keystore encryption key.
    /// `key_name` must be unique and stable for this owner database.
    pub fn create(store: S, keys: &mut impl KeyStore, key_name: &str, policy: P) -> Result<Self> {
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        let kem = Self::load_kem(keys, key_name, true)?;
        Self::finish(DurableAuthority::create(store)?, kem, policy)
    }
    /// Reopen both owner capabilities; a missing key never triggers silent regeneration.
    pub fn open(store: S, keys: &mut impl KeyStore, key_name: &str, policy: P) -> Result<Self> {
        let kem = Self::load_kem(keys, key_name, false)?;
        Self::finish(DurableAuthority::open(store)?, kem, policy)
    }
    /// Add sealed RPCs to an existing active member-held owner log. This explicit adoption
    /// may create its first encryption key; ordinary `open` never regenerates a missing key.
    pub fn adopt_existing(
        store: S,
        keys: &mut impl KeyStore,
        key_name: &str,
        policy: P,
    ) -> Result<Self> {
        let authority = DurableAuthority::open(store)?;
        let kem = Self::load_kem(keys, key_name, true)?;
        Self::finish(authority, kem, policy)
    }
    /// Trusted local policy access for an application's owner approval UI.
    pub fn approval_policy_mut(&mut self) -> &mut P {
        self.service.approval_policy_mut()
    }
    /// Falcon trust anchor to pin independently in new groups.
    pub fn public_key(&self) -> &[u8] {
        self.service.authority.public_key()
    }
    /// Public contact to distribute through initial setup or arbitrary relays.
    pub fn contact(&self) -> GovernanceContact {
        self.contact.clone()
    }
    /// Process one sealed request; approval and member authorization happen on this endpoint.
    /// Responses use fresh salts, including when an adversary replays a request after head changes.
    pub fn handle(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        self.handle_with(request, |_| None)
    }
    /// Dispatch an application-private protocol inside the existing sealed owner channel.
    /// Return `None` for ordinary governance requests. An application's distinct framing
    /// must be checked before returning `Some`; malformed recognized requests must fail
    /// closed rather than falling through. The channel authenticates the owner, not the
    /// caller: the handler must independently authorize callers and consume replay proofs.
    /// Keep handlers, their state and plaintext on the trusted owner device. No new owner
    /// signing capability or local approval command is exposed through this hook.
    pub fn handle_with(
        &mut self,
        request: &[u8],
        application: impl FnOnce(&[u8]) -> Option<Result<Vec<u8>>>,
    ) -> Result<Vec<u8>> {
        let envelope = Envelope::decode(crate::codec::rpc_decode(request)?)?;
        if envelope.magic != *b"CoppGv01"
            || envelope.route != self.contact.route
            || envelope.kem.len() != 930
        {
            return Err(Error::Unauthorized);
        }
        let key = crypto::decapsulate(&self.kem.private, &envelope.kem)?;
        let plain = crypto::open_derived(
            &key,
            b"owner request/1",
            &envelope.context(),
            &envelope.cipher,
        )?;
        let result = match application(&plain.0) {
            Some(result) => result,
            None => self.service.handle(&plain.0),
        };
        let outcome = match result {
            Ok(bytes) if bytes.len() <= MAX_WIRE - 2048 => Outcome { status: 0, bytes },
            _ => Outcome {
                status: 1,
                bytes: Vec::new(),
            },
        };
        let salt = crypto::random();
        let cipher = crypto::seal_derived(
            &key,
            b"owner response/1",
            &response_context(&envelope, &salt),
            &Zeroizing::new(outcome.encode()),
        )?;
        crate::codec::rpc_encode(&Response { salt, cipher }.encode())
    }
    /// Recover the owner database at shutdown. The independent key store remains external.
    pub fn into_store(self) -> S {
        self.service.into_parts().0.into_store()
    }
}
impl<S: Store, P: ApprovalPolicy> AuthorityTransport for OwnerGovernance<S, P> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        self.handle(request)
    }
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(bytes: &[u8]) {
    let _ = Envelope::decode(bytes);
    let _ = Response::decode(bytes);
    let _ = Outcome::decode(bytes);
    let _ = GovernanceContact::decode(bytes);
}

impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    /// Generate successor keys on the future owner's device. Keep the same namespace until activation.
    pub fn prepare_successor(keys: &mut impl KeyStore, name: &str) -> Result<OwnerCandidate> {
        OwnerCandidate::prepare(keys, name)
    }
    /// Authorize and encrypt a transfer, permanently retiring the current signing log BEFORE
    /// returning it. Requires current-member endorsements for every owned group and policy approval.
    pub fn handoff(
        &mut self,
        candidate: &OwnerCandidate,
        endorsements: &[OwnerEndorsement],
    ) -> Result<OwnerHandoff> {
        let result = self.service.handoff(candidate, endorsements);
        if result.is_ok()
            || crate::authority::rotation::is_retired(&self.service.authority.store).is_ok()
        {
            self.kem.private = Secret(Vec::new());
        }
        result
    }
    /// Delete the preceding owner's sealed-RPC key only after durable retirement is verified.
    /// Retry on cleanup failure; the retired signing log can never become active again.
    pub fn retire_governance_key(
        &mut self,
        keys: &mut impl KeyStore,
        key_name: &str,
    ) -> Result<()> {
        crate::authority::rotation::is_retired(&self.service.authority.store)?;
        self.kem.private = Secret(Vec::new());
        if let Some(value) = keys.read(key_name)? {
            let pair = OwnerKem::decode(&value.secret)?;
            if pair.public != self.contact.kem {
                return Err(Error::Unauthorized);
            }
            let version = value.version;
            drop(pair);
            drop(value);
            if !keys.delete(key_name, version)? {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
    /// Activate a retired owner's transfer using keys generated only on this successor device.
    /// A keystore claim binds retries to one destination store; signatures/history are preserved.
    pub fn accept_handoff(
        store: S,
        keys: &mut impl KeyStore,
        name: &str,
        packet: &OwnerHandoff,
        pinned: &[u8],
        policy: P,
    ) -> Result<Self> {
        let authority = DurableAuthority::accept_handoff(store, keys, name, packet, pinned)?;
        let kem = Self::load_kem(keys, &format!("{name}/kem"), false)?;
        Self::finish(authority, kem, policy)
    }
    /// Reopen an activated successor under the same candidate namespace.
    pub fn open_successor(
        store: S,
        keys: &mut impl KeyStore,
        name: &str,
        policy: P,
    ) -> Result<Self> {
        let authority = DurableAuthority::open(store)?;
        crate::authority::rotation::cleanup_candidate(keys, name, authority.public_key())?;
        let kem = Self::load_kem(keys, &format!("{name}/kem"), false)?;
        Self::finish(authority, kem, policy)
    }
}

impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    pub(crate) fn authorize_bootstrap(&mut self, request: &crate::BootstrapApproval) -> Result<()> {
        self.service.authorize_bootstrap(request)
    }
    pub(crate) fn sign_bootstrap(&self, group: Id, body: &[u8]) -> Result<Vec<u8>> {
        self.service.authority.sign_bootstrap(group, body)
    }
}

impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    /// Transfer a large signing log as bounded encrypted objects. Every object must be durable
    /// before its store callback succeeds. No preceding signing/RPC key is exported.
    pub fn handoff_paged(
        &mut self,
        candidate: &OwnerCandidate,
        endorsements: &[OwnerEndorsement],
        objects: &mut impl crate::ArchiveObjects,
    ) -> Result<PagedOwnerHandoff> {
        let result = self.service.handoff_paged(candidate, endorsements, objects);
        if result.is_ok()
            || crate::authority::rotation::is_retired(&self.service.authority.store).is_ok()
        {
            self.kem.private = Secret(Vec::new());
        }
        result
    }
    /// Activate a paged transfer, authenticating all pages before any exclusive candidate claim.
    /// Missing/corrupt pages leave the destination/candidate available for an exact retry.
    pub fn accept_paged_handoff(
        store: S,
        keys: &mut impl KeyStore,
        name: &str,
        root: &PagedOwnerHandoff,
        pinned: &[u8],
        objects: &mut impl crate::ArchiveObjects,
        policy: P,
    ) -> Result<Self> {
        let authority =
            DurableAuthority::accept_paged_handoff(store, keys, name, root, pinned, objects)?;
        let kem = Self::load_kem(keys, &format!("{name}/kem"), false)?;
        Self::finish(authority, kem, policy)
    }
}
