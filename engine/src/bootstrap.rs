//! Recipient-bound encrypted initial setup. Identity verification stays at the application boundary.
use crate::{
    codec::{args, wire_struct, Wire},
    crypto::{self, Secret},
    ApprovalPolicy, Error, GovernanceContact, GroupConfig, Id, KeyStore, OwnerGovernance, Result,
    Store,
};
use zeroize::Zeroizing;
/// Public ephemeral setup request. Authenticate its identity out of band before approval.
#[derive(Clone)]
pub struct BootstrapRequest {
    nonce: Id,
    public: Vec<u8>,
}
wire_struct!(BootstrapRequest { nonce, public });
impl BootstrapRequest {
    /// Create/reopen a recipient's independent setup key under a stable keystore name.
    pub fn prepare(keys: &mut impl KeyStore, name: &str) -> Result<Self> {
        let key = match keys.read(name)? {
            Some(v) => RecipientKey::decode(&v.secret)?,
            None => {
                let (public, private) = crypto::kem_keypair();
                let k = RecipientKey {
                    nonce: crypto::random(),
                    public,
                    private,
                };
                if !keys.compare_exchange(name, None, &Zeroizing::new(k.encode()))? {
                    return Err(Error::Conflict);
                }
                k
            }
        };
        key.validate()?;
        Ok(Self {
            nonce: key.nonce,
            public: key.public,
        })
    }
    /// Public request bytes; they contain no group secret or account identifier.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded request for independent application identity verification.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let r = Self::decode(b)?;
        if r.public.len() != 930 {
            return Err(Error::Malformed);
        }
        Ok(r)
    }
    /// Construct the exact high-level intent for an independent owner approval decision.
    pub fn approval(&self, group: Id, expires: u64) -> BootstrapApproval {
        BootstrapApproval {
            group,
            recipient: self.id(),
            expires,
        }
    }
    /// Exact request identity to bind an independent recipient approval.
    pub fn id(&self) -> Id {
        crypto::hash(b"bootstrap recipient/1", &[&self.encode()])
    }
}
struct RecipientKey {
    nonce: Id,
    public: Vec<u8>,
    private: Secret,
}
wire_struct!(RecipientKey {
    nonce,
    public,
    private
});
impl RecipientKey {
    fn validate(&self) -> Result<()> {
        if self.public.len() != 930 || self.private.0.len() != 1234 {
            return Err(Error::Malformed);
        }
        let (c, k) = crypto::encapsulate(&self.public)?;
        if crypto::decapsulate(&self.private, &c)?.0 != k.0 {
            return Err(Error::Crypto);
        }
        Ok(())
    }
}
/// Owner approval intent for one recipient, group and absolute application-clock expiry.
#[derive(Clone)]
pub struct BootstrapApproval {
    group: Id,
    recipient: Id,
    expires: u64,
}
wire_struct!(BootstrapApproval {
    group,
    recipient,
    expires
});
impl BootstrapApproval {
    /// Opaque group identifier.
    pub fn group(&self) -> Id {
        self.group
    }
    /// Independently authenticated recipient request commitment.
    pub fn recipient(&self) -> Id {
        self.recipient
    }
    /// Exclusive expiry in the application's trusted clock units.
    pub fn expires(&self) -> u64 {
        self.expires
    }
    pub(crate) fn commitment(&self) -> Id {
        crypto::hash(
            b"bootstrap approval/1",
            &[&self.group, &self.recipient, &self.expires.to_be_bytes()],
        )
    }
}
struct Setup {
    group: Id,
    recipient: Id,
    expires: u64,
    config: Secret,
    contact: Vec<u8>,
    signature: Vec<u8>,
}
wire_struct!(Setup {
    group,
    recipient,
    expires,
    config,
    contact,
    signature
});
impl Setup {
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        self.group.put(&mut b);
        self.recipient.put(&mut b);
        self.expires.put(&mut b);
        self.config.put(&mut b);
        self.contact.put(&mut b);
        b
    }
}
/// Ready encrypted setup capsule. Relays may carry it; they cannot decrypt or substitute setup.
#[derive(Clone)]
pub struct BootstrapInvite {
    recipient: Id,
    kem: Vec<u8>,
    cipher: Vec<u8>,
}
wire_struct!(BootstrapInvite {
    recipient,
    kem,
    cipher
});
impl BootstrapInvite {
    fn context(&self) -> Vec<u8> {
        args(&[b"Coppice bootstrap/1", &self.recipient, &self.kem])
    }
    /// Ready-to-send opaque bytes for the intended recipient.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded received capsule. Authenticity is checked only by accept.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        Self::decode(b)
    }
    /// The public receiving-key commitment used to route this capsule to a local
    /// bootstrap. Only `accept` authenticates the owner and the enclosed setup.
    pub fn recipient_id(&self) -> Id {
        self.recipient
    }
    /// Verify against an independently pinned owner anchor and the expected group. This
    /// imports bootstrap capabilities only; it grants no membership or live/history keys.
    pub fn accept(
        &self,
        keys: &impl KeyStore,
        name: &str,
        pinned: &[u8],
        expected_group: Id,
        now: u64,
    ) -> Result<(GroupConfig, GovernanceContact)> {
        let value = keys.read(name)?.ok_or(Error::State)?;
        let key = RecipientKey::decode(&value.secret)?;
        key.validate()?;
        let request = BootstrapRequest {
            nonce: key.nonce,
            public: key.public,
        };
        if self.recipient != request.id() {
            return Err(Error::Unauthorized);
        }
        let shared = crypto::decapsulate(&key.private, &self.kem)?;
        let plain =
            crypto::open_derived(&shared, b"initial setup/1", &self.context(), &self.cipher)?;
        let setup = Setup::decode(&plain.0)?;
        if setup.recipient != self.recipient
            || setup.group != expected_group
            || now >= setup.expires
        {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            pinned,
            &setup.group,
            b"initial group setup/1",
            &Zeroizing::new(setup.body()),
            &setup.signature,
        )?;
        let config = GroupConfig::from_secret_bytes(&setup.config.0)?;
        if config.group_id() != expected_group || config.delivery_config().authority_key != pinned {
            return Err(Error::Unauthorized);
        }
        let contact = GovernanceContact::from_public_bytes(&setup.contact, pinned)?;
        Ok((config, contact))
    }
}
impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    /// Explicitly authorize a recipient-bound encrypted bootstrap. The request identity must
    /// have been independently verified by the application's approval policy.
    pub fn issue_bootstrap(
        &mut self,
        config: &GroupConfig,
        request: &BootstrapRequest,
        expires: u64,
    ) -> Result<BootstrapInvite> {
        BootstrapRequest::from_bytes(&request.to_bytes())?;
        if config.delivery_config().authority_key != self.public_key() {
            return Err(Error::Unauthorized);
        }
        let intent = request.approval(config.group_id(), expires);
        self.authorize_bootstrap(&intent)?;
        let mut setup = Setup {
            group: config.group_id(),
            recipient: request.id(),
            expires,
            config: Secret(config.to_secret_bytes()?.to_vec()),
            contact: self.contact().to_public_bytes(),
            signature: Vec::new(),
        };
        setup.signature = self.sign_bootstrap(setup.group, &Zeroizing::new(setup.body()))?;
        let (kem, key) = crypto::encapsulate(&request.public)?;
        let mut invite = BootstrapInvite {
            recipient: request.id(),
            kem,
            cipher: Vec::new(),
        };
        invite.cipher = crypto::seal_derived(
            &key,
            b"initial setup/1",
            &invite.context(),
            &Zeroizing::new(setup.encode()),
        )?;
        if invite.encode().len() > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        Ok(invite)
    }
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(b: &[u8]) {
    let _ = BootstrapRequest::from_bytes(b);
    let _ = BootstrapInvite::from_bytes(b);
}
