//! Short-lived forwarding credentials issued by a member-held owner.
use super::*;
use crate::GroupConfig;

/// Public identifiers agreed by the hosting application and its relay.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OwnerHostScope {
    /// Application deployment.
    pub deployment: Id,
    /// Pinned delivery server.
    pub server: Id,
    /// Registered account.
    pub account: Id,
    /// Registered installation.
    pub device: Id,
}
wire_struct!(OwnerHostScope {
    deployment,
    server,
    account,
    device
});

/// Public, owner-signed claim. Its bearer secret is sent only to the delivery relay.
#[derive(Clone)]
pub struct OwnerHostLease {
    scope: OwnerHostScope,
    group: Id,
    route: Id,
    kem: Vec<u8>,
    digest: Id,
    expires: u64,
    signature: Vec<u8>,
}
wire_struct!(OwnerHostLease {
    scope,
    group,
    route,
    kem,
    digest,
    expires,
    signature
});

impl OwnerHostLease {
    /// Maximum credential lifetime in seconds.
    pub const LIFETIME: u64 = 120;

    fn body(&self) -> Vec<u8> {
        args(&[
            &self.scope.encode(),
            &self.group,
            &self.route,
            &self.digest,
            &self.expires.to_be_bytes(),
        ])
    }

    /// Digest used as a relay lookup key. The public registration cannot poll the owner route.
    pub fn token_digest(token: &Id) -> Id {
        crypto::hash(b"owner relay bearer/1", &[token])
    }

    /// Public registration bytes for the authenticated application service.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }

    /// Check the registered group anchor, exact host scope and expiration before routing.
    pub fn verify(
        bytes: &[u8],
        pinned: &[u8],
        scope: OwnerHostScope,
        group: Id,
        now: u64,
    ) -> Result<Self> {
        if bytes.len() > 2048 {
            return Err(Error::Limit);
        }
        let lease = Self::decode(bytes)?;
        let signing = crate::authority::rotation::active_key(pinned)?;
        if lease.kem.len() != 930
            || lease.route != crypto::hash(b"owner route/1", &[&signing, &lease.kem])
            || lease.scope != scope
            || lease.group != group
            || lease.expires <= now
            || lease.expires > now.saturating_add(Self::LIFETIME)
        {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            pinned,
            &group,
            b"owner relay lease/1",
            &lease.body(),
            &lease.signature,
        )?;
        Ok(lease)
    }

    /// Opaque owner route, token digest and expiration.
    pub fn routing(&self) -> (Id, Id, u64) {
        (self.route, self.digest, self.expires)
    }
}

impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    /// Authorize an outbound host for this owner. Returns a public registration and a private bearer.
    pub fn issue_host_lease(
        &self,
        config: &GroupConfig,
        scope: OwnerHostScope,
        now: u64,
    ) -> Result<(OwnerHostLease, Zeroizing<Id>)> {
        if config.delivery_config().authority_key != self.public_key() {
            return Err(Error::Unauthorized);
        }
        let token = Zeroizing::new(crypto::random());
        let mut lease = OwnerHostLease {
            scope,
            group: config.group_id(),
            route: self.contact.route(),
            kem: self.contact.kem.clone(),
            digest: OwnerHostLease::token_digest(&token),
            expires: now
                .checked_add(OwnerHostLease::LIFETIME)
                .ok_or(Error::Limit)?,
            signature: Vec::new(),
        };
        lease.signature = self
            .service
            .authority
            .sign_host_lease(lease.group, &lease.body())?;
        Ok((lease, token))
    }
}
