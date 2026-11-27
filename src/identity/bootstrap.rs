//! Account attribution for an exact recipient-bound bootstrap, not admission.
use super::{hash, transcript, verify, AccountStatement, DeviceIdentity, VERSION};
use crate::{BootstrapRequest, Error, Id, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Independently selected group/owner and application scope for a recipient key.
/// `scope` must canonically bind the host's intended audience and transport pins.
/// It is opaque to Coppice; it is not permission to join or receive history.
#[derive(Clone, Copy)]
pub struct BootstrapContext<'a> {
    /// Independently authenticated group identifier.
    pub group: Id,
    /// Independently pinned owner authority key.
    pub owner_public_key: &'a [u8],
    /// Exact public recipient request, retained by its protected bootstrap handle.
    pub request: &'a BootstrapRequest,
    /// Nonempty application-defined context, at most 4096 bytes.
    pub scope: &'a [u8],
    /// Exclusive absolute expiry, in the host's clock units.
    pub expires: u64,
}
impl BootstrapContext<'_> {
    fn validate(&self) -> Result<()> {
        if self.group == [0; 32]
            || self.owner_public_key.len() != 897
            || self.owner_public_key[0] != 9
            || self.scope.is_empty()
            || self.scope.len() > 4096
            || self.expires == 0
        {
            return Err(Error::Malformed);
        }
        BootstrapRequest::from_bytes(&self.request.to_bytes())?;
        Ok(())
    }
}

/// Device-signed identity evidence for one bootstrap recipient and exact context.
/// Retries are intentionally idempotent: this carries no HTTP nonce, membership
/// credential, sender state or owner authority. The owner still requires consent.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapDeviceBinding {
    /// Root account identity.
    #[serde(with = "super::hex_id")]
    pub account: Id,
    /// Account revision observed when signing.
    pub revision: u64,
    /// Signing application device, which must remain currently authorized.
    #[serde(with = "super::hex_id")]
    pub device: Id,
    /// Intended group.
    #[serde(with = "super::hex_id")]
    pub group: Id,
    /// Digest of the independently pinned owner key.
    #[serde(with = "super::hex_id")]
    pub owner_hash: Id,
    /// Engine commitment to the exact public recipient request.
    #[serde(with = "super::hex_id")]
    pub recipient: Id,
    /// Digest of the exact application scope.
    #[serde(with = "super::hex_id")]
    pub scope_hash: Id,
    /// Exclusive expiry; changing it requires a new signature and owner consent.
    pub expires: u64,
    /// Account-device signature over all context fields.
    #[serde(with = "super::hex_bytes")]
    pub signature: Vec<u8>,
}
impl BootstrapDeviceBinding {
    fn signing_bytes(&self, statement: &AccountStatement) -> Zeroizing<Vec<u8>> {
        transcript(&[
            b"Coppice account bootstrap device",
            &VERSION.to_be_bytes(),
            statement.application.as_bytes(),
            &statement.deployment,
            &self.account,
            &self.revision.to_be_bytes(),
            &self.device,
            &self.group,
            &self.owner_hash,
            &self.recipient,
            &self.scope_hash,
            &self.expires.to_be_bytes(),
        ])
    }
    /// Verify against independently refreshed account authorization and expected
    /// context. This proves recipient identity, never discovery freshness or consent.
    pub fn verify(
        &self,
        statement: &AccountStatement,
        expected: &BootstrapContext<'_>,
        now: u64,
    ) -> Result<()> {
        expected.validate()?;
        statement.verify(&statement.application, &statement.deployment)?;
        if self.account != statement.account_id()
            || self.revision == 0
            || self.revision > statement.revision
            || self.group != expected.group
            || self.owner_hash != hash(b"bootstrap owner", &[expected.owner_public_key])
            || self.recipient != expected.request.id()
            || self.scope_hash != hash(b"bootstrap scope", &[expected.scope])
            || self.expires != expected.expires
            || now >= self.expires
        {
            return Err(Error::Unauthorized);
        }
        let device = statement.device(&self.device).ok_or(Error::Unauthorized)?;
        verify(
            &device.public_key,
            &self.signing_bytes(statement),
            &self.signature,
        )
    }
}
impl DeviceIdentity {
    /// Attribute an exact bootstrap recipient to this currently authorized device.
    /// The host must authenticate the context and bound the selected expiry first.
    pub fn bind_bootstrap(
        &self,
        statement: &AccountStatement,
        context: &BootstrapContext<'_>,
    ) -> Result<BootstrapDeviceBinding> {
        context.validate()?;
        statement.verify(&statement.application, &statement.deployment)?;
        let device = self.authorization().id();
        if statement.device(&device).is_none() {
            return Err(Error::Unauthorized);
        }
        let mut binding = BootstrapDeviceBinding {
            account: statement.account_id(),
            revision: statement.revision,
            device,
            group: context.group,
            owner_hash: hash(b"bootstrap owner", &[context.owner_public_key]),
            recipient: context.request.id(),
            scope_hash: hash(b"bootstrap scope", &[context.scope]),
            expires: context.expires,
            signature: Vec::new(),
        };
        binding.signature = self.0.sign(&binding.signing_bytes(statement))?;
        Ok(binding)
    }
}
