//! Account attribution for an initial group owner. Never owner succession.
use super::{hash, transcript, verify, AccountStatement, DeviceIdentity, VERSION};
use crate::{Error, Id, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Public owner authority selected by an account device for an application scope.
/// Hosts must bind the intended audience and transport pins in `scope`, require
/// explicit acceptance, and preserve the accepted anchor independently of relays.
#[derive(Clone, Copy)]
pub struct OwnerAnchorContext<'a> {
    /// Group whose initial authority is being authenticated.
    pub group: Id,
    /// Exact Falcon owner public key; no owner secret or recovery seed.
    pub owner_public_key: &'a [u8],
    /// Nonempty canonical application context, at most 4096 bytes.
    pub scope: &'a [u8],
    /// Exclusive deadline for initial acceptance, in the host's clock units.
    pub expires: u64,
}
impl OwnerAnchorContext<'_> {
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
        Ok(())
    }
}

/// A device's assertion of an initial owner anchor. This does not demonstrate
/// possession of the owner secret or authorize membership, bootstrap or history.
/// It cannot replace an already accepted owner; loss remains unrecoverable.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerDeviceBinding {
    /// Signing root account.
    #[serde(with = "super::hex_id")]
    pub account: Id,
    /// Account revision observed at signing.
    pub revision: u64,
    /// Device which must remain authorized at initial acceptance.
    #[serde(with = "super::hex_id")]
    pub device: Id,
    /// Intended group.
    #[serde(with = "super::hex_id")]
    pub group: Id,
    /// Exact owner-key commitment.
    #[serde(with = "super::hex_id")]
    pub owner_hash: Id,
    /// Exact application-context commitment.
    #[serde(with = "super::hex_id")]
    pub scope_hash: Id,
    /// Exclusive initial-acceptance deadline.
    pub expires: u64,
    /// Device signature, with a purpose distinct from all other account proofs.
    #[serde(with = "super::hex_bytes")]
    pub signature: Vec<u8>,
}
impl OwnerDeviceBinding {
    fn signing_bytes(&self, statement: &AccountStatement) -> Zeroizing<Vec<u8>> {
        transcript(&[
            b"Coppice account initial owner",
            &VERSION.to_be_bytes(),
            statement.application.as_bytes(),
            &statement.deployment,
            &self.account,
            &self.revision.to_be_bytes(),
            &self.device,
            &self.group,
            &self.owner_hash,
            &self.scope_hash,
            &self.expires.to_be_bytes(),
        ])
    }
    /// Verify against an independently refreshed root and the selected context.
    /// The host must also reject conflicts with an already protected group anchor.
    pub fn verify(
        &self,
        statement: &AccountStatement,
        expected: &OwnerAnchorContext<'_>,
        now: u64,
    ) -> Result<()> {
        expected.validate()?;
        statement.verify(&statement.application, &statement.deployment)?;
        if self.account != statement.account_id()
            || self.revision == 0
            || self.revision > statement.revision
            || self.group != expected.group
            || self.owner_hash != hash(b"initial owner key", &[expected.owner_public_key])
            || self.scope_hash != hash(b"initial owner scope", &[expected.scope])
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
    /// Attribute a chosen initial group owner to this currently authorized device.
    /// The host authenticates the selected context and bounds the deadline first.
    pub fn bind_owner(
        &self,
        statement: &AccountStatement,
        context: &OwnerAnchorContext<'_>,
    ) -> Result<OwnerDeviceBinding> {
        context.validate()?;
        statement.verify(&statement.application, &statement.deployment)?;
        let device = self.authorization().id();
        if statement.device(&device).is_none() {
            return Err(Error::Unauthorized);
        }
        let mut binding = OwnerDeviceBinding {
            account: statement.account_id(),
            revision: statement.revision,
            device,
            group: context.group,
            owner_hash: hash(b"initial owner key", &[context.owner_public_key]),
            scope_hash: hash(b"initial owner scope", &[context.scope]),
            expires: context.expires,
            signature: Vec::new(),
        };
        binding.signature = self.0.sign(&binding.signing_bytes(statement))?;
        Ok(binding)
    }
}
