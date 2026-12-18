//! Device-local account credentials and monotonic authorization pins.
//!
//! Hosts persist `protected_bytes` using a KeyStore CAS before exposing a changed
//! session. This record is never a sync/backup format and contains no group state.
use crate::identity::{
    recovery::RecoveryDirectory, AccountIdentity, AccountStatement, AuthorizedDevice,
    BootstrapContext, BootstrapDeviceBinding, DeviceIdentity, GroupDeviceBinding, RequestProof,
};
use crate::{Error, Id, JoinRequest, Result};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CoppAc01";
const SIZE: usize = 8 + 32 + 32 + 8 + 32 + 2178;

/// Fresh device credentials and a pinned account statement. No Debug/Clone/serde.
pub struct DeviceAccount {
    application: String,
    deployment: Id,
    account: Id,
    revision: u64,
    digest: Id,
    device: DeviceIdentity,
}
impl DeviceAccount {
    /// Explicit new-device enrollment. Restoring a seed calls this with fresh entropy;
    /// reopening an existing installation must call `from_protected_bytes` instead.
    pub fn create(root: &AccountIdentity, deployment: Id) -> Result<Self> {
        Self::create_for_account(root.application(), deployment, root.account_id())
    }
    /// Seed-free secondary-device creation bound to an existing account identifier.
    /// The generated device remains unpinned (revision 0) and fails closed on every signing
    /// operation until it observes a root-signed `AccountStatement` authorizing its public key.
    pub fn create_for_account(application: &str, deployment: Id, account: Id) -> Result<Self> {
        crate::identity::validate_domain(application)?;
        if deployment == [0; 32] || account == [0; 32] {
            return Err(Error::Malformed);
        }
        Ok(Self {
            application: application.into(),
            deployment,
            account,
            revision: 0,
            digest: [0; 32],
            device: DeviceIdentity::generate()?,
        })
    }
    /// Reopen only from independent, rollback-resistant device storage.
    pub fn from_protected_bytes(
        application: &str,
        deployment: Id,
        account: Id,
        bytes: &[u8],
    ) -> Result<Self> {
        if bytes.len() != SIZE
            || &bytes[..8] != MAGIC
            || bytes[8..40] != deployment
            || bytes[40..72] != account
            || deployment == [0; 32]
            || account == [0; 32]
        {
            return Err(Error::Unauthorized);
        }
        let revision = u64::from_be_bytes(bytes[72..80].try_into().map_err(|_| Error::Malformed)?);
        let digest = bytes[80..112].try_into().map_err(|_| Error::Malformed)?;
        if (revision == 0) != (digest == [0; 32]) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            application: application.into(),
            deployment,
            account,
            revision,
            digest,
            device: DeviceIdentity::from_protected_bytes(&bytes[112..])?,
        })
    }
    /// Compact protected record, small enough for the bounded mobile KeyStore.
    pub fn protected_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SIZE));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.deployment);
        out.extend_from_slice(&self.account);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.device.protected_bytes());
        out
    }
    /// Public account identifier.
    pub fn account_id(&self) -> Id {
        self.account
    }
    /// Most recently committed authorization revision; zero means first enrollment.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Pinned digest, independent of signature randomness.
    pub fn digest(&self) -> Id {
        self.digest
    }
    /// Public device authorization.
    pub fn authorization(&self) -> AuthorizedDevice {
        self.device.authorization()
    }
    /// Verify and advance exactly one revision (or accept an identical retry).
    /// A fresh seed-owned device may first pin the currently published signed root.
    /// Persist the result before using it; never replace a missing protected record
    /// with a cached record or copy one from another device.
    pub fn observe(&mut self, statement: &AccountStatement) -> Result<()> {
        statement.verify(&self.application, &self.deployment)?;
        if statement.account_id() != self.account {
            return Err(Error::Unauthorized);
        }
        let digest = statement.digest()?;
        if self.revision != 0 {
            if statement.revision == self.revision {
                return if digest == self.digest {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                };
            }
            if Some(statement.revision) != self.revision.checked_add(1)
                || statement.previous != self.digest
            {
                return Err(Error::Conflict);
            }
        }
        self.revision = statement.revision;
        self.digest = digest;
        Ok(())
    }
    /// Prepare the next root-authorized device list. This does not advance the pin;
    /// after publication, verify and persist the accepted statement with `observe`.
    pub fn enrollment(
        &self,
        root: &AccountIdentity,
        previous: Option<&AccountStatement>,
    ) -> Result<AccountStatement> {
        if root.account_id() != self.account || root.application() != self.application {
            return Err(Error::Unauthorized);
        }
        let mut devices = if let Some(prior) = previous {
            self.require_pinned(prior)?;
            prior.devices.clone()
        } else {
            if self.revision != 0 {
                return Err(Error::Conflict);
            }
            Vec::new()
        };
        let own = self.authorization();
        if devices.iter().any(|d| d == &own) {
            return Err(Error::Conflict);
        }
        devices.push(own);
        self.authorize_devices(root, previous, devices)
    }
    /// Explicit root-authorized replacement of the complete device list. The
    /// previous statement must be exactly pinned, including when revoking this
    /// device. Preparing a statement never advances the pin before publication.
    pub fn authorize_devices(
        &self,
        root: &AccountIdentity,
        previous: Option<&AccountStatement>,
        devices: Vec<AuthorizedDevice>,
    ) -> Result<AccountStatement> {
        if root.account_id() != self.account || root.application() != self.application {
            return Err(Error::Unauthorized);
        }
        match previous {
            Some(prior) => self.require_pinned(prior)?,
            None if self.revision != 0 => return Err(Error::Conflict),
            None => {}
        }
        root.statement(self.deployment, previous, devices)
    }
    fn require_pinned(&self, statement: &AccountStatement) -> Result<()> {
        statement.verify(&self.application, &self.deployment)?;
        if statement.account_id() != self.account
            || statement.revision != self.revision
            || statement.digest()? != self.digest
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(crate) fn active_device(&self, statement: &AccountStatement) -> Result<&DeviceIdentity> {
        self.require_pinned(statement)?;
        if statement.device(&self.authorization().id()).is_none() {
            return Err(Error::Unauthorized);
        }
        Ok(&self.device)
    }
    /// Open the seed-derived discovery directory for the current protected device.
    /// The current authorization and recovered account must both match this installation.
    pub fn recovery_directory(
        &self,
        statement: &AccountStatement,
        seed: &[u8; 64],
    ) -> Result<RecoveryDirectory> {
        self.active_device(statement)?;
        let directory = RecoveryDirectory::from_seed(&self.application, self.deployment, seed)?;
        if directory.account() != self.account {
            return Err(Error::Unauthorized);
        }
        Ok(directory)
    }
    /// Sign only with the exact independently pinned statement. Revoked devices fail.
    pub fn request(
        &self,
        statement: &AccountStatement,
        method: &str,
        target: &str,
        body: &[u8],
        now: u64,
    ) -> Result<RequestProof> {
        self.require_pinned(statement)?;
        self.device.request(statement, method, target, body, now)
    }
    /// Bind an exact parsed group offer using the current protected account pin.
    /// A revoked account device cannot create new bindings. Authenticate the
    /// intended group and offer independently before requesting this signature.
    pub fn bind_group(
        &self,
        statement: &AccountStatement,
        group: Id,
        offer: &JoinRequest,
    ) -> Result<GroupDeviceBinding> {
        if group == [0; 32] {
            return Err(Error::Malformed);
        }
        self.require_pinned(statement)?;
        self.device.bind_group(
            statement,
            group,
            offer.device_id(),
            &offer.to_private_bytes(),
        )
    }
    /// Attribute a bootstrap recipient using the current protected account pin.
    /// This does not authorize group admission or recover an owner/endpoint.
    pub fn bind_bootstrap(
        &self,
        statement: &AccountStatement,
        context: &BootstrapContext<'_>,
    ) -> Result<BootstrapDeviceBinding> {
        self.require_pinned(statement)?;
        self.device.bind_bootstrap(statement, context)
    }
    /// Attribute an initial owner using this device's current protected root pin.
    /// Hosts must pin accepted anchors; this is not authority to replace an owner.
    pub fn bind_owner(
        &self,
        statement: &AccountStatement,
        context: &crate::identity::OwnerAnchorContext<'_>,
    ) -> Result<crate::identity::OwnerDeviceBinding> {
        self.require_pinned(statement)?;
        self.device.bind_owner(statement, context)
    }
}
