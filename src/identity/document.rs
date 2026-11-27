//! Transferable application data authored by one root-authorized device.
use super::{hex_id, transcript, verify, AccountStatement, VERSION};
use crate::{account::DeviceAccount, Error, Id, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The application supplies the intended group, field scope, positive revision
/// and digest of its canonical value. A signature conveys no group membership.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDocument {
    /// Independently selected Coppice group.
    #[serde(with = "hex_id")]
    pub group: Id,
    /// Domain-separated identifier for the application document type.
    #[serde(with = "hex_id")]
    pub scope: Id,
    /// Positive application revision.
    pub revision: u64,
    /// Digest of the canonical application value.
    #[serde(with = "hex_id")]
    pub digest: Id,
}

impl DeviceDocument {
    fn transcript(&self, statement: &AccountStatement, device: &Id) -> Result<Zeroizing<Vec<u8>>> {
        if [self.group, self.scope, self.digest].contains(&[0; 32]) || self.revision == 0 {
            return Err(Error::Malformed);
        }
        Ok(transcript(&[
            b"Coppice application device document",
            &VERSION.to_be_bytes(),
            statement.application.as_bytes(),
            &statement.deployment,
            &statement.account_id(),
            &statement.digest()?,
            device,
            &self.group,
            &self.scope,
            &self.revision.to_be_bytes(),
            &self.digest,
        ]))
    }

    /// Verify an immutable document against its original root-authorized
    /// statement. The caller checks the expected account and the audience.
    pub fn verify(
        &self,
        statement: &AccountStatement,
        application: &str,
        deployment: &Id,
        device: &Id,
        signature: &[u8],
    ) -> Result<()> {
        statement.verify(application, deployment)?;
        let author = statement.device(device).ok_or(Error::Unauthorized)?;
        verify(
            &author.public_key,
            &self.transcript(statement, device)?,
            signature,
        )
    }
}

impl DeviceAccount {
    /// Only the locally pinned authorization can issue new documents. Callers
    /// store and forward the resulting signature with that exact public statement.
    pub fn sign_document(
        &self,
        statement: &AccountStatement,
        document: &DeviceDocument,
    ) -> Result<Vec<u8>> {
        let active = self.active_device(statement)?;
        active
            .0
            .sign(&document.transcript(statement, &active.authorization().id())?)
    }
}
