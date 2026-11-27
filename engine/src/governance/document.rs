//! A member-held owner can authenticate a versioned application document.
use super::*;

pub(crate) const GROUP_DOCUMENT_DOMAIN: &[u8] = b"owner application document/1";

/// Public commitment to a full application document. Applications independently
/// pin the group, authority, and document scope before accepting its contents.
pub struct GroupDocument {
    /// Coppice group governed by this owner.
    pub group: Id,
    /// Application-defined, deployment-bound document type.
    pub scope: Id,
    /// Positive revision, maintained by the application's protected journal.
    pub revision: u64,
    /// Application-defined digest of the canonical document.
    pub digest: Id,
}

impl GroupDocument {
    fn body(&self) -> Result<Vec<u8>> {
        if [self.group, self.scope, self.digest].contains(&[0; 32]) || self.revision == 0 {
            return Err(Error::Malformed);
        }
        Ok(args(&[
            &self.scope,
            &self.revision.to_be_bytes(),
            &self.digest,
        ]))
    }

    /// Authenticate the commitment with the independently pinned owner anchor.
    pub fn verify(&self, owner: &[u8], signature: &[u8]) -> Result<()> {
        crypto::verify(
            owner,
            &self.group,
            GROUP_DOCUMENT_DOMAIN,
            &self.body()?,
            signature,
        )
    }
}

impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    /// Certify an application document locally using the original protected owner.
    pub fn sign_group_document(
        &self,
        config: &crate::GroupConfig,
        document: &GroupDocument,
    ) -> Result<Vec<u8>> {
        if document.group != config.group_id()
            || config.delivery_config().authority_key != self.public_key()
        {
            return Err(Error::Unauthorized);
        }
        self.service
            .authority
            .sign_group_document(document.group, &document.body()?)
    }
}
