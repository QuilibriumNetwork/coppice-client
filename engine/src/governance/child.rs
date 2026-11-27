//! A parent authority can identify an independently governed child group.
//! The signature is private application metadata and conveys no membership.
use super::*;

pub(crate) const CHILD_GROUP_DOMAIN: &[u8] = b"owner child group binding/1";

/// The child and its independently selected application context. The host
/// commits its deployment, channel identity and display metadata in `context`.
pub struct ChildGroupScope<'a> {
    /// Existing parent group identifier.
    pub parent: Id,
    /// Independently created child group identifier.
    pub child: Id,
    /// Child group's complete pinned authority key.
    pub child_authority: &'a [u8],
    /// Application-defined, domain-separated digest.
    pub context: Id,
}

impl ChildGroupScope<'_> {
    fn body(&self, parent_authority: &[u8]) -> Result<Vec<u8>> {
        if self.parent == [0; 32]
            || self.child == [0; 32]
            || self.parent == self.child
            || self.context == [0; 32]
        {
            return Err(Error::Malformed);
        }
        let parent_key = crate::authority::rotation::active_key(parent_authority)?;
        let child_key = crate::authority::rotation::active_key(self.child_authority)?;
        if child_key == parent_key {
            return Err(Error::Malformed);
        }
        Ok(args(&[&self.child, self.child_authority, &self.context]))
    }

    /// Verify with an independently pinned *parent* authority. The caller
    /// separately enforces admission, device authorization and current rosters.
    pub fn verify(&self, parent_authority: &[u8], signature: &[u8]) -> Result<()> {
        let body = self.body(parent_authority)?;
        crypto::verify(
            parent_authority,
            &self.parent,
            CHILD_GROUP_DOMAIN,
            &body,
            signature,
        )
    }
}

impl<S: Store, P: ApprovalPolicy> OwnerGovernance<S, P> {
    /// Certify a child locally using the parent owner's witnessed signing store.
    /// There is no remote governance request for creating this binding.
    pub fn bind_child_group(
        &self,
        config: &crate::GroupConfig,
        child: &ChildGroupScope<'_>,
    ) -> Result<Vec<u8>> {
        if child.parent != config.group_id()
            || config.delivery_config().authority_key != self.public_key()
        {
            return Err(Error::Unauthorized);
        }
        let body = child.body(self.public_key())?;
        self.service.authority.sign_child_group(child.parent, &body)
    }
}
