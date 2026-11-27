//! Independent archive records and recipient-bound grants; no live roots are exported.
use crate::{
    codec::{wire_struct, Wire},
    crypto::{self, Secret},
    model::{Checkpoint, Content, Header, Policy},
    Error, Id, Result,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
/// Inclusive authenticated era range for an optional history grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryRange {
    /// First era sequence authorized for archive access.
    pub first_era: u64,
    /// Last era sequence authorized for archive access.
    pub last_era: u64,
}
wire_struct!(HistoryRange {
    first_era,
    last_era
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ArchiveCapability {
    pub segment: Id,
    pub source: Checkpoint,
    pub certificate: Vec<u8>,
    pub key: Secret,
    pub retention: u8,
}
impl Wire for ArchiveCapability {
    fn put(&self, w: &mut Vec<u8>) {
        if self.retention == 1 {
            b"CoppAC02".put(w);
        }
        self.segment.put(w);
        self.source.put(w);
        self.certificate.put(w);
        self.key.put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let retention = if r.starts_with(b"CoppAC02") {
            let _ = <[u8; 8]>::get(r)?;
            1
        } else {
            0
        };
        Ok(Self {
            segment: Wire::get(r)?,
            source: Wire::get(r)?,
            certificate: Wire::get(r)?,
            key: Wire::get(r)?,
            retention,
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ArchiveCapabilityV1 {
    pub segment: Id,
    pub source: Checkpoint,
    pub certificate: Vec<u8>,
    pub key: Secret,
}
impl ArchiveCapabilityV1 {
    pub(crate) fn upgrade(self) -> ArchiveCapability {
        ArchiveCapability {
            segment: self.segment,
            source: self.source,
            certificate: self.certificate,
            key: self.key,
            retention: 0,
        }
    }
}
impl From<&ArchiveCapability> for ArchiveCapabilityV1 {
    fn from(c: &ArchiveCapability) -> Self {
        Self {
            segment: c.segment,
            source: c.source.clone(),
            certificate: c.certificate.clone(),
            key: c.key.clone(),
        }
    }
}
pub(crate) fn archive_cohort(group: Id, era: Id) -> Id {
    crypto::hash(b"archive era retention/2", &[&group, &era])
}
pub(crate) fn archive_legacy(group: Id) -> Id {
    crypto::hash(b"archive retention", &[&group])
}
pub(crate) fn page_cohort(group: Id, admission: Id) -> Id {
    crypto::hash(b"archive page cohort/2", &[&group, &admission])
}
impl ArchiveCapability {
    pub(crate) fn retention_root(&self) -> Id {
        if self.retention == 1 {
            archive_cohort(self.source.group, self.source.id())
        } else {
            archive_legacy(self.source.group)
        }
    }
}
#[derive(Clone)]
pub(crate) struct ArchivePlain {
    pub author: crate::directory::CredentialProof,
    pub source: Checkpoint,
    pub certificate: Vec<u8>,
    pub frame: crate::model::Record,
    pub header: Header,
    pub content: Content,
}
wire_struct!(ArchivePlain {
    author,
    source,
    certificate,
    frame,
    header,
    content
});

/// Kind 8 records using the second record format preserve enough material to
/// reproduce the exact original live record. Only the single body key and
/// already-encrypted sender envelope are retained with this message.
pub(crate) struct LinkedArchive {
    pub archive: ArchivePlain,
    pub sender_envelope: Vec<u8>,
    pub body_key: Secret,
    pub signature: Vec<u8>,
}
wire_struct!(LinkedArchive {
    archive,
    sender_envelope,
    body_key,
    signature
});
#[derive(Clone)]
pub(crate) struct Grant {
    pub issuer_proof: crate::directory::CredentialProof,
    pub recipient_proof: crate::directory::CredentialProof,
    pub admission: Checkpoint,
    pub certificate: Vec<u8>,
    pub issuer: Id,
    pub recipient: Id,
    pub enrollment: Id,
    pub range: HistoryRange,
    pub capabilities: Vec<ArchiveCapability>,
    pub nonce: Id,
    pub signature: Vec<u8>,
}
wire_struct!(Grant {
    issuer_proof,
    recipient_proof,
    admission,
    certificate,
    issuer,
    recipient,
    enrollment,
    range,
    capabilities,
    nonce,
    signature
});
impl Grant {
    pub fn body(&self) -> Zeroizing<Vec<u8>> {
        let mut c = self.clone();
        c.signature.clear();
        Zeroizing::new(c.encode())
    }
    pub fn id(&self) -> Id {
        crypto::hash(b"history grant", &[&self.body()])
    }
}
#[derive(Clone)]
pub(crate) struct GrantEnvelope {
    pub recipient: Id,
    pub enrollment: Id,
    pub kem: Vec<u8>,
    pub cipher: Vec<u8>,
}
wire_struct!(GrantEnvelope {
    recipient,
    enrollment,
    kem,
    cipher
});
pub(crate) fn permitted(policy: &Policy, admission: u64, source: u64) -> bool {
    source <= admission
        && match policy {
            Policy::None => false,
            Policy::Window { eras } => *eras > 0 && source >= admission.saturating_sub(*eras),
            Policy::AllRetained => true,
        }
}
pub(crate) fn range_valid(policy: &Policy, admission: u64, range: HistoryRange) -> Result<()> {
    if range.first_era > range.last_era
        || !permitted(policy, admission, range.first_era)
        || !permitted(policy, admission, range.last_era)
    {
        Err(Error::Unauthorized)
    } else {
        Ok(())
    }
}
#[derive(Clone)]
pub(crate) struct ArchivePointer {
    pub segment: Id,
    pub key: Secret,
}
wire_struct!(ArchivePointer { segment, key });
