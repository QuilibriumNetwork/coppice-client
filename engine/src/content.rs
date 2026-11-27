//! Bounded attachment jobs. Use a separate independently witnessed Store from live ratchets.
use crate::{
    codec::{args, wire_struct, Wire},
    crypto::{self, Secret},
    model::Record,
    DeliveryConfig, Error, Fetch, FetchKind, Id, Outbound, Result, Snapshot, Store,
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Fixed plaintext attachment chunk size (the final chunk is padded to the same size).
pub const ATTACHMENT_CHUNK_BYTES: usize = 256 * 1024;
/// Initial per-object resource bound: 4,096 chunks, or one GiB.
pub const MAX_ATTACHMENT_BYTES: u64 = ATTACHMENT_CHUNK_BYTES as u64 * 4096;
const MAX_JOBS: usize = 16;
const MAX_STATE: usize = 8 * 1024 * 1024;

/// Opaque local attachment job identifier. Persist with application upload/download work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentJob(pub(crate) Id);
impl AttachmentJob {
    /// Stable identifier; this exports no content capability.
    pub fn id(&self) -> Id {
        self.0
    }
    /// Restore an identifier previously returned by this store.
    pub fn from_id(id: Id) -> Self {
        Self(id)
    }
}
/// Ready attachment reference embedded inside authenticated message content. Contains secret
/// capabilities; retain only with the message and never send it to an untrusted object server.
#[derive(Clone)]
pub struct Attachment {
    group: Id,
    object: Id,
    manifest: Id,
    key: Secret,
    length: u64,
    retention: Id,
}
wire_struct!(Attachment {
    group,
    object,
    manifest,
    key,
    length,
    retention
});
impl Attachment {
    /// Authenticated plaintext length, without downloading the attachment.
    pub fn length(&self) -> u64 {
        self.length
    }
    fn validate(&self) -> Result<()> {
        if self.key.0.len() != 32 || self.length > MAX_ATTACHMENT_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
/// Application message body with embedded attachment capabilities. Serialize only inside a
/// signed/encrypted Coppice message; imported history preserves exactly these same bytes.
pub struct MessageContent {
    body: Zeroizing<Vec<u8>>,
    attachments: Vec<Attachment>,
}
impl MessageContent {
    /// Construct content from completed attachment jobs; at most 32 attachments per message.
    pub fn new(body: &[u8], attachments: &[Attachment]) -> Result<Self> {
        if body.len() > 1024 * 1024 || attachments.len() > 32 {
            return Err(Error::Limit);
        }
        for a in attachments {
            a.validate()?;
        }
        Ok(Self {
            body: Zeroizing::new(body.to_vec()),
            attachments: attachments.to_vec(),
        })
    }
    /// Application-defined body bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    /// Attachment capabilities authenticated as part of this message's original content.
    pub fn attachments(&self) -> &[Attachment] {
        &self.attachments
    }
    /// Encode for Client::encrypt; prefer Driver::send_content to check the group as well.
    pub fn to_message_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(b"CoppMsg2".to_vec());
        self.body.put(&mut bytes);
        self.attachments.put(&mut bytes);
        bytes
    }
    /// Decode only already authenticated live/history application bytes. Raw legacy messages
    /// stay application-defined; this method does not guess their format.
    pub fn from_message_bytes(bytes: &[u8]) -> Result<Self> {
        #[derive(Clone)]
        struct Body {
            body: Vec<u8>,
            attachments: Vec<Attachment>,
        }
        wire_struct!(Body { body, attachments });
        let b = if bytes.get(..8) == Some(b"CoppMsg1") {
            struct LegacyBody {
                body: Vec<u8>,
                attachments: Vec<AttachmentV1>,
            }
            wire_struct!(LegacyBody { body, attachments });
            let legacy = LegacyBody::decode(&bytes[8..])?;
            Body {
                body: legacy.body,
                attachments: legacy
                    .attachments
                    .into_iter()
                    .map(AttachmentV1::upgrade)
                    .collect(),
            }
        } else if bytes.get(..8) == Some(b"CoppMsg2") {
            Body::decode(&bytes[8..])?
        } else {
            return Err(Error::Malformed);
        };
        let body = Zeroizing::new(b.body);
        Self::new(&body, &b.attachments)
    }
    pub(crate) fn retention(&self) -> Vec<Id> {
        let mut roots: Vec<_> = self.attachments.iter().map(|a| a.retention).collect();
        roots.sort();
        roots.dedup();
        roots
    }
    pub(crate) fn check_group(&self, group: Id) -> Result<()> {
        if self.attachments.iter().any(|a| a.group != group) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
#[derive(Clone)]
struct Manifest {
    magic: [u8; 8],
    object: Id,
    length: u64,
    chunk_size: u32,
    name: Vec<u8>,
    media: Vec<u8>,
    chunks: Vec<Id>,
    digest: Id,
}
wire_struct!(Manifest {
    magic,
    object,
    length,
    chunk_size,
    name,
    media,
    chunks,
    digest
});
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct Chunk {
    object: Id,
    index: u32,
    length: u64,
    bytes: Vec<u8>,
}
wire_struct!(Chunk {
    object,
    index,
    length,
    bytes
});
#[derive(Clone)]
struct Upload {
    object: Id,
    key: Secret,
    length: u64,
    name: Vec<u8>,
    media: Vec<u8>,
    chunks: Vec<Id>,
    pending: Option<Outbound>,
    pending_digest: Id,
    manifest: Option<Id>,
    digest: Id,
}
wire_struct!(Upload {
    object,
    key,
    length,
    name,
    media,
    chunks,
    pending,
    pending_digest,
    manifest,
    digest
});
#[derive(Clone)]
struct Download {
    attachment: Attachment,
    manifest: Option<Manifest>,
    next: u32,
    verified: Option<u32>,
    digest: Id,
    verified_digest: Id,
}
wire_struct!(Download {
    attachment,
    manifest,
    next,
    verified,
    digest,
    verified_digest
});
#[derive(Clone)]
struct Jobs {
    magic: [u8; 8],
    config: DeliveryConfig,
    uploads: BTreeMap<Id, Upload>,
    downloads: BTreeMap<Id, Download>,
    cohort: Id,
    upload_cohorts: BTreeMap<Id, Id>,
}
wire_struct!(Jobs {
    magic,
    config,
    uploads,
    downloads,
    cohort,
    upload_cohorts
});
impl Jobs {
    fn validate(&self) -> Result<()> {
        if self.magic != *b"CoppJob2"
            || crate::authority::rotation::valid_anchor(&self.config.authority_key).is_err()
            || self.upload_cohorts.keys().ne(self.uploads.keys())
            || self.uploads.len() + self.downloads.len() > MAX_JOBS
        {
            return Err(Error::Limit);
        }
        for u in self.uploads.values() {
            if u.length > MAX_ATTACHMENT_BYTES
                || u.chunks.len() > 4096
                || u.key.0.len() != 32
                || u.name.len() > 1024
                || u.media.len() > 256
            {
                return Err(Error::Limit);
            }
        }
        for d in self.downloads.values() {
            d.attachment.validate()?;
        }
        Ok(())
    }
    fn fetch(&self, id: Id) -> Fetch {
        Fetch {
            selector: id,
            authorization: self.config.control_capability,
            kind: FetchKind::Object,
        }
    }
    fn seal(&self, key: &Secret, object: Id, label: &[u8], plain: &[u8]) -> Result<Outbound> {
        let mut r = Record::new(self.config.group, 17, crypto::random(), crypto::random());
        r.magic = *b"CoppR4D2";
        r.first = crypto::seal_derived(key, label, &args(&[&object, &r.public()]), plain)?;
        let id = r.id();
        Ok(Outbound {
            id,
            selector: id,
            authorization: self.config.control_capability,
            mailbox: None,
            dependencies: Vec::new(),
            retention: Some(
                self.upload_cohorts
                    .get(&object)
                    .copied()
                    .ok_or(Error::State)?,
            ),
            bytes: r.encode(),
        })
    }
}
pub(crate) fn content_bucket(group: Id) -> Id {
    crypto::hash(b"content retention/1", &[&group])
}
fn chunks(length: u64) -> u32 {
    length.div_ceil(ATTACHMENT_CHUNK_BYTES as u64) as u32
}
fn initial_digest(length: u64) -> Id {
    crypto::hash(
        b"attachment plaintext start/1",
        &[
            &length.to_be_bytes(),
            &(ATTACHMENT_CHUNK_BYTES as u32).to_be_bytes(),
        ],
    )
}
fn next_digest(previous: Id, index: u32, bytes: &[u8]) -> Id {
    crypto::hash(
        b"attachment plaintext step/1",
        &[&previous, &index.to_be_bytes(), bytes],
    )
}
fn chunk_length(length: u64, index: u32) -> usize {
    length
        .saturating_sub(index as u64 * ATTACHMENT_CHUNK_BYTES as u64)
        .min(ATTACHMENT_CHUNK_BYTES as u64) as usize
}
fn open_record(
    bytes: &[u8],
    attachment: &Attachment,
    expected: Id,
    label: &[u8],
) -> Result<Secret> {
    if bytes.len() > ATTACHMENT_CHUNK_BYTES + 4096 {
        return Err(Error::Limit);
    }
    let r = Record::decode(bytes)?;
    r.validate(&attachment.group)?;
    if r.id() != expected || r.kind != 17 || r.magic != *b"CoppR4D2" {
        return Err(Error::Crypto);
    }
    crypto::open_derived(
        &attachment.key,
        label,
        &args(&[&attachment.object, &r.public()]),
        &r.first,
    )
}
/// Bounded, encrypted attachment work, independent of live endpoint state. A separate Store
/// keeps chunk outboxes and cursors durable without retaining file bytes in the ratchet state.
pub struct ContentJobs<S: Store> {
    store: S,
}
impl<S: Store> ContentJobs<S> {
    /// Initialize a distinct empty Store, bound only to service bootstrap information.
    pub fn create(mut store: S, config: DeliveryConfig) -> Result<Self> {
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        let state = Jobs {
            magic: *b"CoppJob2",
            cohort: content_bucket(config.group),
            config,
            uploads: BTreeMap::new(),
            downloads: BTreeMap::new(),
            upload_cohorts: BTreeMap::new(),
        };
        state.validate()?;
        store.commit(
            None,
            Snapshot {
                revision: 1,
                bytes: Zeroizing::new(state.encode()),
            },
            &[],
        )?;
        Ok(Self { store })
    }
    /// Reopen an independently witnessed job store; missing/invalid state fails closed.
    pub fn open(store: S) -> Result<Self> {
        let s = Self { store };
        s.load()?;
        Ok(s)
    }
    /// Recover the owned storage adapter for shutdown/restart.
    pub fn into_store(self) -> S {
        self.store
    }
    fn load(&self) -> Result<(u64, Jobs)> {
        let s = self.store.load()?.ok_or(Error::State)?;
        if s.bytes.len() > MAX_STATE {
            return Err(Error::Limit);
        }
        let jobs = if s.bytes.get(..8) == Some(b"CoppJob1") {
            JobsV1::decode(&s.bytes)?.upgrade()
        } else {
            Jobs::decode(&s.bytes)?
        };
        jobs.validate()?;
        Ok((s.revision, jobs))
    }
    fn save(&mut self, revision: u64, jobs: &Jobs) -> Result<()> {
        jobs.validate()?;
        let bytes = Zeroizing::new(jobs.encode());
        if bytes.len() > MAX_STATE {
            return Err(Error::Limit);
        }
        self.store.commit(
            Some(revision),
            Snapshot {
                revision: revision.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )
    }
    /// List resumable upload/download identifiers after a crash.
    pub fn jobs(&self) -> Result<Vec<AttachmentJob>> {
        let (_, s) = self.load()?;
        Ok(s.uploads
            .keys()
            .chain(s.downloads.keys())
            .map(|id| AttachmentJob(*id))
            .collect())
    }
    /// Begin an upload. Metadata is encrypted in its manifest; total length is fixed before
    /// encryption. A cancelled/restarted upload gets a fresh object/key identity.
    pub fn prepare_attachment(
        &mut self,
        length: u64,
        name: &str,
        media_type: &str,
    ) -> Result<AttachmentJob> {
        if length > MAX_ATTACHMENT_BYTES || name.len() > 1024 || media_type.len() > 256 {
            return Err(Error::Limit);
        }
        let (rev, mut s) = self.load()?;
        let id = crypto::random();
        s.upload_cohorts.insert(id, s.cohort);
        s.uploads.insert(
            id,
            Upload {
                object: id,
                key: Secret::random(),
                length,
                name: name.as_bytes().to_vec(),
                media: media_type.as_bytes().to_vec(),
                chunks: Vec::new(),
                pending: None,
                pending_digest: [0; 32],
                manifest: None,
                digest: initial_digest(length),
            },
        );
        self.save(rev, &s)?;
        Ok(AttachmentJob(id))
    }
    /// Next upload position, including a pending immutable chunk that must be retried first.
    pub fn upload_position(&self, job: AttachmentJob) -> Result<u32> {
        let (_, s) = self.load()?;
        let u = s.uploads.get(&job.0).ok_or(Error::State)?;
        Ok(u.chunks.len() as u32
            - u.pending
                .as_ref()
                .map_or(0, |_| u32::from(u.manifest.is_none())))
    }
    /// Encrypt exactly one next chunk and persist it before exposing bytes. Repeating identical
    /// input while its write is pending returns identical ciphertext; different input conflicts.
    pub fn write_attachment_chunk(&mut self, job: AttachmentJob, bytes: &[u8]) -> Result<Outbound> {
        if bytes.len() > ATTACHMENT_CHUNK_BYTES {
            return Err(Error::Limit);
        }
        let (rev, mut s) = self.load()?;
        let u = s.uploads.get(&job.0).ok_or(Error::State)?;
        if let Some(out) = &u.pending {
            return if u.manifest.is_none()
                && crypto::hash(b"upload input/1", &[bytes]) == u.pending_digest
            {
                Ok(out.clone())
            } else {
                Err(Error::Conflict)
            };
        }
        let index = u.chunks.len() as u32;
        if u.manifest.is_some()
            || index >= chunks(u.length)
            || bytes.len() != chunk_length(u.length, index)
        {
            return Err(Error::State);
        }
        let mut plain = Zeroizing::new(
            Chunk {
                object: u.object,
                index,
                length: u.length,
                bytes: bytes.to_vec(),
            }
            .encode(),
        );
        plain.resize(ATTACHMENT_CHUNK_BYTES + 48, 0);
        let out = s.seal(&u.key, u.object, b"attachment chunk/1", &plain)?;
        let u = s.uploads.get_mut(&job.0).unwrap();
        u.chunks.push(out.id);
        u.digest = next_digest(u.digest, index, bytes);
        u.pending_digest = crypto::hash(b"upload input/1", &[bytes]);
        u.pending = Some(out.clone());
        self.save(rev, &s)?;
        Ok(out)
    }
    /// Persist the encrypted manifest only after every chunk has been durably acknowledged.
    /// Returns the same pending/completed manifest on retry; use attachment() after acknowledgment.
    pub fn finish_attachment(&mut self, job: AttachmentJob) -> Result<Option<Outbound>> {
        let (rev, mut s) = self.load()?;
        let u = s.uploads.get(&job.0).ok_or(Error::State)?;
        if u.manifest.is_some() {
            return Ok(u.pending.clone());
        }
        if u.pending.is_some() || u.chunks.len() != chunks(u.length) as usize {
            return Err(Error::State);
        }
        let m = Manifest {
            magic: *b"CoppAtt1",
            object: u.object,
            length: u.length,
            chunk_size: ATTACHMENT_CHUNK_BYTES as u32,
            name: u.name.clone(),
            media: u.media.clone(),
            chunks: u.chunks.clone(),
            digest: u.digest,
        };
        let out = s.seal(
            &u.key,
            u.object,
            b"attachment manifest/1",
            &Zeroizing::new(m.encode()),
        )?;
        let u = s.uploads.get_mut(&job.0).unwrap();
        u.manifest = Some(out.id);
        u.pending = Some(out.clone());
        self.save(rev, &s)?;
        Ok(Some(out))
    }
    /// Immutable records still awaiting durable server storage, at most one per upload job.
    pub fn outbox(&self) -> Result<Vec<Outbound>> {
        Ok(self
            .load()?
            .1
            .uploads
            .values()
            .filter_map(|u| u.pending.clone())
            .collect())
    }
    /// Acknowledge only a durable upload. Repeating an acknowledgment is harmless.
    pub fn acknowledge(&mut self, id: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        for u in s.uploads.values_mut() {
            if u.pending.as_ref().is_some_and(|o| o.id == id) {
                u.pending = None;
            }
        }
        self.save(rev, &s)
    }
    /// Get a reference only after every chunk and the manifest have durable upload acknowledgments.
    pub fn attachment(&self, job: AttachmentJob) -> Result<Attachment> {
        let (_, s) = self.load()?;
        let u = s.uploads.get(&job.0).ok_or(Error::State)?;
        if u.pending.is_some() {
            return Err(Error::State);
        }
        Ok(Attachment {
            group: s.config.group,
            object: u.object,
            manifest: u.manifest.ok_or(Error::State)?,
            key: u.key.clone(),
            length: u.length,
            retention: *s.upload_cohorts.get(&job.0).ok_or(Error::State)?,
        })
    }
    /// Start a separately paced download from authenticated message content, automatically
    /// carrying the same permission when that message arrived through a history grant.
    pub fn prepare_download(&mut self, attachment: &Attachment) -> Result<AttachmentJob> {
        attachment.validate()?;
        let (rev, mut s) = self.load()?;
        if attachment.group != s.config.group {
            return Err(Error::Unauthorized);
        }
        let id = crypto::random();
        s.downloads.insert(
            id,
            Download {
                attachment: attachment.clone(),
                manifest: None,
                next: 0,
                verified: None,
                digest: initial_digest(attachment.length),
                verified_digest: [0; 32],
            },
        );
        self.save(rev, &s)?;
        Ok(AttachmentJob(id))
    }
    /// Next opaque fetch, or None after every verified chunk has been acknowledged by its sink.
    pub fn next_fetch(&self, job: AttachmentJob) -> Result<Option<Fetch>> {
        let (_, s) = self.load()?;
        let d = s.downloads.get(&job.0).ok_or(Error::State)?;
        Ok(match &d.manifest {
            None => Some(s.fetch(d.attachment.manifest)),
            Some(m) => m.chunks.get(d.next as usize).map(|id| s.fetch(*id)),
        })
    }
    /// Verify a fetched manifest/chunk. Manifest acceptance is durable; verified chunk bytes are
    /// returned without advancing the sink cursor. Persist bytes before acknowledge_chunk().
    pub fn receive_attachment(
        &mut self,
        job: AttachmentJob,
        bytes: &[u8],
    ) -> Result<Option<AttachmentChunk>> {
        let (rev, mut s) = self.load()?;
        let d = s.downloads.get_mut(&job.0).ok_or(Error::State)?;
        let Some(m) = &d.manifest else {
            let plain = open_record(
                bytes,
                &d.attachment,
                d.attachment.manifest,
                b"attachment manifest/1",
            )?;
            let m = Manifest::decode(&plain.0)?;
            if m.magic != *b"CoppAtt1"
                || m.object != d.attachment.object
                || m.length != d.attachment.length
                || m.chunk_size != ATTACHMENT_CHUNK_BYTES as u32
                || m.chunks.len() != chunks(m.length) as usize
                || (m.length == 0 && m.digest != initial_digest(0))
                || m.name.len() > 1024
                || m.media.len() > 256
                || std::str::from_utf8(&m.name).is_err()
                || std::str::from_utf8(&m.media).is_err()
            {
                return Err(Error::Crypto);
            }
            d.manifest = Some(m);
            self.save(rev, &s)?;
            return Ok(None);
        };
        let expected = m.chunks.get(d.next as usize).ok_or(Error::State)?;
        let plain = open_record(bytes, &d.attachment, *expected, b"attachment chunk/1")?;
        if plain.0.len() != ATTACHMENT_CHUNK_BYTES + 48 {
            return Err(Error::Malformed);
        }
        // Fixed padding differs from ordinary message padding, and is checked byte-for-byte.
        let n = chunk_length(m.length, d.next);
        let end = 48 + n;
        let mut c = Chunk::decode(&plain.0[..end])?;
        if plain.0[end..].iter().any(|b| *b != 0)
            || c.object != d.attachment.object
            || c.index != d.next
            || c.length != m.length
            || c.bytes.len() != n
        {
            return Err(Error::Crypto);
        }
        let index = d.next;
        let digest = next_digest(d.digest, index, &c.bytes);
        if index + 1 == m.chunks.len() as u32 && digest != m.digest {
            return Err(Error::Crypto);
        }
        d.verified = Some(index);
        d.verified_digest = digest;
        self.save(rev, &s)?;
        Ok(Some(AttachmentChunk {
            index,
            bytes: Zeroizing::new(std::mem::take(&mut c.bytes)),
        }))
    }
    /// Commit cursor advancement only after the application durably writes the returned chunk
    /// at its index/offset. Re-reading an unacknowledged chunk is safe across crashes.
    pub fn acknowledge_chunk(&mut self, job: AttachmentJob, index: u32) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let d = s.downloads.get_mut(&job.0).ok_or(Error::State)?;
        let m = d.manifest.as_ref().ok_or(Error::State)?;
        if index < d.next {
            return Ok(());
        }
        if index != d.next || d.verified != Some(index) || index as usize >= m.chunks.len() {
            return Err(Error::State);
        }
        d.next += 1;
        d.digest = d.verified_digest;
        d.verified = None;
        self.save(rev, &s)
    }
    /// Authenticated display metadata, available after the manifest has been verified. Names are
    /// untrusted display text, never filesystem paths to open automatically.
    pub fn metadata(&self, job: AttachmentJob) -> Result<AttachmentMetadata> {
        let (_, s) = self.load()?;
        let d = s.downloads.get(&job.0).ok_or(Error::State)?;
        let m = d.manifest.as_ref().ok_or(Error::State)?;
        Ok(AttachmentMetadata {
            name: String::from_utf8(m.name.clone()).map_err(|_| Error::Malformed)?,
            media_type: String::from_utf8(m.media.clone()).map_err(|_| Error::Malformed)?,
            length: m.length,
        })
    }
    /// Forget/cancel only local work. Already uploaded objects and shared message capabilities
    /// cannot be revoked by deleting this job. Cancelled objects expire under service policy.
    pub fn forget(&mut self, job: AttachmentJob) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.uploads.remove(&job.0);
        s.upload_cohorts.remove(&job.0);
        s.downloads.remove(&job.0);
        self.save(rev, &s)
    }
}
/// One authenticated chunk. Write at index * ATTACHMENT_CHUNK_BYTES, then acknowledge its index.
pub struct AttachmentChunk {
    /// Zero-based chunk position, stable across restart/retry.
    pub index: u32,
    /// Verified file bytes; the final chunk may be shorter than the fixed chunk size.
    pub bytes: Zeroizing<Vec<u8>>,
}

/// Authenticated manifest metadata. Treat names as display text, never as filesystem paths.
#[derive(Clone, Debug)]
pub struct AttachmentMetadata {
    /// Original display filename, at most 1,024 UTF-8 bytes.
    pub name: String,
    /// Application media type, at most 256 UTF-8 bytes.
    pub media_type: String,
    /// Total authenticated plaintext bytes.
    pub length: u64,
}

impl<S: Store> ContentJobs<S> {
    pub(crate) fn check_group(&self, group: Id) -> Result<()> {
        if self.load()?.1.config.group != group {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    /// Completion requires a verified manifest, verified plaintext digest and durable sink
    /// acknowledgments for all chunks. A missing object never reports completion.
    pub fn download_complete(&self, job: AttachmentJob) -> Result<bool> {
        let (_, s) = self.load()?;
        let d = s.downloads.get(&job.0).ok_or(Error::State)?;
        Ok(d.manifest
            .as_ref()
            .is_some_and(|m| d.next as usize == m.chunks.len() && d.digest == m.digest))
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(bytes: &[u8]) {
    let _ = MessageContent::from_message_bytes(bytes);
    let _ = Manifest::decode(bytes);
    let _ = Chunk::decode(bytes);
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_stateful(input: &[u8]) {
    use crate::{MemoryStore, ReceivedMessage};
    #[derive(Default)]
    struct Faults {
        store: MemoryStore,
        fail: bool,
    }
    impl Store for Faults {
        fn load(&self) -> Result<Option<Snapshot>> {
            self.store.load()
        }
        fn commit(
            &mut self,
            old: Option<u64>,
            next: Snapshot,
            m: &[ReceivedMessage<'_>],
        ) -> Result<()> {
            if self.fail {
                return Err(Error::Storage("fuzzed content commit failure".into()));
            }
            self.store.commit(old, next, m)
        }
    }
    let config = DeliveryConfig {
        group: [1; 32],
        control_capability: [2; 32],
        authority_key: vec![3; 897],
    };
    let mut jobs = ContentJobs::create(Faults::default(), config).unwrap();
    let mut uploads = Vec::<(AttachmentJob, Vec<u8>)>::new();
    let mut downloads = Vec::<AttachmentJob>::new();
    let mut records = BTreeMap::<Id, Outbound>::new();
    let mut original = BTreeMap::<Id, Vec<u8>>::new();
    for action in input.chunks_exact(4).take(24) {
        let before = jobs.load().unwrap().1;
        let u = uploads
            .get(action[1] as usize % uploads.len().max(1))
            .cloned();
        let d = downloads
            .get(action[1] as usize % downloads.len().max(1))
            .copied();
        let out = match action[0] % 13 {
            0 => {
                let body = vec![action[3]; action[2] as usize];
                if let Ok(job) =
                    jobs.prepare_attachment(body.len() as u64, "test", "application/octet-stream")
                {
                    original.insert(job.0, body.clone());
                    uploads.push((job, body));
                }
                None
            }
            1 | 11 => u.and_then(|(id, bytes)| jobs.write_attachment_chunk(id, &bytes).ok()),
            2 => {
                let pending = jobs.outbox().unwrap();
                if let Some(out) = pending.get(action[2] as usize % pending.len().max(1)) {
                    let _ = jobs.acknowledge(out.id);
                }
                None
            }
            3 => u.and_then(|(id, _)| jobs.finish_attachment(id).ok().flatten()),
            4 => {
                if let Some((id, _)) = u {
                    if let Ok(a) = jobs.attachment(id) {
                        if let Ok(job) = jobs.prepare_download(&a) {
                            downloads.push(job);
                        }
                    }
                }
                None
            }
            5 => {
                if let Some(id) = d {
                    if let Ok(Some(fetch)) = jobs.next_fetch(id) {
                        if let Some(out) = records.get(&fetch.selector) {
                            if let Ok(Some(chunk)) = jobs.receive_attachment(id, &out.bytes) {
                                let state = jobs.load().unwrap().1;
                                let object = state.downloads[&id.0].attachment.object;
                                assert_eq!(chunk.index, 0);
                                assert!(
                                    chunk.bytes.as_slice() == original[&object],
                                    "attachment plaintext forged"
                                );
                            }
                        }
                    }
                }
                None
            }
            6 => {
                if let Some(id) = d {
                    let next = jobs.load().unwrap().1.downloads.get(&id.0).map(|d| d.next);
                    if let Some(next) = next {
                        let _ = jobs.acknowledge_chunk(id, next);
                    }
                }
                None
            }
            7 => {
                jobs = ContentJobs::open(jobs.into_store()).unwrap();
                None
            }
            8 => {
                let before = jobs.store.load().unwrap().unwrap();
                jobs.store.fail = true;
                let _ = jobs.acknowledge([0; 32]);
                jobs.store.fail = false;
                assert!(
                    before.bytes == jobs.store.load().unwrap().unwrap().bytes,
                    "failed job commit changed state"
                );
                None
            }
            9 => {
                if let Some(id) = d {
                    if let Ok(Some(fetch)) = jobs.next_fetch(id) {
                        if let Some(out) = records.get(&fetch.selector) {
                            let mut bytes = out.bytes.clone();
                            let last = bytes.len() - 1;
                            bytes[last] ^= 1;
                            let before = jobs.store.load().unwrap().unwrap();
                            assert!(jobs.receive_attachment(id, &bytes).is_err());
                            assert!(
                                before.bytes == jobs.store.load().unwrap().unwrap().bytes,
                                "forged attachment changed state"
                            );
                        }
                    }
                }
                None
            }
            12 => {
                let cohort = ContentCohort::new(&jobs.load().unwrap().1.config);
                jobs.set_retention_cohort(&cohort).unwrap();
                None
            }
            _ => {
                if let Some((id, _)) = u {
                    let _ = jobs.forget(id);
                }
                None
            }
        };
        if let Some(out) = out {
            if let Some(old) = records.insert(out.id, out.clone()) {
                assert!(old.to_bytes() == out.to_bytes(), "attachment retry changed");
            }
        }
        let after = jobs.load().unwrap().1;
        for (id, cohort) in &before.upload_cohorts {
            if let Some(next) = after.upload_cohorts.get(id) {
                assert_eq!(cohort, next, "rotation changed an existing upload cohort");
            }
        }

        for (id, d) in &before.downloads {
            if let Some(next) = after.downloads.get(id) {
                assert!(next.next >= d.next, "attachment sink cursor rewound");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_manifest_with_wrong_plaintext_commitment_never_completes() {
        let config = DeliveryConfig {
            group: [1; 32],
            control_capability: [2; 32],
            authority_key: vec![3; 897],
        };
        let mut jobs = ContentJobs::create(crate::MemoryStore::default(), config).unwrap();
        let job = jobs.prepare_attachment(3, "file", "text/plain").unwrap();
        let out = jobs.write_attachment_chunk(job, b"abc").unwrap();
        jobs.acknowledge(out.id).unwrap();
        let manifest = jobs.finish_attachment(job).unwrap().unwrap();
        jobs.acknowledge(manifest.id).unwrap();
        let mut attachment = jobs.attachment(job).unwrap();
        let plain = open_record(
            &manifest.bytes,
            &attachment,
            attachment.manifest,
            b"attachment manifest/1",
        )
        .unwrap();
        let mut m = Manifest::decode(&plain.0).unwrap();
        m.digest[0] ^= 1;
        let s = jobs.load().unwrap().1;
        let forged = s
            .seal(
                &attachment.key,
                attachment.object,
                b"attachment manifest/1",
                &m.encode(),
            )
            .unwrap();
        attachment.manifest = forged.id;
        let d = jobs.prepare_download(&attachment).unwrap();
        jobs.receive_attachment(d, &forged.bytes).unwrap();
        assert!(jobs.receive_attachment(d, &out.bytes).is_err());
        assert!(jobs.acknowledge_chunk(d, 0).is_err());
        assert!(!jobs.download_complete(d).unwrap());
    }
}

/// Shared opaque retention cohort for attachment ciphertext. Rotate deliberately (for example
/// once per era or retention window), sharing it across messages. Public dependency metadata
/// reveals cohort membership, never the exact manifest/chunk referenced inside a message.
#[derive(Clone)]
pub struct ContentCohort {
    group: Id,
    bucket: Id,
}
impl ContentCohort {
    /// Fresh shared bucket; distribute to trusted uploaders using private group setup.
    pub fn new(config: &DeliveryConfig) -> Self {
        Self {
            group: config.group,
            bucket: crypto::random(),
        }
    }
    /// Opaque root for an operator's explicitly selected retention policy.
    pub fn retention_root(&self) -> Id {
        self.bucket
    }
    /// Private configuration bytes, never an individual attachment identifier.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Import the cohort from an authenticated private setup channel.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
wire_struct!(ContentCohort { group, bucket });
impl<S: Store> ContentJobs<S> {
    /// Switch future uploads to a shared cohort. In-progress/completed uploads keep their
    /// original bucket so a rotation cannot break retained messages or immutable retries.
    pub fn set_retention_cohort(&mut self, cohort: &ContentCohort) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if cohort.group != s.config.group {
            return Err(Error::Unauthorized);
        }
        s.cohort = cohort.bucket;
        self.save(rev, &s)
    }
}
#[derive(Clone)]
struct AttachmentV1 {
    group: Id,
    object: Id,
    manifest: Id,
    key: Secret,
    length: u64,
}
wire_struct!(AttachmentV1 {
    group,
    object,
    manifest,
    key,
    length
});
impl AttachmentV1 {
    fn upgrade(self) -> Attachment {
        Attachment {
            group: self.group,
            object: self.object,
            manifest: self.manifest,
            key: self.key,
            length: self.length,
            retention: content_bucket(self.group),
        }
    }
}
struct DownloadV1 {
    attachment: AttachmentV1,
    manifest: Option<Manifest>,
    next: u32,
    verified: Option<u32>,
    digest: Id,
    verified_digest: Id,
}
wire_struct!(DownloadV1 {
    attachment,
    manifest,
    next,
    verified,
    digest,
    verified_digest
});
struct JobsV1 {
    magic: [u8; 8],
    config: DeliveryConfig,
    uploads: BTreeMap<Id, Upload>,
    downloads: BTreeMap<Id, DownloadV1>,
}
wire_struct!(JobsV1 {
    magic,
    config,
    uploads,
    downloads
});
impl JobsV1 {
    fn upgrade(self) -> Jobs {
        let cohort = content_bucket(self.config.group);
        Jobs {
            magic: *b"CoppJob2",
            config: self.config,
            upload_cohorts: self.uploads.keys().map(|id| (*id, cohort)).collect(),
            uploads: self.uploads,
            cohort,
            downloads: self
                .downloads
                .into_iter()
                .map(|(id, d)| {
                    (
                        id,
                        Download {
                            attachment: d.attachment.upgrade(),
                            manifest: d.manifest,
                            next: d.next,
                            verified: d.verified,
                            digest: d.digest,
                            verified_digest: d.verified_digest,
                        },
                    )
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    #[test]
    fn legacy_job_and_message_capabilities_keep_group_retention_during_upgrade() {
        let config = DeliveryConfig {
            group: [1; 32],
            control_capability: [2; 32],
            authority_key: vec![3; 897],
        };
        let legacy = AttachmentV1 {
            group: config.group,
            object: [4; 32],
            manifest: [5; 32],
            key: Secret::random(),
            length: 0,
        };
        let mut message = b"CoppMsg1".to_vec();
        b"old body".to_vec().put(&mut message);
        vec![legacy.clone()].put(&mut message);
        let parsed = MessageContent::from_message_bytes(&message).unwrap();
        assert_eq!(parsed.body(), b"old body");
        assert_eq!(parsed.retention(), vec![content_bucket(config.group)]);
        let old = JobsV1 {
            magic: *b"CoppJob1",
            config: config.clone(),
            uploads: BTreeMap::new(),
            downloads: [(
                [6; 32],
                DownloadV1 {
                    attachment: legacy,
                    manifest: None,
                    next: 0,
                    verified: None,
                    digest: initial_digest(0),
                    verified_digest: [0; 32],
                },
            )]
            .into_iter()
            .collect(),
        };
        let mut store = crate::MemoryStore::default();
        store
            .commit(
                None,
                Snapshot {
                    revision: 1,
                    bytes: old.encode().into(),
                },
                &[],
            )
            .unwrap();
        let mut jobs = ContentJobs::open(store).unwrap();
        jobs.set_retention_cohort(&ContentCohort::new(&config))
            .unwrap();
        assert_eq!(&jobs.store.load().unwrap().unwrap().bytes[..8], b"CoppJob2");
        let downloaded = jobs.load().unwrap().1.downloads.remove(&[6; 32]).unwrap();
        assert_eq!(
            downloaded.attachment.retention,
            content_bucket(config.group)
        );
    }
}
