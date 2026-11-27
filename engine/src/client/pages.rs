//! Versioned recipient-bound archive indexes; only one leaf's capabilities are held while reading.
use super::*;
use crate::codec::wire_struct;
use std::collections::{btree_map::Entry, BTreeMap as Entries};
const FANOUT: usize = 64;
const MAX_EXPORTS: usize = 16;
const MAX_RECORDS: u64 = 100_000;
const MAX_LEVEL: u32 = 3;
const MAX_PAGE_BYTES: usize = 512 * 1024;
const GRANT_JOURNAL: u8 = 8;
const MAX_JOURNAL_BYTES: usize = 512 * 1024;
const INLINE_GRANT_ENROLLMENT: &[u8] = b"paged history enrollment/1";
const EXPLICIT_GRANT_ENROLLMENT: &[u8] = b"paged history enrollment/2";

/// Opaque archive export/import identifier. It contains no archive or live key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryGrantId(pub(crate) Id);
impl HistoryGrantId {
    /// Stable identifier to retain with application archive work.
    pub fn id(self) -> Id {
        self.0
    }
    /// Restore an identifier previously returned by this endpoint.
    pub fn from_id(id: Id) -> Self {
        Self(id)
    }
}
/// Durable progress through an immutable encrypted history export.
#[derive(Clone, Debug)]
pub struct HistoryProgress {
    /// Export/import identifier.
    pub grant: HistoryGrantId,
    /// Number of segments whose authenticated plaintext was atomically committed.
    pub read: u64,
    /// Immutable segment count committed by the issuer.
    pub total: u64,
    /// All pages and segments were verified and consumed locally.
    pub complete: bool,
}

/// Exact grant metadata carried with its retrieval request over a private authenticated route.
#[derive(Clone, Copy)]
pub struct HistoryInvitation {
    /// Opaque identifier of the paged export.
    pub grant: HistoryGrantId,
    /// Immutable ciphertext identifier of the encrypted root.
    pub object: Id,
    /// Authenticated Coppice member that signed the export.
    pub issuer: Id,
    /// Expected inclusive era range.
    pub range: HistoryRange,
}

struct ExportOperation {
    intent: Id,
    grant: Id,
    uploads: Vec<Id>,
}
wire_struct!(ExportOperation {
    intent,
    grant,
    uploads
});

#[derive(Default)]
struct GrantJournal {
    retired: u64,
    exports: Entries<u64, ExportOperation>,
    imports: Entries<Id, Id>,
}
wire_struct!(GrantJournal {
    retired,
    exports,
    imports
});
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct ArchiveOrder {
    pub(crate) era: u64,
    pub(crate) sender: Id,
    pub(crate) generation: u64,
    pub(crate) counter: u64,
    pub(crate) segment: Id,
}
wire_struct!(ArchiveOrder {
    era,
    sender,
    generation,
    counter,
    segment
});
impl ArchiveOrder {
    pub(crate) fn new(cap: &ArchiveCapability, h: &Header) -> Self {
        Self {
            era: cap.source.sequence,
            sender: h.sender,
            generation: h.generation,
            counter: h.counter,
            segment: cap.segment,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PageRef {
    pub(crate) object: Id,
    pub(crate) key: Secret,
    pub(crate) level: u32,
    pub(crate) start: u64,
    pub(crate) count: u64,
    pub(crate) first: ArchiveOrder,
    pub(crate) last: ArchiveOrder,
}
wire_struct!(PageRef {
    object,
    key,
    level,
    start,
    count,
    first,
    last
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Item {
    pub(crate) order: ArchiveOrder,
    pub(crate) cap: ArchiveCapability,
}
wire_struct!(Item { order, cap });
#[derive(Clone)]
struct Page {
    magic: [u8; 8],
    group: Id,
    export: Id,
    range: HistoryRange,
    level: u32,
    start: u64,
    count: u64,
    items: Vec<Item>,
    children: Vec<PageRef>,
}
wire_struct!(Page {
    magic,
    group,
    export,
    range,
    level,
    start,
    count,
    items,
    children
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Root {
    pub(crate) issuer_proof: CredentialProof,
    pub(crate) recipient_proof: CredentialProof,
    pub(crate) admission: Checkpoint,
    pub(crate) certificate: Vec<u8>,
    pub(crate) issuer: Id,
    pub(crate) recipient: Id,
    pub(crate) enrollment: Id,
    pub(crate) first_era: u64,
    pub(crate) last_era: u64,
    pub(crate) export: Id,
    pub(crate) count: u64,
    pub(crate) root: Option<PageRef>,
    pub(crate) signature: Vec<u8>,
}
wire_struct!(Root {
    issuer_proof,
    recipient_proof,
    admission,
    certificate,
    issuer,
    recipient,
    enrollment,
    first_era,
    last_era,
    export,
    count,
    root,
    signature
});
impl Root {
    pub(crate) fn body(&self) -> Zeroizing<Vec<u8>> {
        let mut r = self.clone();
        r.signature.clear();
        Zeroizing::new(r.encode())
    }
    pub(crate) fn id(&self) -> Id {
        crypto::hash(b"paged history grant/1", &[&self.body()])
    }
    pub(crate) fn range(&self) -> HistoryRange {
        HistoryRange {
            first_era: self.first_era,
            last_era: self.last_era,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct HistoryExport {
    root: Outbound,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct HistoryImport {
    root: Root,
    stack: Vec<PageRef>,
    leaf: Vec<Item>,
    read: u64,
    last: Option<ArchiveOrder>,
}
#[derive(Clone, Serialize, Deserialize)]
struct ItemV1 {
    order: ArchiveOrder,
    cap: crate::history::ArchiveCapabilityV1,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct HistoryImportV1 {
    root: Root,
    stack: Vec<PageRef>,
    leaf: Vec<ItemV1>,
    read: u64,
    last: Option<ArchiveOrder>,
}
impl HistoryImportV1 {
    pub(super) fn upgrade(self) -> HistoryImport {
        HistoryImport {
            root: self.root,
            stack: self.stack,
            leaf: self
                .leaf
                .into_iter()
                .map(|i| Item {
                    order: i.order,
                    cap: i.cap.upgrade(),
                })
                .collect(),
            read: self.read,
            last: self.last,
        }
    }
}
#[cfg(test)]
impl HistoryImport {
    pub(super) fn legacy(&self) -> HistoryImportV1 {
        HistoryImportV1 {
            root: self.root.clone(),
            stack: self.stack.clone(),
            leaf: self
                .leaf
                .iter()
                .map(|i| ItemV1 {
                    order: i.order.clone(),
                    cap: (&i.cap).into(),
                })
                .collect(),
            read: self.read,
            last: self.last.clone(),
        }
    }
}

fn check_ref(p: &PageRef) -> Result<()> {
    if p.key.0.len() != 32
        || p.level > MAX_LEVEL
        || p.count == 0
        || p.count > MAX_RECORDS
        || p.start.checked_add(p.count).is_none()
        || p.first > p.last
    {
        return Err(Error::Malformed);
    }
    Ok(())
}
pub(super) fn check_state(s: &State) -> Result<()> {
    if s.history_exports.len() > MAX_EXPORTS
        || s.history_imports.len() > MAX_EXPORTS
        || s.archive_order.len() > s.config.limits.ticket_references
    {
        return Err(Error::Limit);
    }
    for i in s.history_imports.values() {
        if i.stack.len() > FANOUT * (MAX_LEVEL as usize + 1)
            || i.leaf.len() > FANOUT
            || i.read > i.root.count
        {
            return Err(Error::Limit);
        }
    }
    Ok(())
}
pub(super) fn forget_range(s: &mut State, range: HistoryRange) -> Result<()> {
    // A retained parent capability authorizes all of its leaves. Keeping an overlapping
    // import would retain access to the supposedly forgotten range through that parent.
    s.history_imports
        .retain(|_, i| i.root.last_era < range.first_era || i.root.first_era > range.last_era);
    s.prune_grant_receipts()
}
pub(crate) fn seal_page(
    config: &crate::DeliveryConfig,
    root: &Root,
    level: u32,
    start: u64,
    items: Vec<Item>,
    children: Vec<PageRef>,
) -> Result<(PageRef, Outbound)> {
    let (count, first, last) = if level == 0 {
        (
            items.len() as u64,
            items.first().ok_or(Error::State)?.order.clone(),
            items.last().unwrap().order.clone(),
        )
    } else {
        (
            children.iter().map(|c| c.count).sum(),
            children.first().ok_or(Error::State)?.first.clone(),
            children.last().unwrap().last.clone(),
        )
    };
    let cohort = crate::history::page_cohort(config.group, root.admission.id());
    let mut dependencies: BTreeSet<Id> = items.iter().map(|i| i.cap.retention_root()).collect();
    if !children.is_empty() {
        dependencies.insert(cohort);
        // Previously committed export jobs may contain pages in the legacy group bucket.
        dependencies.insert(crate::history::archive_legacy(config.group));
    }
    let page = Page {
        magic: *b"CoppPg01",
        group: config.group,
        export: root.export,
        range: root.range(),
        level,
        start,
        count,
        items,
        children,
    };
    let key = Secret::random();
    let plain = Zeroizing::new(page.encode());
    if plain.len() > MAX_PAGE_BYTES - 512 {
        return Err(Error::Limit);
    }
    let mut r = Record::new(config.group, 18, crypto::random(), crypto::random());
    r.magic = *b"CoppR4D2";
    r.first = crypto::seal_derived(&key, b"history index page/1", &r.public(), &plain)?;
    let id = r.id();

    let reference = PageRef {
        object: id,
        key,
        level,
        start,
        count,
        first,
        last,
    };
    let out = Outbound {
        id,
        selector: id,
        authorization: config.control_capability,
        mailbox: None,
        dependencies: dependencies.into_iter().collect(),
        retention: Some(cohort),
        bytes: r.encode(),
    };
    Ok((reference, out))
}
impl State {
    fn grant_journal(&self) -> Result<GrantJournal> {
        let journal = match self.extensions.get(&GRANT_JOURNAL) {
            Some(value) if value.0.len() <= MAX_JOURNAL_BYTES => GrantJournal::decode(&value.0)?,
            Some(_) => return Err(Error::Limit),
            None => GrantJournal::default(),
        };
        if journal.exports.len() > MAX_EXPORTS
            || journal.imports.len() > MAX_EXPORTS
            || journal.exports.iter().any(|(seq, op)| {
                *seq <= journal.retired || (op.uploads.is_empty() && self.archive_vault.is_none())
            })
        {
            return Err(Error::State);
        }
        Ok(journal)
    }
    fn save_grant_journal(&mut self, journal: GrantJournal) -> Result<()> {
        let bytes = journal.encode();
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err(Error::Limit);
        }
        self.extensions.insert(GRANT_JOURNAL, Secret(bytes));
        Ok(())
    }
    fn prune_grant_receipts(&mut self) -> Result<()> {
        if !self.extensions.contains_key(&GRANT_JOURNAL) {
            return Ok(());
        }
        let mut journal = self.grant_journal()?;
        journal
            .imports
            .retain(|grant, _| self.history_imports.contains_key(grant));
        self.save_grant_journal(journal)
    }
    fn invitation_commitment(&self, request: &Fetch, invite: &HistoryInvitation) -> Result<Id> {
        if request.selector == [0; 32]
            || *request != self.fetch(request.selector)
            || invite.grant.0 == [0; 32]
            || invite.object == [0; 32]
            || invite.issuer == [0; 32]
            || invite.range.first_era > invite.range.last_era
        {
            return Err(Error::Unauthorized);
        }
        Ok(crypto::hash(
            b"application paged history invitation/1",
            &[
                &request.to_bytes(),
                &invite.grant.0,
                &invite.object,
                &invite.issuer,
                &invite.range.encode(),
            ],
        ))
    }

    fn history_page(
        &mut self,
        root: &Root,
        level: u32,
        start: u64,
        items: Vec<Item>,
        children: Vec<PageRef>,
    ) -> Result<PageRef> {
        let (reference, out) = seal_page(
            &self.config.delivery_config(),
            root,
            level,
            start,
            items,
            children,
        )?;
        self.outbox.insert(out.id, out);
        Ok(reference)
    }
    pub(super) fn import_paged_grant(&mut self, r: &Record) -> Result<Vec<Event>> {
        self.import_paged_grant_checked(r, None)
    }
    fn import_paged_grant_checked(
        &mut self,
        r: &Record,
        invite: Option<&HistoryInvitation>,
    ) -> Result<Vec<Event>> {
        if r.magic != *b"CoppR4D2" {
            return Err(Error::Malformed);
        }
        let outer = self.open_control(r)?;
        let env = GrantEnvelope::decode(&outer.0)?;
        if env.kem.as_slice() != &r.first[..930]
            || env.recipient != self.identity.id
            || env.enrollment != self.offer.history_nonce
        {
            return Err(Error::Unauthorized);
        }
        let ctx = args(&[
            &self.config.group,
            &r.key,
            &env.recipient,
            &env.enrollment,
            &env.kem,
        ]);
        let shared = crypto::decapsulate(&self.history_key, &env.kem)?;
        let domain = if invite.is_some() {
            EXPLICIT_GRANT_ENROLLMENT
        } else {
            INLINE_GRANT_ENROLLMENT
        };
        let plain = crypto::open_derived(&shared, domain, &ctx, &env.cipher)?;
        let root = Root::decode(&plain.0)?;
        if invite.is_some_and(|expected| {
            root.export != expected.grant.0
                || root.issuer != expected.issuer
                || root.range() != expected.range
        }) {
            return Err(Error::Unauthorized);
        }
        if root.id() != r.key
            || root.admission.id() != r.era
            || root.admission.group != self.config.group
            || root.recipient != self.identity.id
            || root.enrollment != env.enrollment
            || root.count > MAX_RECORDS
        {
            return Err(Error::Unauthorized);
        }
        let cert = FinalityCertificate::decode(&root.certificate)?;
        cert.verify(&self.config.authority, &self.config.group)?;
        if cert.checkpoint != root.admission.id() || cert.sequence != root.admission.sequence {
            return Err(Error::Crypto);
        }
        root.issuer_proof.verify_checkpoint(&root.admission)?;
        root.recipient_proof.verify_checkpoint(&root.admission)?;
        if root.issuer_proof.credential.id != root.issuer
            || root.recipient_proof.credential.id != self.identity.id
            || root.recipient_proof.credential.pk != self.identity.pk
            || root.recipient_proof.credential.blind != self.identity.blind
        {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            &root.issuer_proof.credential.pk,
            &self.config.group,
            b"paged history grant/1",
            &root.body(),
            &root.signature,
        )?;
        range_valid(
            &root.admission.policy,
            root.admission.sequence,
            root.range(),
        )?;
        let current = self.session.as_ref().ok_or(Error::NeedsSync)?;
        if current.checkpoint.sequence < root.admission.sequence {
            return Err(Error::NeedsSync);
        }
        if current.checkpoint.sequence == root.admission.sequence
            && current.checkpoint.id() != root.admission.id()
        {
            return Err(Error::Conflict);
        }
        let stack = match &root.root {
            Some(p) => {
                check_ref(p)?;
                if p.start != 0 || p.count != root.count {
                    return Err(Error::Crypto);
                }
                vec![p.clone()]
            }
            None if root.count == 0 => Vec::new(),
            _ => return Err(Error::Crypto),
        };
        if self.history_imports.contains_key(&root.export) {
            return Err(Error::Replay);
        }
        let id = root.export;
        let count = root.count;
        self.history_imports.insert(
            id,
            HistoryImport {
                root,
                stack,
                leaf: Vec::new(),
                read: 0,
                last: None,
            },
        );
        self.rotate_history_offer()?;
        self.seen.insert(r.id());
        Ok(vec![Event::HistoryAvailable {
            grant: HistoryGrantId(id),
            records: count,
        }])
    }
    fn rotate_history_offer(&mut self) -> Result<()> {
        let (pk, key) = crypto::kem_keypair();
        self.history_key = key;
        self.offer.history = pk;
        self.offer.history_nonce = crypto::random();
        self.offer.signature = crypto::sign(
            &self.signing,
            &self.config.group,
            b"enrollment",
            &self.offer.body(),
        )?;
        Ok(())
    }
}
impl<S: Store> Client<S> {
    /// Freeze an explicit recipient-bound export into encrypted pages of at most 64 segments.
    /// Only archive capabilities are exported. All immutable pages/root are committed before
    /// this returns; resume_history_grant recovers its private forwarding record after a crash.
    pub fn prepare_history_grant(
        &mut self,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<(HistoryGrantId, Outbound)> {
        self.prepare_paged_history(recipient, range, None)
    }

    pub(crate) fn prepare_paged_history(
        &mut self,
        recipient: &JoinRequest,
        range: HistoryRange,
        operation: Option<(u64, Id)>,
    ) -> Result<(HistoryGrantId, Outbound)> {
        let (rev, mut s) = self.load()?;
        if s.archive_vault.is_some() {
            return Err(Error::State);
        }
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        let admission = session.checkpoint.clone();
        if operation.is_some_and(|(_, expected)| expected != admission.id()) {
            return Err(Error::Conflict);
        }
        range_valid(&admission.policy, admission.sequence, range)?;
        recipient.offer.validate(&s.config.group)?;
        let issuer_proof = s.member_proof(session, &s.identity.id)?;
        let recipient_proof = s.member_proof(session, &recipient.device_id())?;
        if recipient_proof.credential.pk != recipient.offer.credential.pk
            || recipient_proof.credential.blind != recipient.offer.credential.blind
        {
            return Err(Error::Unauthorized);
        }
        let mut staged_operation = None;
        if let Some((sequence, _)) = operation {
            let journal = s.grant_journal()?;
            if sequence <= journal.retired {
                return Err(Error::Replay);
            }
            let intent = export_intent(recipient, range);
            if let Some(entry) = journal.exports.get(&sequence) {
                if entry.intent != intent {
                    return Err(Error::Conflict);
                }
                let root = s.history_exports.get(&entry.grant).ok_or(Error::State)?;
                return Ok((HistoryGrantId(entry.grant), root.root.clone()));
            }
            staged_operation = Some((sequence, intent, journal));
        }
        if s.history_exports.len() >= MAX_EXPORTS {
            return Err(Error::Limit);
        }
        let mut items = Vec::new();
        for cap in s.archives.values().filter(|c| {
            c.source.sequence >= range.first_era
                && c.source.sequence <= range.last_era
                && permitted(&c.source.policy, admission.sequence, c.source.sequence)
        }) {
            s.verify_archive_capability(cap)?;
            let order = s
                .archive_order
                .get(&cap.segment)
                .ok_or(Error::Missing(cap.segment))?
                .clone();
            items.push(Item {
                order,
                cap: cap.clone(),
            });
        }
        if items.len() as u64 > MAX_RECORDS {
            return Err(Error::Limit);
        }
        items.sort_by(|a, b| a.order.cmp(&b.order));
        let count = items.len() as u64;
        let export = crypto::random();
        let mut root = Root {
            issuer_proof,
            recipient_proof,
            admission: admission.clone(),
            certificate: session.certificate.clone(),
            issuer: s.identity.id,
            recipient: recipient.device_id(),
            enrollment: recipient.offer.history_nonce,
            first_era: range.first_era,
            last_era: range.last_era,
            export,
            count,
            root: None,
            signature: Vec::new(),
        };
        let mut refs = Vec::new();
        let mut uploads = Vec::new();
        for (i, leaf) in items.chunks(FANOUT).enumerate() {
            let page = s.history_page(&root, 0, (i * FANOUT) as u64, leaf.to_vec(), Vec::new())?;
            uploads.push(page.object);
            refs.push(page);
        }
        let mut level = 0;
        while refs.len() > 1 {
            level += 1;
            if level > MAX_LEVEL {
                return Err(Error::Limit);
            }
            let mut next = Vec::new();
            for c in refs.chunks(FANOUT) {
                let page = s.history_page(&root, level, c[0].start, Vec::new(), c.to_vec())?;
                uploads.push(page.object);
                next.push(page);
            }
            refs = next;
        }
        root.root = refs.pop();
        root.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"paged history grant/1",
            &root.body(),
        )?;
        let id = root.id();
        let (kem, shared) = crypto::encapsulate(&recipient.offer.history)?;
        let ctx = args(&[
            &s.config.group,
            &id,
            &root.recipient,
            &root.enrollment,
            &kem,
        ]);
        // The checked grant requires the explicit invitation even if a relay
        // injects its root into normal delivery or the legacy grant fetch path.
        let domain = if operation.is_some() {
            EXPLICIT_GRANT_ENROLLMENT
        } else {
            INLINE_GRANT_ENROLLMENT
        };
        let cipher = crypto::seal_derived(&shared, domain, &ctx, &Zeroizing::new(root.encode()))?;
        let env = GrantEnvelope {
            recipient: root.recipient,
            enrollment: root.enrollment,
            kem,
            cipher,
        };
        let r = s.recipient_control(
            Record::new(s.config.group, 19, admission.id(), id),
            &env.kem,
            &shared,
            &env.encode(),
        )?;
        let selector = crypto::random();
        let dependencies = if root.count == 0 {
            Vec::new()
        } else {
            vec![
                crate::history::page_cohort(s.config.group, root.admission.id()),
                crate::history::archive_legacy(s.config.group),
            ]
        };
        let out = s.emit_dependencies(r, selector, false, dependencies)?;
        s.history_exports
            .insert(export, HistoryExport { root: out.clone() });
        if let Some((sequence, intent, mut journal)) = staged_operation {
            uploads.push(out.id);
            journal.exports.insert(
                sequence,
                ExportOperation {
                    intent,
                    grant: export,
                    uploads,
                },
            );
            s.save_grant_journal(journal)?;
        }
        self.save(rev, &s)?;
        Ok((HistoryGrantId(export), out))
    }
    /// Private forwarding record for a previously committed export, even after upload acknowledgment.
    pub fn resume_history_grant(&self, grant: HistoryGrantId) -> Result<Outbound> {
        let (_, state) = self.load()?;
        if state
            .grant_journal()?
            .exports
            .values()
            .any(|op| op.grant == grant.0)
        {
            return Err(Error::Unauthorized);
        }
        Ok(state
            .history_exports
            .get(&grant.0)
            .ok_or(Error::State)?
            .root
            .clone())
    }
    /// List durable outgoing exports, without exporting any archive capability.
    pub fn history_exports(&self) -> Result<Vec<HistoryGrantId>> {
        Ok(self
            .load()?
            .1
            .history_exports
            .keys()
            .map(|id| HistoryGrantId(*id))
            .collect())
    }
    /// List imported page cursors, including complete imports until explicitly forgotten.
    pub fn history_imports(&self) -> Result<Vec<HistoryProgress>> {
        let (_, s) = self.load()?;
        Ok(s.history_imports
            .iter()
            .map(|(id, i)| progress(*id, i))
            .collect())
    }
    /// Read committed import progress, without downloading or reconstructing a live era.
    pub fn history_progress(&self, grant: HistoryGrantId) -> Result<HistoryProgress> {
        let (_, s) = self.load()?;
        Ok(progress(
            grant.0,
            s.history_imports.get(&grant.0).ok_or(Error::State)?,
        ))
    }
    pub(crate) fn accepted_history_invitation(
        &self,
        request: &Fetch,
        invite: &HistoryInvitation,
    ) -> Result<Option<HistoryProgress>> {
        let (_, s) = self.load()?;
        let commitment = s.invitation_commitment(request, invite)?;
        let journal = s.grant_journal()?;
        match journal.imports.get(&invite.grant.0) {
            Some(saved) if *saved == commitment => Ok(Some(progress(
                invite.grant.0,
                s.history_imports.get(&invite.grant.0).ok_or(Error::State)?,
            ))),
            Some(_) => Err(Error::Conflict),
            None => Ok(None),
        }
    }

    pub(crate) fn receive_history_invitation(
        &mut self,
        request: &Fetch,
        invite: &HistoryInvitation,
        bytes: &[u8],
    ) -> Result<(HistoryProgress, Vec<Event>)> {
        let (rev, mut s) = self.load()?;
        let commitment = s.invitation_commitment(request, invite)?;
        let mut journal = s.grant_journal()?;
        let r = Record::decode(bytes)?;
        r.validate(&s.config.group)?;
        if r.id() != invite.object || r.kind != 19 {
            return Err(Error::Unauthorized);
        }
        let events = s.import_paged_grant_checked(&r, Some(invite))?;
        if journal.imports.insert(invite.grant.0, commitment).is_some() {
            return Err(Error::Conflict);
        }
        let result = progress(
            invite.grant.0,
            s.history_imports.get(&invite.grant.0).ok_or(Error::State)?,
        );
        s.save_grant_journal(journal)?;
        self.save(rev, &s)?;
        Ok((result, events))
    }

    /// Permanently retire outgoing application grant sequences after the host has
    /// settled private forwarding. Explicit abandonment also deletes pending
    /// uploads. It cannot recall ciphertext already held by another party.
    pub fn retire_history_exports(&mut self, through: u64, abandon: bool) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let mut journal = s.grant_journal()?;
        if through <= journal.retired {
            return Ok(());
        }
        for (_, op) in journal.exports.range(..=through) {
            if !abandon
                && (op.uploads.is_empty() || op.uploads.iter().any(|id| s.outbox.contains_key(id)))
            {
                return Err(Error::Conflict);
            }
            if abandon {
                for id in &op.uploads {
                    s.outbox.remove(id);
                }
            }
            s.history_exports.remove(&op.grant);
        }
        journal.exports.retain(|seq, _| *seq > through);
        journal.retired = through;
        s.save_grant_journal(journal)?;
        self.save(rev, &s)
    }

    pub(crate) fn archive_exports_through(&self, through: u64) -> Result<Vec<HistoryGrantId>> {
        Ok(self
            .load()?
            .1
            .grant_journal()?
            .exports
            .range(..=through)
            .map(|(_, op)| HistoryGrantId(op.grant))
            .collect())
    }

    pub(crate) fn history_scoped_outbox(&self, sequence: Option<u64>) -> Result<Vec<Outbound>> {
        let (_, s) = self.load()?;
        if !s.extensions.contains_key(&GRANT_JOURNAL) {
            return Ok(s.outbox.values().cloned().collect());
        }
        let journal = s.grant_journal()?;
        let withheld: BTreeSet<_> = journal
            .exports
            .iter()
            .filter(|(id, _)| Some(**id) != sequence)
            .flat_map(|(_, export)| &export.uploads)
            .copied()
            .collect();
        Ok(s.outbox
            .iter()
            .filter(|(id, _)| !withheld.contains(*id))
            .map(|(_, out)| out.clone())
            .collect())
    }

    /// Forget a recipient's local page capability and its retry receipt.
    /// Previously committed plaintext stays in the application's local history.
    pub fn forget_history_import(&mut self, grant: HistoryGrantId) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if s.history_imports.remove(&grant.0).is_none() {
            return Ok(());
        }
        s.prune_grant_receipts()?;
        self.save(rev, &s)
    }
    /// Next bounded index/segment fetch. Low-level schedulers feed only that response to
    /// receive_history_page_record; Driver::read_history_page handles both stages automatically.
    pub fn history_page_request(&self, grant: HistoryGrantId) -> Result<Option<Fetch>> {
        let (_, s) = self.load()?;
        let i = s.history_imports.get(&grant.0).ok_or(Error::State)?;
        Ok(i.leaf
            .first()
            .map(|x| s.fetch(x.cap.segment))
            .or_else(|| i.stack.last().map(|p| s.fetch(p.object))))
    }
    pub(crate) fn history_leaf_pending(&self, grant: HistoryGrantId) -> Result<bool> {
        Ok(!self
            .load()?
            .1
            .history_imports
            .get(&grant.0)
            .ok_or(Error::State)?
            .leaf
            .is_empty())
    }
    /// Verify the next page/segment and atomically persist its cursor with any original
    /// authenticated plaintext. A forged, reordered or oversized object cannot advance it.
    pub fn receive_history_page_record(
        &mut self,
        grant: HistoryGrantId,
        bytes: &[u8],
    ) -> Result<Vec<Event>> {
        let (rev, mut s) = self.load()?;
        let i = s.history_imports.get(&grant.0).ok_or(Error::State)?.clone();
        if i.leaf.is_empty() && bytes.len() > MAX_PAGE_BYTES {
            return Err(Error::Limit);
        }
        let r = Record::decode(bytes)?;
        r.validate(&s.config.group)?;
        let events = if let Some(item) = i.leaf.first() {
            if r.key != item.cap.segment {
                return Err(Error::Crypto);
            }
            let events = s.open_archive_capability(&r, &item.cap)?;
            if s.archive_order.get(&item.cap.segment) != Some(&item.order) {
                return Err(Error::Crypto);
            }
            // Page imports keep only this leaf's keys; do not grow the live archive-key map.
            if !s.archives.contains_key(&item.cap.segment) {
                s.archive_order.remove(&item.cap.segment);
            }
            let state = s.history_imports.get_mut(&grant.0).unwrap();
            state.leaf.remove(0);
            state.read += 1;
            state.last = Some(item.order.clone());
            events
        } else {
            let expected = i.stack.last().ok_or(Error::State)?;
            if r.id() != expected.object || r.kind != 18 || r.magic != *b"CoppR4D2" {
                return Err(Error::Crypto);
            }
            let plain = crypto::open_derived(
                &expected.key,
                b"history index page/1",
                &r.public(),
                &r.first,
            )?;
            let p = Page::decode(&plain.0)?;
            if p.magic != *b"CoppPg01"
                || p.group != s.config.group
                || p.export != grant.0
                || p.range.first_era != i.root.first_era
                || p.range.last_era != i.root.last_era
                || p.level != expected.level
                || p.start != expected.start
                || p.count != expected.count
                || p.start != i.read
            {
                return Err(Error::Crypto);
            }
            let state = s.history_imports.get_mut(&grant.0).unwrap();
            state.stack.pop();
            if p.level == 0 {
                if !p.children.is_empty()
                    || p.items.is_empty()
                    || p.items.len() > FANOUT
                    || p.items.len() as u64 != p.count
                    || p.items.first().unwrap().order != expected.first
                    || p.items.last().unwrap().order != expected.last
                {
                    return Err(Error::Crypto);
                }
                let mut last = i.last.as_ref();
                let mut ids = BTreeSet::new();
                for item in &p.items {
                    s.verify_archive_capability(&item.cap)?;
                    if !ids.insert(item.cap.segment)
                        || last.is_some_and(|l| l >= &item.order)
                        || item.order.era != item.cap.source.sequence
                        || item.order.segment != item.cap.segment
                        || item.order.era < i.root.first_era
                        || item.order.era > i.root.last_era
                        || !permitted(
                            &item.cap.source.policy,
                            i.root.admission.sequence,
                            item.order.era,
                        )
                        || !permitted(
                            &i.root.admission.policy,
                            i.root.admission.sequence,
                            item.order.era,
                        )
                    {
                        return Err(Error::Unauthorized);
                    }
                    last = Some(&item.order);
                }
                s.history_imports.get_mut(&grant.0).unwrap().leaf = p.items;
            } else {
                if !p.items.is_empty()
                    || p.children.is_empty()
                    || p.children.len() > FANOUT
                    || p.children.first().unwrap().first != expected.first
                    || p.children.last().unwrap().last != expected.last
                {
                    return Err(Error::Crypto);
                }
                let mut start = p.start;
                let mut last = None;
                for child in &p.children {
                    check_ref(child)?;
                    if child.level + 1 != p.level
                        || child.start != start
                        || last.is_some_and(|l: &ArchiveOrder| l >= &child.first)
                    {
                        return Err(Error::Crypto);
                    }
                    start = start.checked_add(child.count).ok_or(Error::Limit)?;
                    last = Some(&child.last);
                }
                if start != p.start.checked_add(p.count).ok_or(Error::Limit)? {
                    return Err(Error::Crypto);
                }
                s.history_imports
                    .get_mut(&grant.0)
                    .unwrap()
                    .stack
                    .extend(p.children.into_iter().rev());
            }
            Vec::new()
        };
        self.save_events(rev, &s, &events)?;
        Ok(events)
    }
    /// Forget local page keys/cursor or outgoing retry metadata. This cannot revoke another
    /// recipient's already copied capabilities and does not delete stored application plaintext.
    pub fn forget_history_grant(&mut self, grant: HistoryGrantId) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if s.grant_journal()?
            .exports
            .values()
            .any(|op| op.grant == grant.0)
        {
            return Err(Error::Conflict);
        }
        s.history_imports.remove(&grant.0);
        s.history_exports.remove(&grant.0);
        s.prune_grant_receipts()?;
        self.save(rev, &s)
    }
}
fn progress(id: Id, i: &HistoryImport) -> HistoryProgress {
    HistoryProgress {
        grant: HistoryGrantId(id),
        read: i.read,
        total: i.root.count,
        complete: i.read == i.root.count && i.stack.is_empty() && i.leaf.is_empty(),
    }
}
fn export_intent(recipient: &JoinRequest, range: HistoryRange) -> Id {
    crypto::hash(
        b"application paged history export/1",
        &[&recipient.to_private_bytes(), &range.encode()],
    )
}
#[cfg(feature = "fuzzing")]
pub(super) fn fuzz_decode(bytes: &[u8]) {
    let _ = Root::decode(bytes);
    let _ = Page::decode(bytes);
}

impl<S: Store> Client<S> {
    pub(crate) fn archive_order_request(&self, id: Id) -> Result<Fetch> {
        let (_, s) = self.load()?;
        if !s.archives.contains_key(&id) {
            return Err(Error::Missing(id));
        }
        Ok(s.fetch(id))
    }
    pub(crate) fn recover_archive_order(&mut self, bytes: &[u8]) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let r = Record::decode(bytes)?;
        r.validate(&s.config.group)?;
        let seen = s.seen.contains(&r.id());
        s.open_archive(&r)?;
        if !seen {
            s.seen.remove(&r.id());
        }
        self.save(rev, &s)
    }
}

impl<S: Store> Client<S> {
    pub(crate) fn bind_archive(&mut self, vault: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        match s.archive_vault {
            Some(id) if id == vault => Ok(()),
            Some(_) => Err(Error::Conflict),
            None => {
                s.archive_vault = Some(vault);
                self.save(rev, &s)
            }
        }
    }
    pub(crate) fn archive_batch(&self, vault: Id, limit: usize) -> Result<Vec<Item>> {
        if limit == 0 || limit > 64 {
            return Err(Error::Limit);
        }
        let (_, s) = self.load()?;
        if s.archive_vault != Some(vault) {
            return Err(Error::Unauthorized);
        }
        s.archives
            .values()
            .take(limit)
            .map(|cap| {
                s.verify_archive_capability(cap)?;
                let order = s
                    .archive_order
                    .get(&cap.segment)
                    .ok_or(Error::Missing(cap.segment))?
                    .clone();
                Ok(Item {
                    order,
                    cap: cap.clone(),
                })
            })
            .collect()
    }
    pub(crate) fn acknowledge_archives(&mut self, vault: Id, items: &[Item]) -> Result<usize> {
        let (rev, mut s) = self.load()?;
        if s.archive_vault != Some(vault) {
            return Err(Error::Unauthorized);
        }
        for item in items {
            if let Some(old) = s.archives.get(&item.cap.segment) {
                if old.encode() != item.cap.encode()
                    || s.archive_order.get(&item.cap.segment) != Some(&item.order)
                {
                    return Err(Error::Conflict);
                }
            }
            s.archives.remove(&item.cap.segment);
            s.archive_order.remove(&item.cap.segment);
        }
        let remaining = s.archives.len();
        self.save(rev, &s)?;
        Ok(remaining)
    }
    pub(crate) fn export_context(
        &self,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<(Root, Vec<u8>)> {
        let (_, s) = self.load()?;
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        range_valid(
            &session.checkpoint.policy,
            session.checkpoint.sequence,
            range,
        )?;
        recipient.offer.validate(&s.config.group)?;
        let issuer_proof = s.member_proof(session, &s.identity.id)?;
        let recipient_proof = s.member_proof(session, &recipient.device_id())?;
        if recipient_proof.credential.pk != recipient.offer.credential.pk
            || recipient_proof.credential.blind != recipient.offer.credential.blind
        {
            return Err(Error::Unauthorized);
        }
        let root = Root {
            issuer_proof,
            recipient_proof,
            admission: session.checkpoint.clone(),
            certificate: session.certificate.clone(),
            issuer: s.identity.id,
            recipient: recipient.device_id(),
            enrollment: recipient.offer.history_nonce,
            first_era: range.first_era,
            last_era: range.last_era,
            export: crypto::random(),
            count: 0,
            root: None,
            signature: Vec::new(),
        };
        Ok((root, recipient.offer.history.clone()))
    }
    pub(crate) fn complete_archive_export(
        &mut self,
        mut root: Root,
        recipient_key: Vec<u8>,
        sequence: Option<u64>,
    ) -> Result<Outbound> {
        let (rev, mut s) = self.load()?;
        if root.issuer != s.identity.id
            || root.issuer_proof.credential.pk != s.identity.pk
            || root.admission.group != s.config.group
        {
            return Err(Error::Unauthorized);
        }
        let mut operation = match sequence {
            Some(sequence) => {
                let journal = s.grant_journal()?;
                if journal.exports.get(&sequence).map(|op| op.grant) != Some(root.export) {
                    return Err(Error::Conflict);
                }
                Some((sequence, journal))
            }
            None => None,
        };
        if let Some(old) = s.history_exports.get(&root.export) {
            let r = Record::decode(&old.root.bytes)?;
            return if r.key == root.id() {
                Ok(old.root.clone())
            } else {
                Err(Error::Conflict)
            };
        }
        root.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"paged history grant/1",
            &root.body(),
        )?;
        let id = root.id();
        let (kem, shared) = crypto::encapsulate(&recipient_key)?;
        let ctx = args(&[
            &s.config.group,
            &id,
            &root.recipient,
            &root.enrollment,
            &kem,
        ]);
        let domain = if sequence.is_some() {
            EXPLICIT_GRANT_ENROLLMENT
        } else {
            INLINE_GRANT_ENROLLMENT
        };
        let cipher = crypto::seal_derived(&shared, domain, &ctx, &Zeroizing::new(root.encode()))?;
        let env = GrantEnvelope {
            recipient: root.recipient,
            enrollment: root.enrollment,
            kem,
            cipher,
        };
        let r = s.recipient_control(
            Record::new(s.config.group, 19, root.admission.id(), id),
            &env.kem,
            &shared,
            &env.encode(),
        )?;
        let selector = crypto::random();
        let dependencies = if root.count == 0 {
            Vec::new()
        } else {
            vec![
                crate::history::page_cohort(s.config.group, root.admission.id()),
                crate::history::archive_legacy(s.config.group),
            ]
        };
        let out = s.emit_dependencies(r, selector, false, dependencies)?;
        s.history_exports
            .insert(root.export, HistoryExport { root: out.clone() });
        if let Some((sequence, ref mut journal)) = operation {
            journal
                .exports
                .get_mut(&sequence)
                .ok_or(Error::State)?
                .uploads
                .push(out.id);
        }
        if let Some((_, journal)) = operation {
            s.save_grant_journal(journal)?;
        }
        self.save(rev, &s)?;
        Ok(out)
    }

    // Reserve the stable job before committing the frozen index in the separate vault.
    // Either side of an uncertain write can resume the same ID and exact request.
    pub(crate) fn reserve_checked_archive_export(
        &mut self,
        sequence: u64,
        era: Id,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<(Root, Vec<u8>, Option<Outbound>)> {
        let (mut root, key) = self.export_context(recipient, range)?;
        let (revision, mut state) = self.load()?;
        if state.archive_vault.is_none() || root.admission.id() != era {
            return Err(Error::Conflict);
        }
        let mut journal = state.grant_journal()?;
        if sequence <= journal.retired {
            return Err(Error::Replay);
        }
        let intent = export_intent(recipient, range);
        let occupied = state.history_exports.len()
            + journal
                .exports
                .values()
                .filter(|op| op.uploads.is_empty())
                .count();
        match journal.exports.entry(sequence) {
            Entry::Occupied(held) => {
                let op = held.get();
                if op.intent != intent {
                    return Err(Error::Conflict);
                }
                root.export = op.grant;
                let out = state
                    .history_exports
                    .get(&op.grant)
                    .map(|old| old.root.clone());
                if op.uploads.is_empty() != out.is_none() {
                    return Err(Error::State);
                }
                Ok((root, key, out))
            }
            Entry::Vacant(slot) => {
                if occupied >= MAX_EXPORTS {
                    return Err(Error::Limit);
                }
                slot.insert(ExportOperation {
                    intent,
                    grant: root.export,
                    uploads: Vec::new(),
                });
                state.save_grant_journal(journal)?;
                self.save(revision, &state)?;
                Ok((root, key, None))
            }
        }
    }
}

impl<S: Store> Client<S> {
    /// Stable separately witnessed source archive binding. Never replace a missing vault with
    /// a new empty one; doing so would silently lose retained history capabilities.
    pub fn archive_vault_id(&self) -> Result<Option<Id>> {
        Ok(self.load()?.1.archive_vault)
    }

    /// Whether the installed authenticated era publishes source archive capabilities.
    pub fn retains_history(&self) -> Result<bool> {
        Ok(self
            .current_history_policy()?
            .is_some_and(|policy| !matches!(policy, Policy::None)))
    }
    /// Authenticated history policy of the locally installed era.
    pub fn current_history_policy(&self) -> Result<Option<Policy>> {
        Ok(self.load()?.1.session.map(|s| s.checkpoint.policy.clone()))
    }

    /// The signed policy's consent range for eras before the current one.
    /// Individual source records still have to qualify when a grant is made.
    pub fn past_history_window(&self) -> Result<Option<HistoryRange>> {
        let (_, state) = self.load()?;
        let Some(session) = state.session.as_ref() else {
            return Ok(None);
        };
        state.ensure_current()?;
        let checkpoint = &session.checkpoint;
        let Some(last_era) = checkpoint.sequence.checked_sub(1) else {
            return Ok(None);
        };
        let first_era = match checkpoint.policy {
            Policy::None | Policy::Window { eras: 0 } => return Ok(None),
            Policy::Window { eras } => checkpoint.sequence.saturating_sub(eras),
            Policy::AllRetained => 0,
        };
        Ok(Some(HistoryRange {
            first_era,
            last_era,
        }))
    }
}
impl<S: Store> Client<S> {
    pub(crate) fn archive_headroom(&self) -> Result<usize> {
        let s = self.load()?.1;
        Ok(s.config
            .limits
            .archive_records
            .saturating_sub(s.archives.len()))
    }
}

impl<S: Store> Client<S> {
    pub(crate) fn archive_item_request(&self, item: &Item) -> Result<Fetch> {
        Ok(self.load()?.1.fetch(item.cap.segment))
    }
    pub(crate) fn receive_archive_item(&mut self, item: &Item, bytes: &[u8]) -> Result<Vec<Event>> {
        let (rev, mut s) = self.load()?;
        let r = Record::decode(bytes)?;
        r.validate(&s.config.group)?;
        let events = s.open_archive_capability(&r, &item.cap)?;
        if s.archive_order.get(&item.cap.segment) != Some(&item.order) {
            return Err(Error::Crypto);
        }
        if !s.archives.contains_key(&item.cap.segment) {
            s.archive_order.remove(&item.cap.segment);
        }
        self.save_events(rev, &s, &events)?;
        Ok(events)
    }
}

impl<S: Store> Client<S> {
    /// Number of retained capabilities awaiting handoff to the bound source vault. Bounded
    /// by Limits::archive_records; source-vault records are counted separately.
    pub fn staged_archive_records(&self) -> Result<usize> {
        Ok(self.load()?.1.archives.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recipient_encryption_does_not_authorize_a_fake_future_admission() {
        let (mut client, _, out) = super::super::tests::pending_genesis_policy(
            MemoryStore::default(),
            Policy::AllRetained,
        );
        super::super::tests::install(&mut client, &out);
        let (_, s) = client.load().unwrap();
        let session = s.session.as_ref().unwrap();
        let proof = s.member_proof(session, &s.identity.id).unwrap();
        let mut root = Root {
            issuer_proof: proof.clone(),
            recipient_proof: proof,
            admission: session.checkpoint.clone(),
            certificate: session.certificate.clone(),
            issuer: s.identity.id,
            recipient: s.identity.id,
            enrollment: s.offer.history_nonce,
            first_era: 0,
            last_era: 0,
            export: crypto::random(),
            count: 0,
            root: None,
            signature: Vec::new(),
        };
        root.admission.sequence += 1;
        root.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"paged history grant/1",
            &root.body(),
        )
        .unwrap();
        let id = root.id();
        let (kem, shared) = crypto::encapsulate(&s.offer.history).unwrap();
        let ctx = args(&[
            &s.config.group,
            &id,
            &root.recipient,
            &root.enrollment,
            &kem,
        ]);
        let cipher =
            crypto::seal_derived(&shared, b"paged history enrollment/1", &ctx, &root.encode())
                .unwrap();
        let env = GrantEnvelope {
            recipient: root.recipient,
            enrollment: root.enrollment,
            kem,
            cipher,
        };
        let r = s
            .recipient_control(
                Record::new(s.config.group, 19, root.admission.id(), id),
                &env.kem,
                &shared,
                &env.encode(),
            )
            .unwrap();
        let before = client.store.load().unwrap().unwrap();
        assert!(matches!(client.receive(&r.encode()), Err(Error::Crypto)));
        assert!(
            before.bytes == client.store.load().unwrap().unwrap().bytes,
            "forged admission queued sync or changed state"
        );
    }
}
