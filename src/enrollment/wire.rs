use super::{EnrollmentRetirement, MemberRecord, PublicationTask};
use crate::{
    identity::RequestProof, AuthorityTransport, Error, Id, JoinRequest, PrivateEnrollment, Result,
    SealedAuthorityTransport,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CoppEM01";
/// Maximum private request/response size before governance encryption.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub(super) const MAX_ITEM_BYTES: usize = (MAX_FRAME_BYTES - 4096) / 2;
const MAX_OFFER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = MAX_OFFER_BYTES * 2 + 1024;

/// Remote mailbox operations. Assignment, admission, root updates, setup approval
/// and membership remain trusted local operations. Publishers can lease only the
/// exact offers in an existing assignment to their authenticated member.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MailboxRequest {
    /// Check whether a signed Space channel still contains every admitted device.
    /// The owner discloses only whether the caller's complete roster matches.
    ConfirmRoster {
        /// Authenticated requesting member, also present in the proposed roster.
        #[serde(with = "id")]
        member: Id,
        /// Sorted exact membership from the endpoint's signed channel head.
        #[serde(with = "ids")]
        members: Vec<Id>,
    },
    /// Fetch one original enrollment record after both members have explicitly
    /// been selected by the owner for private evidence exchange.
    MemberRecord {
        /// Authenticated requesting member.
        #[serde(with = "id")]
        member: Id,
        /// Exact member whose original identity evidence is requested.
        #[serde(with = "id")]
        subject: Id,
    },
    /// Read owner cancellations before any normal enrollment work. Retire locally
    /// and acknowledge each exact job; an excluded offline member blocks no replan.
    Retirements {
        /// Authenticated receiving member.
        #[serde(with = "id")]
        member: Id,
        /// Last ID, or the beginning of a fresh scan.
        #[serde(with = "optional_id")]
        after: Option<Id>,
        /// Maximum count (1..=16); the byte bound may shorten a page.
        limit: usize,
    },
    /// Record local durable retirement, distinct from a successful pool import.
    AcknowledgeRetirement {
        /// Authenticated receiving member.
        #[serde(with = "id")]
        member: Id,
        /// Cancelled job ID.
        #[serde(with = "id")]
        id: Id,
    },
    /// Publish a fresh signed offer for the caller's previously admitted member.
    Publish {
        /// Previously bound Coppice member identity.
        #[serde(with = "id")]
        member: Id,
        /// Exact private offer bytes; old one-use leases are never reset by retries.
        #[serde(with = "bytes")]
        offer: Zeroizing<Vec<u8>>,
    },
    /// Read the caller's private queue. Restart from the beginning to find new
    /// records whose IDs precede an earlier cursor; a page is not a snapshot.
    Pending {
        /// Previously bound Coppice member identity.
        #[serde(with = "id")]
        member: Id,
        /// Last processed ID, or `None` to start a scan.
        #[serde(with = "optional_id")]
        after: Option<Id>,
        /// Maximum items to return (1..=16); the byte budget can shorten the page.
        limit: usize,
    },
    /// Acknowledge only after the local client durably processed this exact item.
    Acknowledge {
        /// Previously bound Coppice member identity.
        #[serde(with = "id")]
        member: Id,
        /// Stable private queue ID, obtained from the authenticated response item.
        #[serde(with = "id")]
        id: Id,
    },
    /// Read unfinished work explicitly assigned to this publisher. Pages are not
    /// snapshots; resume local operation receipts before beginning a fresh scan.
    PublicationTasks {
        /// Authenticated publisher member.
        #[serde(with = "id")]
        member: Id,
        /// Last task ID from an earlier page, or the beginning of a fresh scan.
        #[serde(with = "optional_id")]
        after: Option<Id>,
        /// Maximum task count (1..=16).
        limit: usize,
    },
    /// Lease a contiguous page of the required holders' offers to this job.
    /// An uncertain result is retried with the same job and cursor, never a new ID.
    PublicationOffers {
        /// Authenticated publisher member.
        #[serde(with = "id")]
        member: Id,
        /// Stable owner-assigned job ID.
        #[serde(with = "id")]
        id: Id,
        /// Last required offer holder, or the beginning of the job's offers.
        #[serde(with = "optional_id")]
        after: Option<Id>,
        /// Maximum offer count (1..=8); the byte budget can shorten the page.
        limit: usize,
    },
    /// Durably forward the exact SDK output set after all ciphertext uploads have
    /// completed. Recipient acceptance is a separate, committed import receipt.
    CompletePublication {
        /// Authenticated publisher member.
        #[serde(with = "id")]
        member: Id,
        /// Stable owner-assigned job ID.
        #[serde(with = "id")]
        id: Id,
        /// Exact private delivery items sorted by their required recipient.
        #[serde(with = "byte_list")]
        deliveries: Vec<Zeroizing<Vec<u8>>>,
    },
}
impl MailboxRequest {
    /// Capture an offer without interpreting any protocol key material.
    pub fn publish(offer: &JoinRequest) -> Self {
        Self::Publish {
            member: offer.device_id(),
            offer: Zeroizing::new(offer.to_private_bytes()),
        }
    }
    /// Coppice member whose private mailbox this operation addresses.
    pub fn member(&self) -> Id {
        match self {
            Self::ConfirmRoster { member, .. }
            | Self::MemberRecord { member, .. }
            | Self::Retirements { member, .. }
            | Self::AcknowledgeRetirement { member, .. }
            | Self::Publish { member, .. }
            | Self::Pending { member, .. }
            | Self::Acknowledge { member, .. }
            | Self::PublicationTasks { member, .. }
            | Self::PublicationOffers { member, .. }
            | Self::CompletePublication { member, .. } => *member,
        }
    }
    fn validate(&self) -> Result<()> {
        if self.member() == [0; 32] {
            return Err(Error::Malformed);
        }
        match self {
            Self::ConfirmRoster { member, members }
                if members.is_empty()
                    || members.len() > 128
                    || members.first() == Some(&[0; 32])
                    || members.windows(2).any(|pair| pair[0] >= pair[1])
                    || members.binary_search(member).is_err() =>
            {
                Err(Error::Malformed)
            }
            Self::MemberRecord { subject, .. } if *subject == [0; 32] => Err(Error::Malformed),
            Self::Publish { offer, .. } if offer.is_empty() || offer.len() > MAX_OFFER_BYTES => {
                Err(Error::Limit)
            }
            Self::Retirements { after, limit, .. }
            | Self::Pending { after, limit, .. }
            | Self::PublicationTasks { after, limit, .. }
                if *limit == 0 || *limit > 16 || *after == Some([0; 32]) =>
            {
                Err(Error::Limit)
            }
            Self::AcknowledgeRetirement { id, .. } | Self::Acknowledge { id, .. }
                if *id == [0; 32] =>
            {
                Err(Error::Malformed)
            }
            Self::PublicationOffers {
                id, after, limit, ..
            } if *id == [0; 32] || *after == Some([0; 32]) || *limit == 0 || *limit > 8 => {
                Err(Error::Limit)
            }
            Self::CompletePublication { id, deliveries, .. }
                if *id == [0; 32]
                    || deliveries.is_empty()
                    || deliveries.len() > 128
                    || deliveries
                        .iter()
                        .any(|d| d.is_empty() || d.len() > MAX_OFFER_BYTES) =>
            {
                Err(Error::Limit)
            }
            _ => Ok(()),
        }
    }
    /// Canonical private body to sign with `POST` and `EnrollmentScope::target()`.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Malformed)?);
        if bytes.len() > MAX_BODY_BYTES {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Decode a bounded private body; this does not authorize the caller.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BODY_BYTES {
            return Err(Error::Limit);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        value.validate()?;
        Ok(value)
    }
}

/// Verified response shape, still requiring the receiver's normal Coppice processing.
pub enum MailboxResponse {
    /// The supplied signed roster matches the owner's current managed admissions.
    RosterConfirmed(bool),
    /// Original signed evidence. Verify the device binding against the
    /// independently pinned account statement before using it for attribution.
    MemberRecord(Box<crate::audience::AccountMember>),
    /// Exact owner cancellations for this holder, ordered by job ID.
    Retirements {
        /// Original task and optionally leased offer.
        retirements: Vec<EnrollmentRetirement>,
        /// Continuation cursor, if more were available in this scan.
        next: Option<Id>,
    },
    /// Durable retirement acknowledgment, never a successful pool import.
    RetirementAcknowledged {
        /// Cancelled job ID.
        id: Id,
    },
    /// The offer is durably recorded, including an identical idempotent retry.
    Published,
    /// Private messages for this caller, ordered by stable item ID.
    Pending {
        /// Opaque typed work/delivery. Verify and commit processing before acknowledging.
        items: Vec<PrivateEnrollment>,
        /// Page cursor if more items were available within this scan.
        next: Option<Id>,
    },
    /// The payload is absent and its durable retry tombstone remains.
    Acknowledged,
    /// Authenticated, bounded recipes for this publisher only.
    PublicationTasks {
        /// Owner-assigned tasks ordered by stable ID.
        tasks: Vec<PublicationTask>,
    },
    /// Signed offers in the task's exact required-holder order.
    PublicationOffers {
        /// Exact owner-assigned recipe; compare it with the saved task on every page.
        task: PublicationTask,
        /// Signed offers in required-holder order.
        offers: Vec<JoinRequest>,
        /// Last returned holder if more offers remain.
        next: Option<Id>,
    },
    /// All exact delivery items are durably queued (or already acknowledged).
    PublicationCompleted {
        /// Stable ID of the completed assignment.
        id: Id,
    },
}

/// Build a private frame from an exact signed body. Pass only to a
/// `SealedAuthorityTransport`; never send this frame directly to a public relay.
pub fn request_frame(proof: &RequestProof, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    MailboxRequest::from_bytes(body)?;
    let proof = Zeroizing::new(proof.encode()?);
    if proof.len() > 4096 {
        return Err(Error::Limit);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(16 + proof.len() + body.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(proof.len() as u32).to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(proof.as_bytes());
    out.extend_from_slice(body);
    Ok(out)
}
pub(super) fn recognizes(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}
pub(super) fn decode_frame(bytes: &[u8]) -> Result<(RequestProof, &[u8])> {
    if bytes.len() < 16 || bytes.len() > MAX_FRAME_BYTES || !recognizes(bytes) {
        return Err(Error::Malformed);
    }
    let proof_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let body_len = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
    if proof_len > 4096 || body_len > MAX_BODY_BYTES || bytes.len() != 16 + proof_len + body_len {
        return Err(Error::Limit);
    }
    Ok((
        RequestProof::decode(&bytes[16..16 + proof_len])?,
        &bytes[16 + proof_len..],
    ))
}

/// Send a device-signed operation through an independently owner-pinned sealed
/// transport. A retry needs a fresh proof over the same operation. Sealed transport
/// errors are intentionally indistinguishable; reconcile uncertain results by retry.
/// Before exposing assignments, call `MailboxResponse::verify_group` with the
/// independently protected endpoint group and compare the task on every offer page.
pub fn exchange<T: AuthorityTransport>(
    transport: &mut SealedAuthorityTransport<T>,
    proof: &RequestProof,
    request: &MailboxRequest,
) -> Result<MailboxResponse> {
    let frame = request_frame(proof, &request.to_bytes()?)?;
    let response = Zeroizing::new(transport.exchange(&frame)?);
    MailboxResponse::from_bytes(request, &response)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    #[serde(with = "id")]
    id: Id,
    #[serde(with = "bytes")]
    bytes: Zeroizing<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    #[serde(with = "id")]
    member: Id,
    #[serde(with = "bytes")]
    offer: Zeroizing<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retirement {
    task: PublicationTask,
    offer: Option<Offer>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Response {
    RosterConfirmed {
        matches: bool,
    },
    MemberRecord {
        record: MemberRecord,
    },
    Retirements {
        retirements: Vec<Retirement>,
        #[serde(with = "optional_id")]
        next: Option<Id>,
    },
    RetirementAcknowledged {
        #[serde(with = "id")]
        id: Id,
    },
    Published,
    Pending {
        items: Vec<Item>,
        #[serde(with = "optional_id")]
        next: Option<Id>,
    },
    Acknowledged,
    PublicationTasks {
        tasks: Vec<PublicationTask>,
    },
    PublicationOffers {
        task: PublicationTask,
        offers: Vec<Offer>,
        #[serde(with = "optional_id")]
        next: Option<Id>,
    },
    PublicationCompleted {
        #[serde(with = "id")]
        id: Id,
    },
}
fn encode(value: Response) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&value).map_err(|_| Error::State)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
pub(super) fn published() -> Result<Vec<u8>> {
    encode(Response::Published)
}
pub(super) fn roster_confirmed(matches: bool) -> Result<Vec<u8>> {
    encode(Response::RosterConfirmed { matches })
}
pub(super) fn member_record(record: &MemberRecord) -> Result<Vec<u8>> {
    encode(Response::MemberRecord {
        record: record.clone(),
    })
}
pub(super) fn retirement_acknowledged(id: Id) -> Result<Vec<u8>> {
    encode(Response::RetirementAcknowledged { id })
}
pub(super) fn retirements(items: Vec<EnrollmentRetirement>, limit: usize) -> Result<Vec<u8>> {
    let mut rows = Vec::new();
    let mut size = 1024;
    let mut next = None;
    for item in items {
        let row = Retirement {
            task: item.task,
            offer: item.offer.map(|offer| Offer {
                member: offer.device_id(),
                offer: Zeroizing::new(offer.to_private_bytes()),
            }),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&row).map_err(|_| Error::State)?);
        if rows.len() == limit || size + bytes.len() + 1 > MAX_FRAME_BYTES {
            next = rows.last().map(|r: &Retirement| r.task.id());
            if next.is_none() {
                return Err(Error::Limit);
            }
            break;
        }
        size += bytes.len() + 1;
        rows.push(row);
    }
    encode(Response::Retirements {
        retirements: rows,
        next,
    })
}
pub(super) fn acknowledged() -> Result<Vec<u8>> {
    encode(Response::Acknowledged)
}
pub(super) fn publication_tasks(tasks: Vec<PublicationTask>) -> Result<Vec<u8>> {
    encode(Response::PublicationTasks { tasks })
}
pub(super) fn publication_offers(
    task: PublicationTask,
    offers: Vec<JoinRequest>,
    next: Option<Id>,
) -> Result<Vec<u8>> {
    encode(Response::PublicationOffers {
        task,
        offers: offers
            .into_iter()
            .map(|offer| Offer {
                member: offer.device_id(),
                offer: Zeroizing::new(offer.to_private_bytes()),
            })
            .collect(),
        next,
    })
}
pub(super) fn publication_completed(id: Id) -> Result<Vec<u8>> {
    encode(Response::PublicationCompleted { id })
}
pub(super) fn pending(items: Vec<PrivateEnrollment>, limit: usize) -> Result<Vec<u8>> {
    let mut rows = Vec::new();
    let mut bytes = 1024usize;
    let mut last = None;
    let mut more = false;
    for item in items {
        let data = Zeroizing::new(item.to_private_bytes());
        if rows.len() == limit || bytes + data.len() * 2 + 128 > MAX_FRAME_BYTES {
            more = true;
            break;
        }
        bytes += data.len() * 2 + 128;
        last = Some(item.id());
        rows.push(Item {
            id: item.id(),
            bytes: data,
        });
    }
    if more && rows.is_empty() {
        return Err(Error::Limit);
    }
    encode(Response::Pending {
        items: rows,
        next: if more { last } else { None },
    })
}
impl MailboxResponse {
    /// Validate response kind, item hashes, destination, ordering, count and cursor
    /// against the exact request. Call only after verifying the sealed response.
    pub fn from_bytes(request: &MailboxRequest, bytes: &[u8]) -> Result<Self> {
        request.validate()?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(Error::Limit);
        }
        let response: Response = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        match (request, response) {
            (
                MailboxRequest::AcknowledgeRetirement { id, .. },
                Response::RetirementAcknowledged { id: got },
            ) if *id == got => Ok(Self::RetirementAcknowledged { id: got }),
            (
                MailboxRequest::Retirements {
                    member,
                    after,
                    limit,
                },
                Response::Retirements { retirements, next },
            ) => {
                if retirements.len() > *limit {
                    return Err(Error::Limit);
                }
                let mut last = *after;
                let mut result = Vec::new();
                for row in retirements {
                    row.task.verify_member(row.task.group(), *member)?;
                    if last.is_some_and(|id| row.task.id() <= id) {
                        return Err(Error::Unauthorized);
                    }
                    let offer = row
                        .offer
                        .map(|o| {
                            if o.offer.len() > MAX_OFFER_BYTES {
                                return Err(Error::Limit);
                            }
                            let offer = JoinRequest::from_private_bytes(&o.offer)?;
                            offer.verify(&row.task.group())?;
                            if o.member != *member || offer.device_id() != *member {
                                return Err(Error::Unauthorized);
                            }
                            Ok(offer)
                        })
                        .transpose()?;
                    last = Some(row.task.id());
                    result.push(EnrollmentRetirement {
                        task: row.task,
                        offer,
                    });
                }
                if next.is_some() && (result.is_empty() || next != last) {
                    return Err(Error::Malformed);
                }
                Ok(Self::Retirements {
                    retirements: result,
                    next,
                })
            }
            (MailboxRequest::ConfirmRoster { .. }, Response::RosterConfirmed { matches }) => {
                Ok(Self::RosterConfirmed(matches))
            }
            (MailboxRequest::MemberRecord { subject, .. }, Response::MemberRecord { record }) => {
                if record.offer.len() > MAX_OFFER_BYTES {
                    return Err(Error::Limit);
                }
                let offer = JoinRequest::from_private_bytes(&record.offer)?;
                if offer.device_id() != *subject || record.binding.member != *subject {
                    return Err(Error::Unauthorized);
                }
                Ok(Self::MemberRecord(Box::new(
                    crate::audience::AccountMember {
                        binding: record.binding,
                        offer,
                    },
                )))
            }
            (MailboxRequest::Publish { .. }, Response::Published) => Ok(Self::Published),
            (MailboxRequest::Acknowledge { .. }, Response::Acknowledged) => Ok(Self::Acknowledged),
            (
                MailboxRequest::PublicationTasks {
                    member,
                    after,
                    limit,
                },
                Response::PublicationTasks { tasks },
            ) => {
                if tasks.len() > *limit {
                    return Err(Error::Limit);
                }
                let mut last = *after;
                for task in &tasks {
                    task.validate()?;
                    if task.publisher() != *member || last.is_some_and(|id| task.id() <= id) {
                        return Err(Error::Unauthorized);
                    }
                    last = Some(task.id());
                }
                Ok(Self::PublicationTasks { tasks })
            }
            (
                MailboxRequest::PublicationOffers {
                    member,
                    id,
                    after,
                    limit,
                },
                Response::PublicationOffers { task, offers, next },
            ) => {
                task.validate()?;
                if task.id() != *id || task.publisher() != *member {
                    return Err(Error::Unauthorized);
                }
                let required = task.required_offers()?;
                if after.is_some_and(|id| !required.contains(&id)) {
                    return Err(Error::Unauthorized);
                }
                let start = required.partition_point(|id| after.is_some_and(|after| *id <= after));
                if offers.len() > *limit
                    || offers.len() > required.len() - start
                    || (offers.is_empty() && start < required.len())
                {
                    return Err(Error::Limit);
                }
                let more = start + offers.len() < required.len();
                let expected_next = if more {
                    offers.last().map(|o| o.member)
                } else {
                    None
                };
                if next != expected_next {
                    return Err(Error::Malformed);
                }
                let mut result = Vec::new();
                for (row, holder) in offers.into_iter().zip(&required[start..]) {
                    if row.offer.len() > MAX_OFFER_BYTES {
                        return Err(Error::Limit);
                    }
                    let offer = JoinRequest::from_private_bytes(&row.offer)?;
                    offer.verify(&task.group())?;
                    if row.member != *holder || offer.device_id() != *holder {
                        return Err(Error::Unauthorized);
                    }
                    result.push(offer);
                }
                Ok(Self::PublicationOffers {
                    task,
                    offers: result,
                    next,
                })
            }
            (
                MailboxRequest::CompletePublication { id, .. },
                Response::PublicationCompleted { id: got },
            ) if *id == got => Ok(Self::PublicationCompleted { id: got }),
            (
                MailboxRequest::Pending {
                    member,
                    after,
                    limit,
                },
                Response::Pending { items, next },
            ) => {
                if items.len() > *limit {
                    return Err(Error::Limit);
                }
                let mut last = *after;
                let mut result = Vec::new();
                for item in items {
                    let value = PrivateEnrollment::from_private_bytes(&item.bytes)?;
                    if value.recipient() != *member
                        || value.id() != item.id
                        || last.is_some_and(|a| item.id <= a)
                    {
                        return Err(Error::Unauthorized);
                    }
                    last = Some(item.id);
                    result.push(value);
                }
                if next.is_some() && (result.is_empty() || next != last) {
                    return Err(Error::Malformed);
                }
                Ok(Self::Pending {
                    items: result,
                    next,
                })
            }
            _ => Err(Error::Malformed),
        }
    }
    /// Bind authenticated assignments to the independently protected endpoint.
    /// Call before exposing or executing a recipe, including on a generic client.
    pub fn verify_group(&self, group: Id) -> Result<()> {
        if group == [0; 32] {
            return Err(Error::Malformed);
        }
        let check = |task: &PublicationTask| {
            if task.group() == group {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        };
        match self {
            Self::MemberRecord(record) => {
                if record.binding.group != group {
                    return Err(Error::Unauthorized);
                }
                record.offer.verify(&group)
            }
            Self::Retirements { retirements, .. } => {
                retirements.iter().try_for_each(|r| check(&r.task))
            }
            Self::PublicationTasks { tasks } => tasks.iter().try_for_each(check),
            Self::PublicationOffers { task, .. } => check(task),
            _ => Ok(()),
        }
    }
}

pub(super) mod bytes {
    use super::*;
    pub fn serialize<S: Serializer>(value: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&Zeroizing::new(hex::encode(value)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
        let value = Zeroizing::new(String::deserialize(d)?);
        if value.len() > MAX_ITEM_BYTES * 2
            || value.len() % 2 != 0
            || value
                .bytes()
                .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom("invalid private bytes"));
        }
        hex::decode(value.as_str())
            .map(Zeroizing::new)
            .map_err(|_| serde::de::Error::custom("invalid private bytes"))
    }
}
pub(super) mod id {
    use super::*;
    pub fn serialize<S: Serializer>(value: &Id, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(value))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Id, D::Error> {
        let text = String::deserialize(d)?;
        if text.len() != 64
            || text
                .bytes()
                .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom("invalid identifier"));
        }
        let mut value = [0; 32];
        hex::decode_to_slice(text, &mut value)
            .map_err(|_| serde::de::Error::custom("invalid identifier"))?;
        Ok(value)
    }
}
mod ids {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Value(#[serde(with = "id")] Id);
    pub fn serialize<S: Serializer>(values: &[Id], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_seq(values.iter().copied().map(Value))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Id>, D::Error> {
        Ok(Vec::<Value>::deserialize(d)?
            .into_iter()
            .map(|v| v.0)
            .collect())
    }
}
pub(super) mod byte_list {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Value(#[serde(with = "bytes")] Zeroizing<Vec<u8>>);
    pub fn serialize<S: Serializer>(
        value: &[Zeroizing<Vec<u8>>],
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        #[derive(Serialize)]
        struct Ref<'a>(#[serde(with = "bytes")] &'a [u8]);
        let mut sequence = s.serialize_seq(Some(value.len()))?;
        for bytes in value {
            sequence.serialize_element(&Ref(bytes))?;
        }
        sequence.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Vec<Zeroizing<Vec<u8>>>, D::Error> {
        Ok(Vec::<Value>::deserialize(d)?
            .into_iter()
            .map(|v| v.0)
            .collect())
    }
}
mod optional_id {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Value(#[serde(with = "id")] Id);
    pub fn serialize<S: Serializer>(
        value: &Option<Id>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.map(Value).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<Id>, D::Error> {
        Ok(Option::<Value>::deserialize(d)?.map(|v| v.0))
    }
}
