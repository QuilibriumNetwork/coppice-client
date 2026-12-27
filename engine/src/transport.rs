//! Runtime-independent anonymous service adapters. Protocol bytes remain opaque to hosts.
use crate::{codec::Wire, directory, Fetch, FetchKind, Id, Result};

/// Serve an object or blinded directory-proof request using an opaque indexed object store.
/// The service must validate `request.authorization` before invoking this helper. The callback
/// looks up all records indexed by an identifier or selector; no endpoint key is required.
pub fn answer_fetch(
    request: &Fetch,
    mut lookup: impl FnMut(Id) -> Result<Vec<Vec<u8>>>,
) -> Result<Vec<Vec<u8>>> {
    match request.kind {
        FetchKind::Object | FetchKind::Discovery => lookup(request.selector),
        FetchKind::RosterSearch {
            group,
            root,
            capacity,
            ref candidates,
        } => {
            if request.selector != directory::search_selector(&group, &root, capacity, candidates) {
                return Err(crate::Error::Malformed);
            }
            Ok(vec![directory::search(
                group, root, capacity, candidates, lookup,
            )?
            .encode()])
        }
        FetchKind::RosterProof {
            group,
            root,
            capacity,
            slot,
        } => {
            if request.selector != directory::proof_selector(&group, &root, capacity, slot) {
                return Err(crate::Error::Malformed);
            }
            Ok(vec![directory::assemble(
                group, root, capacity, slot, lookup,
            )?
            .encode()])
        }
    }
}

use crate::{codec::wire_struct, crypto, model::Record, FinalityCertificate, Outbound};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

/// Nonidentifying service bootstrap: shared control authorization and a log trust anchor.
#[derive(Clone)]
pub struct DeliveryConfig {
    /// Opaque group route.
    pub group: Id,
    /// Shared control-store capability; never a device/account token.
    pub control_capability: Id,
    /// Independently pinned finality public key, not a member signing key.
    pub authority_key: Vec<u8>,
}
wire_struct!(DeliveryConfig {
    group,
    control_capability,
    authority_key
});
impl DeliveryConfig {
    /// Export only the local service bootstrap, never endpoint metadata/payload secrets.
    pub fn to_service_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse privately provisioned service bootstrap bytes.
    pub fn from_service_bytes(bytes: &[u8]) -> Result<Self> {
        let config = Self::decode(bytes)?;
        if crate::authority::rotation::valid_anchor(&config.authority_key).is_err() {
            return Err(crate::Error::Malformed);
        }
        Ok(config)
    }
}
/// A finalized, shared live-upload capability. It contains no author credential/signature.
#[derive(Clone)]
pub struct DeliveryRegistration {
    pub(crate) certificate: FinalityCertificate,
    pub(crate) capability: Id,
}
wire_struct!(DeliveryRegistration {
    certificate,
    capability
});
impl DeliveryRegistration {
    /// Opaque wake scope for this finalized delivery era. A wake service can match
    /// arrivals using this identifier without receiving the live upload credential.
    pub fn wake_scope(&self) -> Id {
        wake_scope(&self.certificate.checkpoint, &self.capability)
    }
    /// Encode a ready-to-send nonidentifying service registration.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded service registration; the service verifies finality before acceptance.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
pub(crate) fn wake_scope(checkpoint: &Id, capability: &Id) -> Id {
    crypto::hash(b"delivery wake scope/1", &[checkpoint, capability])
}
/// A mailbox item with a stable, nonwrapping service cursor.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeliveryItem {
    /// Monotonic position in this shared group mailbox.
    pub cursor: u64,
    /// Complete encrypted protocol record.
    pub bytes: Vec<u8>,
}
wire_struct!(DeliveryItem { cursor, bytes });
/// Bounded mailbox page. Process/persist all items before acknowledging the page cursor locally.
#[derive(Clone)]
pub struct DeliveryPage {
    /// Complete records, in increasing cursor order.
    pub items: Vec<DeliveryItem>,
    /// Position after the returned page; may advance past expired records on an empty page.
    pub next_cursor: u64,
}
wire_struct!(DeliveryPage { items, next_cursor });
/// A mailbox page bound to one server-local arrival stream. Offsets are never transferable
/// between replicas; endpoint replay markers remain independent of these scan cursors.
pub struct ScopedDeliveryPage {
    /// Verified local cursor namespace supplied by the transport adapter.
    pub stream: Id,
    /// Bounded encrypted records from that stream.
    pub page: DeliveryPage,
}
wire_struct!(ScopedDeliveryPage { stream, page });
/// Anonymous ciphertext delivery boundary. Every operation is already framed and carries its
/// shared authorization; hosts must not add sender account credentials or identifying headers.
pub trait Transport {
    /// Read the owner's signed certificate held by this delivery replica. A replica
    /// can omit or replay certificates. Endpoints retain their greatest verified head.
    fn published_head(&mut self, _request: &Fetch) -> Result<Option<FinalityCertificate>> {
        Err(crate::Error::State)
    }
    /// Stable identity of this replica's local arrival stream. Never transfer an offset to
    /// another replica. Legacy single-server adapters may return the zero identity.
    fn stream_id(&mut self) -> Result<Id> {
        Ok([0; 32])
    }
    /// Poll with replica-scoped offsets. The default is for a legacy, fixed single endpoint;
    /// replicated/failover transports must bind the response to its authenticated server route.
    fn poll_scoped(
        &mut self,
        mailbox: &Fetch,
        cursors: &std::collections::BTreeMap<Id, u64>,
        limit: usize,
    ) -> Result<ScopedDeliveryPage> {
        Ok(ScopedDeliveryPage {
            stream: [0; 32],
            page: self.poll(mailbox, *cursors.get(&[0; 32]).unwrap_or(&0), limit)?,
        })
    }
    /// Retrieve public owner succession proofs using the shared control capability.
    /// Proofs are verified by the endpoint against its independently pinned preceding owner.
    fn owner_updates(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.fetch(request)
    }
    /// Read up to sixteen signed edges following a locally verified anchor fingerprint.
    /// Legacy adapters may return their bounded existing proof set with no continuation.
    fn owner_update_page(
        &mut self,
        request: &Fetch,
        _previous: Id,
        limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        if limit == 0 || limit > 16 {
            return Err(crate::Error::Limit);
        }
        let updates = self.owner_updates(request)?;
        if updates.len() > limit {
            return Err(crate::Error::Limit);
        }
        Ok(crate::OwnerUpdatePage {
            updates,
            more: false,
        })
    }
    /// Register a finalized live capability, rejecting older/conflicting registrations.
    fn register(&mut self, registration: &DeliveryRegistration) -> Result<()>;
    /// Durably store/index one immutable record and its opaque retention metadata.
    fn put(&mut self, record: &Outbound) -> Result<()>;
    /// Store several records, with one result for each in their order. Records don't rely on
    /// each other's order, so a transport with a slow round trip can send them at the same time.
    /// It may end after a failure; records without a result count as not stored.
    fn put_many(&mut self, records: &[Outbound]) -> Vec<Result<()>> {
        until_failure(records, |record| self.put(record))
    }
    /// Retrieve a bounded object or blinded proof response.
    fn fetch(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>>;
    /// Batched discovery; each input has its own corresponding result vector.
    fn fetch_batch(&mut self, requests: &[Fetch]) -> Result<Vec<Vec<Vec<u8>>>> {
        requests.iter().map(|r| self.fetch(r)).collect()
    }
    /// Read the shared mailbox after a persisted cursor; return at most `limit` records.
    fn poll(&mut self, mailbox: &Fetch, after: u64, limit: usize) -> Result<DeliveryPage>;
}
#[derive(Default)]
struct DeliveryState {
    groups: BTreeMap<Id, DeliveryConfig>,
    owner_edges: BTreeMap<(Id, Id), crate::authority::OwnerEdge>,
    live: BTreeMap<Id, DeliveryRegistration>,
    records: BTreeMap<Id, Outbound>,
    indexes: BTreeMap<Id, BTreeSet<Id>>,
    mailboxes: BTreeMap<Id, Vec<Id>>,
}
/// Thread-safe opaque reference service. It enforces capabilities, immutable IDs, live-capability
/// rotation, batched selectors, proof assembly, mailbox cursors and dependency-preserving GC.
/// Persistent service storage can implement `Transport` with the same ready-to-send types.
#[derive(Clone, Default)]
pub struct MemoryDelivery(Arc<Mutex<DeliveryState>>);
impl MemoryDelivery {
    /// Provision a group through the service's separate administrative/bootstrap channel.
    pub fn register_group(&self, config: DeliveryConfig) -> Result<()> {
        if crate::authority::rotation::valid_anchor(&config.authority_key).is_err() {
            return Err(crate::Error::Malformed);
        }
        let mut s = self.0.lock().map_err(|_| crate::Error::State)?;
        if let Some(old) = s.groups.get(&config.group) {
            if old.control_capability != config.control_capability
                || !crate::authority::rotation::extends(&config.authority_key, &old.authority_key)
            {
                return Err(crate::Error::Conflict);
            }
        }
        let edges = if let Some(old) = s.groups.get(&config.group) {
            crate::authority::OwnerEdge::between(&old.authority_key, &config.authority_key)?
        } else {
            crate::authority::OwnerEdge::initial(&config.authority_key)?
        };
        for edge in &edges {
            if s.owner_edges
                .get(&(config.group, edge.previous))
                .is_some_and(|old| old.bytes != edge.bytes || old.next != edge.next)
            {
                return Err(crate::Error::Conflict);
            }
        }
        for edge in edges {
            s.owner_edges.insert((config.group, edge.previous), edge);
        }
        s.groups.insert(config.group, config);
        Ok(())
    }
    /// Collect unretained ciphertext, preserving the transitive closure of IDs and selectors.
    /// Selectors may be shared era-control/archive buckets; graph cycles are visited only once.
    /// The deployment chooses root records from its explicit retention/expiration policy.
    pub fn retain(&self, roots: &[Id]) -> Result<usize> {
        let mut s = self.0.lock().map_err(|_| crate::Error::State)?;
        let mut pending = roots.to_vec();
        let mut seen = BTreeSet::new();
        let mut keep = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let ids = if s.records.contains_key(&id) {
                vec![id]
            } else {
                s.indexes
                    .get(&id)
                    .map(|ids| ids.iter().copied().collect())
                    .unwrap_or_default()
            };
            for id in ids {
                if keep.insert(id) {
                    pending.extend(s.records[&id].dependencies.iter().copied());
                }
            }
        }
        let before = s.records.len();
        s.records.retain(|id, _| keep.contains(id));
        for ids in s.indexes.values_mut() {
            ids.retain(|id| keep.contains(id));
        }
        Ok(before - s.records.len())
    }
    /// Count stored immutable objects for integration metrics and retention tests.
    pub fn object_count(&self) -> Result<usize> {
        Ok(self
            .0
            .lock()
            .map_err(|_| crate::Error::State)?
            .records
            .len())
    }
    /// Serve a bounded opaque delivery RPC; application hosts forward these bytes unchanged.
    pub fn handle(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        handle_delivery_rpc(self, request)
    }
}
impl DeliveryState {
    fn config_for_capability(&self, capability: &Id) -> Result<&DeliveryConfig> {
        self.groups
            .values()
            .find(|g| &g.control_capability == capability)
            .ok_or(crate::Error::Unauthorized)
    }
    fn lookup(&self, group: Id, selector: Id) -> Vec<Vec<u8>> {
        if let Some(out) = self.records.get(&selector) {
            if Record::decode(&out.bytes).is_ok_and(|r| r.group == group) {
                vec![out.bytes.clone()]
            } else {
                Vec::new()
            }
        } else {
            self.indexes
                .get(&selector)
                .into_iter()
                .flatten()
                .filter_map(|id| {
                    self.records
                        .get(id)
                        .filter(|r| Record::decode(&r.bytes).is_ok_and(|r| r.group == group))
                        .map(|r| r.bytes.clone())
                })
                .collect()
        }
    }
}
impl Transport for MemoryDelivery {
    fn published_head(&mut self, request: &Fetch) -> Result<Option<FinalityCertificate>> {
        let state = self.0.lock().map_err(|_| crate::Error::State)?;
        let group = state.groups.get(&request.selector);
        check_head_query(group, request)?;
        Ok(state
            .live
            .get(&request.selector)
            .map(|r| r.certificate.clone()))
    }
    fn owner_update_page(
        &mut self,
        request: &Fetch,
        previous: Id,
        limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        let s = self.0.lock().map_err(|_| crate::Error::State)?;
        let config = s.config_for_capability(&request.authorization)?;
        validate_owner_query(config, request)?;
        crate::authority::owner_edge_page(
            |at| Ok(s.owner_edges.get(&(config.group, at)).cloned()),
            previous,
            limit,
        )
    }
    fn owner_updates(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>> {
        let s = self.0.lock().map_err(|_| crate::Error::State)?;
        let config = s.config_for_capability(&request.authorization)?;
        validate_owner_query(config, request)?;
        crate::authority::rotation::transitions(&config.authority_key)
    }
    fn register(&mut self, registration: &DeliveryRegistration) -> Result<()> {
        let mut s = self.0.lock().map_err(|_| crate::Error::State)?;
        let group = registration.certificate.group;
        let config = s.groups.get(&group).ok_or(crate::Error::Unauthorized)?;
        registration
            .certificate
            .verify(&config.authority_key, &group)?;
        if crypto::hash(b"live delivery capability", &[&registration.capability])
            != registration.certificate.delivery_commit
        {
            return Err(crate::Error::Unauthorized);
        }
        if let Some(old) = s.live.get(&group) {
            if registration.certificate.sequence < old.certificate.sequence
                || (registration.certificate.sequence == old.certificate.sequence
                    && registration.certificate.checkpoint != old.certificate.checkpoint)
            {
                return Err(crate::Error::Conflict);
            }
        }
        s.live.insert(group, registration.clone());
        Ok(())
    }
    fn put(&mut self, out: &Outbound) -> Result<()> {
        let record = Record::decode(&out.bytes)?;
        record.validate(&record.group)?;
        if out.id != record.id() || out.dependencies.len() > 8192 {
            return Err(crate::Error::Malformed);
        }
        let mut s = self.0.lock().map_err(|_| crate::Error::State)?;
        let config = s
            .groups
            .get(&record.group)
            .ok_or(crate::Error::Unauthorized)?;
        if out.mailbox.is_some_and(|mailbox| {
            mailbox != crypto::hash(b"shared inbox", &[&config.control_capability])
        }) {
            return Err(crate::Error::Unauthorized);
        }
        if let Some(old) = s.records.get(&out.id) {
            if old.to_bytes() != out.to_bytes() {
                return Err(crate::Error::Conflict);
            }
            return Ok(());
        }
        if [3, 4, 7].contains(&record.kind) {
            let live = s
                .live
                .get(&record.group)
                .ok_or(crate::Error::Unauthorized)?;
            if live.capability != out.authorization || live.certificate.checkpoint != record.era {
                return Err(crate::Error::Unauthorized);
            }
        } else if config.control_capability != out.authorization {
            return Err(crate::Error::Unauthorized);
        }
        if record.kind == 24 {
            let mut updated = config.clone();
            updated.apply_owner_record(&record)?;
            let edges = crate::authority::OwnerEdge::between(
                &config.authority_key,
                &updated.authority_key,
            )?;
            for edge in edges {
                s.owner_edges.insert((record.group, edge.previous), edge);
            }
            s.groups.insert(record.group, updated);
        }
        let selector = out.selector;
        let mailbox = out.mailbox;
        let retention = out.retention;
        s.records.insert(out.id, out.clone());
        s.indexes.entry(selector).or_default().insert(out.id);
        if let Some(bucket) = retention {
            s.indexes.entry(bucket).or_default().insert(out.id);
        }
        if let Some(mailbox) = mailbox {
            s.mailboxes.entry(mailbox).or_default().push(out.id);
        }
        Ok(())
    }
    fn fetch(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>> {
        let s = self.0.lock().map_err(|_| crate::Error::State)?;
        let config = s.config_for_capability(&request.authorization)?;
        if let FetchKind::RosterProof { group, .. } | FetchKind::RosterSearch { group, .. } =
            request.kind
        {
            if group != config.group {
                return Err(crate::Error::Unauthorized);
            }
        }
        let result = answer_fetch(request, |id| Ok(s.lookup(config.group, id)))?;
        let total: usize = result.iter().map(|b| b.len()).sum();
        if result.len() > 4096 || total > crate::codec::MAX_WIRE {
            return Err(crate::Error::Limit);
        }
        Ok(result)
    }
    fn fetch_batch(&mut self, requests: &[Fetch]) -> Result<Vec<Vec<Vec<u8>>>> {
        if requests.len() > 256 {
            return Err(crate::Error::Limit);
        }
        let mut bytes = 8usize;
        requests
            .iter()
            .map(|r| {
                let result = self.fetch(r)?;
                bytes = bytes
                    .checked_add(8 + result.iter().map(|b| 8 + b.len()).sum::<usize>())
                    .ok_or(crate::Error::Limit)?;
                if bytes > crate::codec::MAX_WIRE {
                    return Err(crate::Error::Limit);
                }
                Ok(result)
            })
            .collect()
    }
    fn poll(&mut self, mailbox: &Fetch, after: u64, limit: usize) -> Result<DeliveryPage> {
        if limit == 0 || limit > 256 {
            return Err(crate::Error::Limit);
        }
        let s = self.0.lock().map_err(|_| crate::Error::State)?;
        let config = s.config_for_capability(&mailbox.authorization)?;
        if mailbox.kind != FetchKind::Object
            || mailbox.selector != crypto::hash(b"shared inbox", &[&config.control_capability])
        {
            return Err(crate::Error::Unauthorized);
        }
        let ids = s
            .mailboxes
            .get(&mailbox.selector)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if after > ids.len() as u64 {
            return Err(crate::Error::Conflict);
        }
        let mut items = Vec::new();
        let mut next = after;
        let mut bytes = 16usize;
        for (index, id) in ids.iter().enumerate().skip(after as usize) {
            if let Some(out) = s.records.get(id) {
                if bytes + 16 + out.bytes.len() > crate::codec::MAX_WIRE {
                    break;
                }
                bytes += 16 + out.bytes.len();
            }
            next = (index as u64).checked_add(1).ok_or(crate::Error::Limit)?;
            if let Some(out) = s.records.get(id) {
                items.push(DeliveryItem {
                    cursor: next,
                    bytes: out.bytes.clone(),
                });
                if items.len() == limit {
                    break;
                }
            }
        }
        Ok(DeliveryPage {
            items,
            next_cursor: next,
        })
    }
}
pub(crate) fn check_head_query(config: Option<&DeliveryConfig>, request: &Fetch) -> Result<()> {
    let config = config.ok_or(crate::Error::Unauthorized)?;
    if !matches!(request.kind, FetchKind::Object)
        || request.selector != config.group
        || request.authorization != config.control_capability
    {
        return Err(crate::Error::Unauthorized);
    }
    Ok(())
}
pub(crate) fn handle_delivery_rpc<T: Transport>(
    transport: &mut T,
    request: &[u8],
) -> Result<Vec<u8>> {
    let frame = DeliveryFrame::decode(crate::codec::rpc_decode(request)?)?;
    let response = match frame.kind {
        9 => Ok(transport
            .published_head(&Fetch::decode(&frame.body)?)?
            .encode()),
        0 => {
            transport.register(&DeliveryRegistration::decode(&frame.body)?)?;
            Ok(Vec::new())
        }
        1 => {
            transport.put(&Outbound::from_bytes(&frame.body)?)?;
            Ok(Vec::new())
        }
        2 => {
            let responses = transport.fetch(&Fetch::decode(&frame.body)?)?;
            Ok(responses.encode())
        }
        3 => {
            let query = PollQuery::decode(&frame.body)?;
            Ok(transport
                .poll(&query.mailbox, query.after, query.limit as usize)?
                .encode())
        }
        6 => {
            let q = ScopedPollQuery::decode(&frame.body)?;
            if q.cursors.len() > 64 {
                return Err(crate::Error::Limit);
            }
            let stream = transport.stream_id()?;
            let key = stream_key(&q.route, &stream);
            Ok(ScopedDeliveryPage {
                stream,
                page: transport.poll(
                    &q.mailbox,
                    *q.cursors.get(&key).unwrap_or(&0),
                    q.limit as usize,
                )?,
            }
            .encode())
        }
        8 => {
            let query = OwnerPageQuery::decode(&frame.body)?;
            Ok(transport
                .owner_update_page(&query.request, query.previous, query.limit as usize)?
                .encode())
        }
        7 => Ok(transport
            .owner_updates(&Fetch::decode(&frame.body)?)?
            .encode()),
        5 => Ok(transport.stream_id()?.encode()),
        4 => Ok(transport
            .fetch_batch(&Vec::<Fetch>::decode(&frame.body)?)?
            .encode()),
        _ => Err(crate::Error::Malformed),
    }?;
    crate::codec::rpc_encode(&response)
}
struct DeliveryFrame {
    kind: u8,
    body: Vec<u8>,
}
wire_struct!(DeliveryFrame { kind, body });
struct ScopedPollQuery {
    mailbox: Fetch,
    cursors: std::collections::BTreeMap<Id, u64>,
    limit: u32,
    route: Id,
}
wire_struct!(ScopedPollQuery {
    mailbox,
    cursors,
    limit,
    route
});
fn stream_key(route: &Id, stream: &Id) -> Id {
    crypto::hash(b"delivery server stream", &[route, stream])
}
struct PollQuery {
    mailbox: Fetch,
    after: u64,
    limit: u32,
}
wire_struct!(PollQuery {
    mailbox,
    after,
    limit
});
/// Opaque anonymous request/response transport for a remote ciphertext service.
pub trait DeliveryTransport {
    /// Host-derived authenticated server identity (for libp2p: hash of the remote server PeerId).
    /// Never derive this from a group member or from an unauthenticated server response.
    /// Fixed single-endpoint adapters may retain the zero default; `ReplicatedDelivery`
    /// rejects it because failover requires an explicitly authenticated route.
    fn server_identity(&self) -> Id {
        [0; 32]
    }
    /// Send bytes without adding member/account authentication and return the bounded response.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>>;
    /// Send independent requests, preferably at the same time, with one result for each in their
    /// order. It may end after a failure.
    fn exchange_many(&mut self, requests: &[Vec<u8>]) -> Vec<Result<Vec<u8>>> {
        until_failure(requests, |request| self.exchange(request))
    }
}
fn until_failure<T, R>(items: &[T], mut each: impl FnMut(&T) -> Result<R>) -> Vec<Result<R>> {
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        results.push(each(item));
        if results.last().is_some_and(Result::is_err) {
            break;
        }
    }
    results
}
/// Runtime-independent RPC adapter for an HTTP, QUIC, relay or other anonymous delivery channel.
pub struct RemoteDelivery<T: DeliveryTransport> {
    transport: T,
}
impl<T: DeliveryTransport> RemoteDelivery<T> {
    /// Wrap a transport that already supplies the deployment's source-IP hiding.
    pub fn new(transport: T) -> Self {
        Self { transport }
    }
    fn call<R: Wire>(&mut self, kind: u8, body: Vec<u8>) -> Result<R> {
        let response = self.transport.exchange(&crate::codec::rpc_encode(
            &DeliveryFrame { kind, body }.encode(),
        )?)?;
        R::decode(crate::codec::rpc_decode(&response)?)
    }
    fn unit(&mut self, kind: u8, body: Vec<u8>) -> Result<()> {
        let result = self.transport.exchange(&crate::codec::rpc_encode(
            &DeliveryFrame { kind, body }.encode(),
        )?)?;
        Self::nothing(&result)
    }
    fn nothing(result: &[u8]) -> Result<()> {
        if crate::codec::rpc_decode(result)?.is_empty() {
            Ok(())
        } else {
            Err(crate::Error::Malformed)
        }
    }
}
impl<T: DeliveryTransport> Transport for RemoteDelivery<T> {
    fn published_head(&mut self, request: &Fetch) -> Result<Option<FinalityCertificate>> {
        self.call(9, request.encode())
    }
    fn owner_update_page(
        &mut self,
        request: &Fetch,
        previous: Id,
        limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        if limit == 0 || limit > 16 {
            return Err(crate::Error::Limit);
        }
        self.call(
            8,
            OwnerPageQuery {
                request: request.clone(),
                previous,
                limit: limit as u32,
            }
            .encode(),
        )
    }
    fn owner_updates(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.call(7, request.encode())
    }
    fn stream_id(&mut self) -> Result<Id> {
        self.call(5, Vec::new())
    }
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        self.unit(0, r.encode())
    }
    fn put(&mut self, r: &Outbound) -> Result<()> {
        self.unit(1, r.to_bytes())
    }
    fn put_many(&mut self, records: &[Outbound]) -> Vec<Result<()>> {
        let requests: Result<Vec<_>> = records
            .iter()
            .map(|r| {
                crate::codec::rpc_encode(
                    &DeliveryFrame {
                        kind: 1,
                        body: r.to_bytes(),
                    }
                    .encode(),
                )
            })
            .collect();
        match requests {
            Ok(requests) => self
                .transport
                .exchange_many(&requests)
                .into_iter()
                .map(|result| Self::nothing(&result?))
                .collect(),
            Err(e) => vec![Err(e)],
        }
    }
    fn fetch(&mut self, r: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.call(2, r.encode())
    }
    fn fetch_batch(&mut self, r: &[Fetch]) -> Result<Vec<Vec<Vec<u8>>>> {
        if r.len() > 256 {
            return Err(crate::Error::Limit);
        }
        self.call(4, r.to_vec().encode())
    }
    fn poll(&mut self, m: &Fetch, a: u64, l: usize) -> Result<DeliveryPage> {
        if l == 0 || l > 256 {
            return Err(crate::Error::Limit);
        }
        self.call(
            3,
            PollQuery {
                mailbox: m.clone(),
                after: a,
                limit: l as u32,
            }
            .encode(),
        )
    }
}

/// Remote delivery adapter for independently run replicas. Scoped polling uses one RPC,
/// survives failover/load balancing, and prevents one server from poisoning another's cursor.
pub struct ReplicatedDelivery<T: DeliveryTransport> {
    inner: RemoteDelivery<T>,
}
impl<T: DeliveryTransport> ReplicatedDelivery<T> {
    /// Use a host that binds `server_identity` to the actual request/response peer.
    pub fn new(transport: T) -> Self {
        Self {
            inner: RemoteDelivery::new(transport),
        }
    }
}
impl<T: DeliveryTransport> Transport for ReplicatedDelivery<T> {
    fn published_head(&mut self, request: &Fetch) -> Result<Option<FinalityCertificate>> {
        self.inner.published_head(request)
    }
    fn owner_update_page(
        &mut self,
        request: &Fetch,
        previous: Id,
        limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        self.inner.owner_update_page(request, previous, limit)
    }
    fn owner_updates(&mut self, request: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.inner.owner_updates(request)
    }
    fn stream_id(&mut self) -> Result<Id> {
        let route = self.inner.transport.server_identity();
        if route == [0; 32] {
            return Err(crate::Error::Unauthorized);
        }
        let raw: Id = self.inner.call(5, Vec::new())?;
        if route != self.inner.transport.server_identity() {
            return Err(crate::Error::Conflict);
        }
        Ok(stream_key(&route, &raw))
    }
    fn poll_scoped(
        &mut self,
        mailbox: &Fetch,
        cursors: &std::collections::BTreeMap<Id, u64>,
        limit: usize,
    ) -> Result<ScopedDeliveryPage> {
        if limit == 0 || limit > 256 || cursors.len() > 64 {
            return Err(crate::Error::Limit);
        }
        let route = self.inner.transport.server_identity();
        if route == [0; 32] {
            return Err(crate::Error::Unauthorized);
        }
        let mut reply: ScopedDeliveryPage = self.inner.call(
            6,
            ScopedPollQuery {
                mailbox: mailbox.clone(),
                cursors: cursors.clone(),
                limit: limit as u32,
                route,
            }
            .encode(),
        )?;
        if route != self.inner.transport.server_identity() {
            return Err(crate::Error::Conflict);
        }
        reply.stream = stream_key(&route, &reply.stream);
        Ok(reply)
    }
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        self.inner.register(r)
    }
    fn put(&mut self, r: &Outbound) -> Result<()> {
        self.inner.put(r)
    }
    fn put_many(&mut self, records: &[Outbound]) -> Vec<Result<()>> {
        self.inner.put_many(records)
    }
    fn fetch(&mut self, r: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.inner.fetch(r)
    }
    fn fetch_batch(&mut self, r: &[Fetch]) -> Result<Vec<Vec<Vec<u8>>>> {
        self.inner.fetch_batch(r)
    }
    fn poll(&mut self, r: &Fetch, after: u64, limit: usize) -> Result<DeliveryPage> {
        self.inner.poll(r, after, limit)
    }
}

pub(crate) fn validate_owner_query(config: &DeliveryConfig, request: &Fetch) -> Result<()> {
    if request.kind != FetchKind::Object
        || request.selector != crypto::hash(b"owner succession retention", &[&config.group])
    {
        return Err(crate::Error::Unauthorized);
    }
    Ok(())
}
impl DeliveryConfig {
    pub(crate) fn apply_owner_record(&mut self, record: &Record) -> Result<()> {
        if record.kind != 24 || record.group != self.group || record.magic != *b"CoppR4D2" {
            return Err(crate::Error::Malformed);
        }
        let proof = crate::OwnerTransition::from_bytes(&record.first)?;
        if record.key != proof.id() {
            return Err(crate::Error::Crypto);
        }
        if !crate::authority::rotation::known_transition(&self.authority_key, proof.id())? {
            self.authority_key = proof.next_anchor(&self.authority_key)?;
        }
        Ok(())
    }
}

struct OwnerPageQuery {
    request: Fetch,
    previous: Id,
    limit: u32,
}
wire_struct!(OwnerPageQuery {
    request,
    previous,
    limit
});
