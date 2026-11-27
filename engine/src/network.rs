//! Optional libp2p reference host. Servers relay ciphertext; their transport identities never
//! authorize Coppice membership. Run synchronous endpoint adapters on a blocking worker.
use crate::{
    crypto, Announcement, DeliveryConfig, DeliveryTransport, Error, Id, QuotaAdmission,
    ReplicaLimits, ReplicaNetwork, ReplicaServer, ReplicaStore, Result, SqliteReplicaStore,
    CHUNK_BYTES, REPLICA_GOSSIP_TOPIC, REPLICA_REQUEST_PROTOCOL,
};
use async_trait::async_trait;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    core::transport::ListenerId,
    gossipsub, identify, identity, mdns, request_response as rr,
    swarm::{NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, StreamProtocol, SwarmBuilder, Transport as _,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    sync::{mpsc as sync, Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

/// Client-facing opaque delivery protocol. This is distinct from public server repair.
pub const DELIVERY_PROTOCOL: &str = "/coppice/delivery/1";
/// End-to-end encrypted owner RPCs. Relays route opaque bytes without owner capabilities.
pub const GOVERNANCE_PROTOCOL: &str = "/coppice/governance/1";
const RPC_MAX: usize = 8 * 1024 * 1024;
const QUEUE: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(15);
fn err(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}
fn stopped() -> Error {
    Error::Storage("relay host stopped or request timed out".into())
}

#[derive(Clone, Default)]
struct Codec;
#[derive(Clone, Debug)]
struct Request {
    protocol: StreamProtocol,
    bytes: Vec<u8>,
}
#[derive(Clone, Debug)]
struct Reply {
    ok: bool,
    bytes: Vec<u8>,
}
fn bound(protocol: &str, response: bool) -> usize {
    if protocol == REPLICA_REQUEST_PROTOCOL {
        if response {
            CHUNK_BYTES + 256
        } else {
            256
        }
    } else {
        RPC_MAX
    }
}
async fn read_frame<T: AsyncRead + Unpin + Send>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let mut n = [0; 4];
    io.read_exact(&mut n).await?;
    let n = u32::from_be_bytes(n) as usize;
    if n > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Coppice frame",
        ));
    }
    let mut b = vec![0; n];
    io.read_exact(&mut b).await?;
    Ok(b)
}
async fn write_frame<T: AsyncWrite + Unpin + Send>(
    io: &mut T,
    b: &[u8],
    max: usize,
) -> io::Result<()> {
    if b.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Coppice frame",
        ));
    }
    io.write_all(&(b.len() as u32).to_be_bytes()).await?;
    io.write_all(b).await?;
    io.close().await
}
#[async_trait]
impl rr::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = Request;
    type Response = Reply;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        p: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Request> {
        Ok(Request {
            protocol: p.clone(),
            bytes: read_frame(io, bound(p.as_ref(), false)).await?,
        })
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        p: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Reply> {
        let mut status = [0];
        io.read_exact(&mut status).await?;
        if status[0] > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid response status",
            ));
        }
        let bytes = read_frame(io, bound(p.as_ref(), true)).await?;
        if status[0] == 1 && !bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid failure frame",
            ));
        }
        Ok(Reply {
            ok: status[0] == 0,
            bytes,
        })
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        p: &StreamProtocol,
        io: &mut T,
        r: Request,
    ) -> io::Result<()> {
        if p != &r.protocol {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "wrong protocol",
            ));
        }
        write_frame(io, &r.bytes, bound(p.as_ref(), false)).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        p: &StreamProtocol,
        io: &mut T,
        r: Reply,
    ) -> io::Result<()> {
        io.write_all(&[u8::from(!r.ok)]).await?;
        write_frame(io, &r.bytes, bound(p.as_ref(), true)).await
    }
}
#[derive(NetworkBehaviour)]
struct Behaviour {
    repairs: rr::Behaviour<Codec>,
    delivery: rr::Behaviour<Codec>,
    governance: rr::Behaviour<Codec>,
    gossip: gossipsub::Behaviour,
    identify: identify::Behaviour,
    mdns: libp2p::swarm::behaviour::toggle::Toggle<mdns::tokio::Behaviour>,
    limits: libp2p::connection_limits::Behaviour,
}
type Answer = sync::SyncSender<Result<Vec<u8>>>;
enum Command {
    Exchange {
        peer: PeerId,
        protocol: StreamProtocol,
        bytes: Vec<u8>,
        reply: Answer,
    },
    Publish {
        bytes: Vec<u8>,
        reply: Answer,
    },
    Dial(Multiaddr),
    GovernanceResponse {
        channel: rr::ResponseChannel<Reply>,
        value: Reply,
    },
    Response {
        channel: rr::ResponseChannel<Reply>,
        value: Reply,
        repair: bool,
    },
    OwnerForward(Option<PeerId>),
    OwnerRoute(Id, Option<PeerId>, tokio::sync::oneshot::Sender<Result<()>>),
    Configure(DeliveryConfig, Answer),
    Probe(Answer),
    Stop,
}
enum Work {
    Client(Vec<u8>, rr::ResponseChannel<Reply>),
    Local(Vec<u8>, Answer),
    Configure(DeliveryConfig, Answer),
    Probe(Answer),
    Announcement(PeerId, Vec<u8>),
    Maintain(Vec<PeerId>),
}
struct ReadWork {
    bytes: Vec<u8>,
    channel: rr::ResponseChannel<Reply>,
}
enum GovernanceAnswer {
    Local(Answer),
    Forward(rr::ResponseChannel<Reply>),
}
struct OwnerWork {
    bytes: Vec<u8>,
    answer: GovernanceAnswer,
}
struct GovernanceRouter {
    local: Option<Id>,
    forward: Option<PeerId>,
    routes: BTreeMap<Id, PeerId>,
    pending: BTreeMap<rr::OutboundRequestId, GovernanceAnswer>,
}
fn answer_governance(answer: GovernanceAnswer, response: Reply, behaviour: &mut Behaviour) {
    match answer {
        GovernanceAnswer::Local(tx) => {
            let _ = tx.send(if response.ok {
                Ok(response.bytes)
            } else {
                Err(Error::Unauthorized)
            });
        }
        GovernanceAnswer::Forward(channel) => {
            let _ = behaviour.governance.send_response(channel, response);
        }
    }
}
impl GovernanceRouter {
    fn dispatch(
        &mut self,
        mut request: Request,
        answer: GovernanceAnswer,
        jobs: &sync::SyncSender<OwnerWork>,
        behaviour: &mut Behaviour,
    ) {
        if request.bytes.len() < 33 || request.bytes.len() > RPC_MAX || request.bytes[32] > 1 {
            answer_governance(answer, reply(Err(Error::Malformed)), behaviour);
            return;
        }
        let route: Id = request.bytes[..32].try_into().expect("bounded route");
        if Some(route) == self.local {
            if let Err(sync::TrySendError::Full(job) | sync::TrySendError::Disconnected(job)) = jobs
                .try_send(OwnerWork {
                    bytes: request.bytes[33..].to_vec(),
                    answer,
                })
            {
                answer_governance(job.answer, reply(Err(Error::Limit)), behaviour);
            }
        } else if let Some(peer) = self
            .routes
            .get(&route)
            .copied()
            .or(self.forward)
            .filter(|_| request.bytes[32] == 0 && self.pending.len() < QUEUE)
        {
            request.bytes[32] = 1;
            let id = behaviour.governance.send_request(&peer, request);
            self.pending.insert(id, answer);
        } else {
            answer_governance(answer, reply(Err(Error::Unauthorized)), behaviour);
        }
    }
}
/// Explicit local ciphertext retention policy. Servers choose their own roots/horizon;
/// this never revokes copied capabilities or commands deletion at another server.
#[derive(Clone)]
pub struct RelayRetention {
    /// Locally provisioned group.
    pub group: Id,
    /// Ciphertext/selector/shared-cohort roots whose dependency closure is retained.
    pub roots: Vec<Id>,
    /// Minimum local first-acceptance age in seconds before unrooted data is collectible.
    pub minimum_age: u64,
}
/// Server options. Bootstrap addresses describe servers, never member devices.
pub struct RelayOptions {
    /// Persistent local ciphertext database.
    pub database: PathBuf,
    /// Listen addresses; use loopback for tests and explicitly select public deployment binds.
    pub listen: Vec<Multiaddr>,
    /// Initial server addresses, preferably including `/p2p/<PeerId>`.
    pub bootstrap: Vec<Multiaddr>,
    /// Enable LAN server discovery. It advertises the server, not endpoint identities.
    pub mdns: bool,
    /// Local groups to repair and privately provision for client retrieval.
    pub groups: Vec<DeliveryConfig>,
    /// Bounded local object storage.
    pub limits: ReplicaLimits,
    /// Interval for anti-entropy and durable gossip retries.
    pub maintenance_interval: Duration,
    /// Optional owner endpoint for sealed governance forwarding. This is a routing hint,
    /// not a trusted key: clients independently authenticate the owner's encrypted replies.
    pub owner_forward: Option<PeerId>,
    /// Per-owner opaque routing hints. No private owner key or authorization is stored here.
    pub owner_routes: BTreeMap<Id, PeerId>,
    /// Optional collection policies, run during maintenance. Empty disables collection.
    pub retention: Vec<RelayRetention>,
}
impl RelayOptions {
    /// Conservative defaults: loopback, no LAN discovery, no group capabilities.
    pub fn new(database: impl Into<PathBuf>) -> Self {
        Self {
            database: database.into(),
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().expect("constant address")],
            bootstrap: Vec::new(),
            mdns: false,
            groups: Vec::new(),
            limits: ReplicaLimits::default(),
            maintenance_interval: Duration::from_secs(10),
            owner_forward: None,
            owner_routes: BTreeMap::new(),
            retention: Vec::new(),
        }
    }
}
/// Cloneable running host. Dropping clones does not stop it; call `shutdown` deliberately.
#[derive(Clone)]
pub struct RelayHandle {
    commands: mpsc::Sender<Command>,
    peer: PeerId,
    listeners: Arc<Mutex<Vec<Listener>>>,
}
struct Listener {
    id: ListenerId,
    addresses: Vec<Multiaddr>,
}
impl RelayHandle {
    /// Authenticated transport identity of this server; it is not membership authority.
    pub fn peer_id(&self) -> PeerId {
        self.peer
    }
    /// Currently active listen addresses, with this server's PeerId appended for dialing.
    pub fn listen_addresses(&self) -> Result<Vec<Multiaddr>> {
        Ok(self
            .listeners
            .lock()
            .map_err(|_| Error::State)?
            .iter()
            .flat_map(|listener| listener.addresses.iter().cloned())
            .collect())
    }
    /// Every configured listener must advertise an address. A wildcard listener can
    /// advertise several interfaces, so address count is not listener readiness.
    pub fn listeners_ready(&self) -> Result<bool> {
        let listeners = self.listeners.lock().map_err(|_| Error::State)?;
        Ok(!listeners.is_empty() && listeners.iter().all(|l| !l.addresses.is_empty()))
    }
    /// Dial a permissionless server address; progress is driven by the running swarm task.
    pub async fn dial(&self, address: Multiaddr) -> Result<()> {
        self.commands
            .send(Command::Dial(address))
            .await
            .map_err(|_| stopped())
    }
    /// Change the untrusted owner forwarding hint after handoff without restarting the relay.
    /// Dial/provision the successor server separately. Signed contacts and sealed replies
    /// determine authority; this administrative routing hint grants no protocol permission.
    pub async fn set_owner_forward(&self, peer: Option<PeerId>) -> Result<()> {
        self.commands
            .send(Command::OwnerForward(peer))
            .await
            .map_err(|_| stopped())
    }
    /// Install/remove an administrative route hint. Sealed owner proofs remain mandatory.
    pub async fn set_owner_route(&self, route: Id, peer: Option<PeerId>) -> Result<()> {
        if route == [0; 32] {
            return Err(Error::Malformed);
        }
        let (answer, result) = tokio::sync::oneshot::channel();
        self.commands
            .send(Command::OwnerRoute(route, peer, answer))
            .await
            .map_err(|_| stopped())?;
        tokio::time::timeout(TIMEOUT, result)
            .await
            .map_err(|_| stopped())?
            .map_err(|_| stopped())?
    }
    /// Provision a delivery configuration on the writer, durably and without member secrets.
    /// Run on a blocking worker; this is an operator API, not an unauthenticated client RPC.
    pub fn configure_group(&self, config: DeliveryConfig) -> Result<()> {
        self.call(|reply| Command::Configure(config, reply))
            .map(|_| ())
    }
    /// Probe the actual persistent writer, including its arrival stream and storage usage.
    pub fn status(&self) -> Result<RelayStatus> {
        let bytes = self.call(Command::Probe)?;
        if bytes.len() != 48 {
            return Err(Error::Malformed);
        }
        Ok(RelayStatus {
            stream: bytes[..32].try_into().map_err(|_| Error::Malformed)?,
            objects: u64::from_be_bytes(bytes[32..40].try_into().map_err(|_| Error::Malformed)?),
            bytes: u64::from_be_bytes(bytes[40..].try_into().map_err(|_| Error::Malformed)?),
        })
    }
    /// Stop this host and release its writer/reader workers and pending requests.
    pub async fn shutdown(&self) -> Result<()> {
        self.commands
            .send(Command::Stop)
            .await
            .map_err(|_| stopped())
    }
    /// Bind an endpoint RPC adapter to a specific authenticated remote server.
    pub fn delivery(&self, peer: PeerId) -> Libp2pDelivery {
        Libp2pDelivery {
            host: self.clone(),
            peer,
        }
    }
    /// Route sealed owner RPCs through an arbitrary server. Wrap this with
    /// `SealedAuthorityTransport` using the independently pinned owner contact.
    pub fn governance(&self, relay: PeerId, route: Id) -> Libp2pGovernance {
        Libp2pGovernance {
            host: self.clone(),
            relay,
            route,
        }
    }
    fn call(&self, build: impl FnOnce(Answer) -> Command) -> Result<Vec<u8>> {
        let (tx, rx) = sync::sync_channel(1);
        // Bounded nonblocking enqueue works on arbitrary blocking workers; queue pressure
        // is explicit and cannot indefinitely stall shutdown.
        self.commands
            .try_send(build(tx))
            .map_err(|_| Error::Limit)?;
        rx.recv_timeout(TIMEOUT + Duration::from_secs(1))
            .map_err(|_| stopped())?
    }
}
/// Durable relay status; it contains no group capability or endpoint identity.
pub struct RelayStatus {
    /// Replica-local arrival stream, stable over ordinary restart.
    pub stream: Id,
    /// Number of retained publications.
    pub objects: u64,
    /// Canonical retained object bytes.
    pub bytes: u64,
}
/// Synchronous `DeliveryTransport` backed by the asynchronous libp2p host. Run Driver calls
/// in `spawn_blocking` or a dedicated endpoint worker, never on the swarm event-loop thread.
pub struct Libp2pDelivery {
    host: RelayHandle,
    peer: PeerId,
}
/// Opaque governance relay transport. It has no owner/member secret keys and must be wrapped
/// with `SealedAuthorityTransport`; plaintext private RPCs are rejected by the owner endpoint.
pub struct Libp2pGovernance {
    host: RelayHandle,
    relay: PeerId,
    route: Id,
}
impl crate::AuthorityTransport for Libp2pGovernance {
    fn owner_route_changed(&mut self, route: Id) -> Result<()> {
        self.route = route;
        Ok(())
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > RPC_MAX - 33 {
            return Err(Error::Limit);
        }
        let mut bytes = self.route.to_vec();
        bytes.push(0);
        bytes.extend_from_slice(request);
        self.host.call(|reply| Command::Exchange {
            peer: self.relay,
            protocol: StreamProtocol::new(GOVERNANCE_PROTOCOL),
            bytes,
            reply,
        })
    }
}
impl DeliveryTransport for Libp2pDelivery {
    fn server_identity(&self) -> Id {
        crypto::hash(b"libp2p server route/1", &[&self.peer.to_bytes()])
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > RPC_MAX {
            return Err(Error::Limit);
        }
        self.host.call(|reply| Command::Exchange {
            peer: self.peer,
            protocol: StreamProtocol::new(DELIVERY_PROTOCOL),
            bytes: request.to_vec(),
            reply,
        })
    }
}
struct Bridge(RelayHandle);
impl ReplicaNetwork for Bridge {
    fn publish(&mut self, topic: &str, id: Id, bytes: &[u8]) -> Result<()> {
        if topic != REPLICA_GOSSIP_TOPIC
            || bytes.len() != 68
            || crate::gossip_message_id(bytes) != id
        {
            return Err(Error::Malformed);
        }
        self.0
            .call(|reply| Command::Publish {
                bytes: bytes.to_vec(),
                reply,
            })
            .map(|_| ())
    }
    fn exchange(&mut self, peer: &[u8], protocol: &str, request: &[u8]) -> Result<Vec<u8>> {
        if protocol != REPLICA_REQUEST_PROTOCOL || request.len() > 256 {
            return Err(Error::Limit);
        }
        let peer = PeerId::from_bytes(peer).map_err(err)?;
        self.0.call(|reply| Command::Exchange {
            peer,
            protocol: StreamProtocol::new(REPLICA_REQUEST_PROTOCOL),
            bytes: request.to_vec(),
            reply,
        })
    }
}
fn reply(value: Result<Vec<u8>>) -> Reply {
    match value {
        Ok(bytes) => Reply { ok: true, bytes },
        Err(_) => Reply {
            ok: false,
            bytes: Vec::new(),
        },
    }
}
fn send_response(
    host: &RelayHandle,
    channel: rr::ResponseChannel<Reply>,
    result: Result<Vec<u8>>,
    repair: bool,
) {
    let _ = host.commands.blocking_send(Command::Response {
        channel,
        value: reply(result),
        repair,
    });
}
fn writer(
    mut server: ReplicaServer<SqliteReplicaStore>,
    mut groups: Vec<Id>,
    retention: Vec<RelayRetention>,
    rx: sync::Receiver<Work>,
    host: RelayHandle,
) {
    let mut bridge = Bridge(host.clone());
    let mut cursors = BTreeMap::new();
    while let Ok(work) = rx.recv() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let floor = server.storage().retention_clock().unwrap_or(now);
        if server.tick(now.max(floor)).is_err() {
            break;
        }
        match work {
            Work::Client(bytes, channel) => {
                let r = server.handle(&bytes);
                send_response(&host, channel, r, false);
            }
            Work::Local(bytes, answer) => {
                let _ = answer.send(server.handle(&bytes));
            }
            Work::Configure(config, answer) => {
                let result = if !groups.contains(&config.group) && groups.len() >= 64 {
                    Err(Error::Limit)
                } else {
                    server.configure(&config).map(|()| {
                        if !groups.contains(&config.group) {
                            groups.push(config.group);
                        }
                        Vec::new()
                    })
                };
                let _ = answer.send(result);
            }
            Work::Probe(answer) => {
                let result = (|| {
                    let mut out = server.storage().stream_id()?.to_vec();
                    let (objects, bytes) = server.storage().usage()?;
                    out.extend_from_slice(&objects.to_be_bytes());
                    out.extend_from_slice(&bytes.to_be_bytes());
                    Ok(out)
                })();
                let _ = answer.send(result);
            }
            Work::Announcement(peer, bytes) => {
                if !Announcement::from_bytes(&bytes).is_ok_and(|a| groups.contains(&a.group)) {
                    continue;
                }
                let _ = server.receive_announcement(
                    &mut bridge,
                    &peer.to_bytes(),
                    &bytes,
                    RPC_MAX + 128 * 1024,
                );
            }
            Work::Maintain(peers) => {
                for peer in peers.into_iter().take(16) {
                    for group in &groups {
                        let key = (peer, *group);
                        let after = *cursors.get(&key).unwrap_or(&None);
                        if let Ok(progress) = server.reconcile(
                            &mut bridge,
                            &peer.to_bytes(),
                            *group,
                            after,
                            32,
                            RPC_MAX + 128 * 1024,
                        ) {
                            cursors.insert(key, progress.next);
                        }
                    }
                }
                for policy in &retention {
                    let _ = server.collect(policy.group, &policy.roots, policy.minimum_age);
                }
                // Limit retained peer bookkeeping even under a changing permissionless mesh.
                if cursors.len() > 1024 {
                    cursors.clear();
                }
            }
        }
        let _ = server.publish_pending(&mut bridge, 64);
    }
}

/// Start a bounded reference server on the current Tokio runtime. A dedicated writer performs
/// repairs while an independent read-only worker serves reciprocal inventory/chunk requests.
/// The returned task completes after `RelayHandle::shutdown` and worker termination.
pub async fn spawn_relay(
    options: RelayOptions,
    key: identity::Keypair,
) -> Result<(RelayHandle, tokio::task::JoinHandle<Result<()>>)> {
    spawn_host(options, key, None).await
}
/// Run the owner service on the trusted member's device. Only this role accepts an owner
/// capability; the reference relay binary has no owner-key or owner-database option.
pub async fn spawn_member_owner<
    S: crate::Store + Send + 'static,
    P: crate::ApprovalPolicy + Send + 'static,
>(
    options: RelayOptions,
    key: identity::Keypair,
    owner: crate::OwnerGovernance<S, P>,
) -> Result<(RelayHandle, tokio::task::JoinHandle<Result<()>>)> {
    let route = owner.contact().route();
    spawn_host(options, key, Some((route, Box::new(owner)))).await
}
async fn spawn_host(
    options: RelayOptions,
    key: identity::Keypair,
    owner: Option<(Id, Box<dyn crate::AuthorityTransport + Send>)>,
) -> Result<(RelayHandle, tokio::task::JoinHandle<Result<()>>)> {
    if options.listen.is_empty()
        || options.listen.len() > 8
        || options.bootstrap.len() > 64
        || options.groups.len() > 64
        || options.owner_routes.len() > 4096
        || options.owner_routes.keys().any(|route| *route == [0; 32])
        || options.retention.len() > 64
        || options
            .retention
            .iter()
            .any(|p| p.roots.len() > 4096 || !options.groups.iter().any(|g| g.group == p.group))
        || options.maintenance_interval < Duration::from_millis(100)
        || options.maintenance_interval > Duration::from_secs(86400)
        || options.limits.objects == 0
        || options.limits.bytes == 0
        || options.limits.objects_per_group == 0
        || options.limits.bytes_per_group == 0
        || options.limits.variants_per_ciphertext == 0
    {
        return Err(Error::Limit);
    }
    let mut store = SqliteReplicaStore::open(&options.database)?;
    for g in &options.groups {
        store.configure_from_pin(g)?;
    }
    let server = ReplicaServer::new(store, QuotaAdmission, options.limits);
    let reader = ReplicaServer::new(
        SqliteReplicaStore::open_read_only(&options.database)?,
        QuotaAdmission,
        ReplicaLimits::default(),
    );
    let peer = key.public().to_peer_id();
    let gossip_config = gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .validate_messages()
        .message_id_fn(|m| gossipsub::MessageId::from(crate::gossip_message_id(&m.data).to_vec()))
        .max_transmit_size(2048)
        .heartbeat_interval(Duration::from_secs(1))
        .build()
        .map_err(err)?;
    let mut gossip =
        gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, gossip_config)
            .map_err(err)?;
    gossip
        .subscribe(&gossipsub::IdentTopic::new(REPLICA_GOSSIP_TOPIC))
        .map_err(err)?;
    let config = rr::Config::default()
        .with_request_timeout(TIMEOUT)
        .with_max_concurrent_streams(32);
    let behaviour = Behaviour {
        repairs: rr::Behaviour::with_codec(
            Codec,
            [(
                StreamProtocol::new(REPLICA_REQUEST_PROTOCOL),
                rr::ProtocolSupport::Full,
            )],
            config.clone(),
        ),
        delivery: rr::Behaviour::with_codec(
            Codec,
            [(
                StreamProtocol::new(DELIVERY_PROTOCOL),
                rr::ProtocolSupport::Full,
            )],
            config.clone(),
        ),
        governance: rr::Behaviour::with_codec(
            Codec,
            [(
                StreamProtocol::new(GOVERNANCE_PROTOCOL),
                rr::ProtocolSupport::Full,
            )],
            config,
        ),
        gossip,
        identify: identify::Behaviour::new(identify::Config::new(
            "/coppice/relay/1".into(),
            key.public(),
        )),
        mdns: if options.mdns {
            Some(mdns::tokio::Behaviour::new(mdns::Config::default(), peer).map_err(err)?)
        } else {
            None
        }
        .into(),
        limits: libp2p::connection_limits::Behaviour::new(
            libp2p::connection_limits::ConnectionLimits::default()
                .with_max_established(Some(64))
                .with_max_pending_incoming(Some(16))
                .with_max_pending_outgoing(Some(16)),
        ),
    };
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .map_err(err)?
        .with_other_transport(|key| {
            libp2p::core::transport::MemoryTransport::default()
                .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                .authenticate(libp2p::noise::Config::new(key).expect("valid server identity"))
                .multiplex(libp2p::yamux::Config::default())
                .boxed()
        })
        .map_err(err)?
        .with_dns()
        .map_err(err)?
        .with_behaviour(|_| behaviour)
        .map_err(err)?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    let mut listeners = Vec::new();
    for address in options.listen {
        listeners.push(Listener {
            id: swarm.listen_on(address).map_err(err)?,
            addresses: Vec::new(),
        });
    }
    for address in &options.bootstrap {
        swarm.dial(address.clone()).map_err(err)?;
    }
    let (commands, mut input) = mpsc::channel(QUEUE);
    let host = RelayHandle {
        commands,
        peer,
        listeners: Arc::new(Mutex::new(listeners)),
    };
    let (jobs, rx) = sync::sync_channel(QUEUE);
    let (reads, read_rx) = sync::sync_channel::<ReadWork>(QUEUE);
    let (owner_jobs, owner_rx) = sync::sync_channel::<OwnerWork>(QUEUE);
    let owner_route = owner.as_ref().map(|(route, _)| *route);
    let groups = options.groups.iter().map(|g| g.group).collect();
    let worker_host = host.clone();
    let worker = std::thread::Builder::new()
        .name("coppice-replica-writer".into())
        .spawn(move || writer(server, groups, options.retention, rx, worker_host))
        .map_err(err)?;
    let read_host = host.clone();
    let read_worker = std::thread::Builder::new()
        .name("coppice-replica-reader".into())
        .spawn(move || {
            while let Ok(job) = read_rx.recv() {
                send_response(
                    &read_host,
                    job.channel,
                    reader.handle_peer(&job.bytes),
                    true,
                )
            }
        })
        .map_err(err)?;
    let owner_host = host.clone();
    let owner_worker = if let Some((_, mut endpoint)) = owner {
        Some(
            std::thread::Builder::new()
                .name("coppice-member-owner".into())
                .spawn(move || {
                    while let Ok(job) = owner_rx.recv() {
                        let value = reply(endpoint.exchange(&job.bytes));
                        match job.answer {
                            GovernanceAnswer::Local(answer) => {
                                let _ = answer.send(if value.ok {
                                    Ok(value.bytes)
                                } else {
                                    Err(Error::Unauthorized)
                                });
                            }
                            GovernanceAnswer::Forward(channel) => {
                                let _ = owner_host
                                    .commands
                                    .blocking_send(Command::GovernanceResponse { channel, value });
                            }
                        }
                    }
                })
                .map_err(err)?,
        )
    } else {
        None
    };
    let event_host = host.clone();
    let task = tokio::spawn(async move {
        let mut pending: BTreeMap<(bool, rr::OutboundRequestId), Answer> = BTreeMap::new();
        let mut governance = GovernanceRouter {
            local: owner_route,
            forward: options.owner_forward,
            routes: options.owner_routes,
            pending: BTreeMap::new(),
        };
        let mut connected = BTreeSet::new();
        let mut maintenance = tokio::time::interval(options.maintenance_interval);
        let mut repair_start = 0usize;
        let topic = gossipsub::IdentTopic::new(REPLICA_GOSSIP_TOPIC);
        let mut result = Ok(());
        loop {
            tokio::select! {
                command=input.recv()=>match command {
                    Some(Command::Stop)|None=>break,
                    Some(Command::OwnerForward(peer))=>{governance.forward=peer;}
                    Some(Command::OwnerRoute(route,peer,answer))=>{
                        let result=if let Some(peer)=peer {
                            if governance.routes.len()<4096 || governance.routes.contains_key(&route) {governance.routes.insert(route,peer);Ok(())}else{Err(Error::Limit)}
                        } else {governance.routes.remove(&route);Ok(())};
                        let _=answer.send(result);
                    }
                    Some(Command::Configure(config,answer))=>{
                        if let Err(sync::TrySendError::Full(Work::Configure(_,answer))|sync::TrySendError::Disconnected(Work::Configure(_,answer)))=jobs.try_send(Work::Configure(config,answer)) {let _=answer.send(Err(Error::Limit));}
                    }
                    Some(Command::Probe(answer))=>{
                        if let Err(sync::TrySendError::Full(Work::Probe(answer))|sync::TrySendError::Disconnected(Work::Probe(answer)))=jobs.try_send(Work::Probe(answer)) {let _=answer.send(Err(Error::Limit));}
                    }
                    Some(Command::Dial(a))=>{
                        if let Some(libp2p::multiaddr::Protocol::P2p(peer))=a.iter().last(){swarm.add_peer_address(peer,a.clone());}
                        let _=swarm.dial(a);
                    }
                Some(Command::GovernanceResponse{channel,value})=>{let _=swarm.behaviour_mut().governance.send_response(channel,value);}
                    Some(Command::Publish{bytes,reply})=>{let r=swarm.behaviour_mut().gossip.publish(topic.clone(),bytes).map(|_|Vec::new()).map_err(err);let _=reply.send(r);}
                    Some(Command::Response{channel,value,repair})=>{let behaviour=swarm.behaviour_mut();let rpc=if repair{&mut behaviour.repairs}else{&mut behaviour.delivery};let _=rpc.send_response(channel,value);}
                    Some(Command::Exchange{peer,protocol,bytes,reply})=>{
                    if pending.len()+governance.pending.len()>=QUEUE {let _=reply.send(Err(Error::Limit));continue;}
                    if peer==event_host.peer {
                        if protocol.as_ref()==GOVERNANCE_PROTOCOL {
                            governance.dispatch(Request{protocol,bytes},GovernanceAnswer::Local(reply),&owner_jobs,swarm.behaviour_mut());
                        } else if protocol.as_ref()==DELIVERY_PROTOCOL {
                            if let Err(sync::TrySendError::Full(Work::Local(_,answer))|sync::TrySendError::Disconnected(Work::Local(_,answer)))=jobs.try_send(Work::Local(bytes,reply)) {let _=answer.send(Err(Error::Limit));}
                        } else {let _=reply.send(Err(Error::Unauthorized));}
                        continue;
                    }
                    if protocol.as_ref()==GOVERNANCE_PROTOCOL{
                        let id=swarm.behaviour_mut().governance.send_request(&peer,Request{protocol,bytes});governance.pending.insert(id,GovernanceAnswer::Local(reply));continue;
                    }
                        let repair=protocol.as_ref()==REPLICA_REQUEST_PROTOCOL;
                        let rpc=if repair{&mut swarm.behaviour_mut().repairs}else{&mut swarm.behaviour_mut().delivery};
                        let id=rpc.send_request(&peer,Request{protocol,bytes});pending.insert((repair,id),reply);
                    }
                },
                _=maintenance.tick()=>{
                    let peers:Vec<_>=connected.iter().copied().collect();
                    let chosen=peers.iter().cycle().skip(if peers.is_empty(){0}else{repair_start%peers.len()}).take(peers.len().min(16)).copied().collect();
                    repair_start=repair_start.wrapping_add(16);
                    let _=jobs.try_send(Work::Maintain(chosen));
                    for address in &options.bootstrap {
                        let already=address.iter().find_map(|p|if let libp2p::multiaddr::Protocol::P2p(peer)=p{Some(swarm.is_connected(&peer))}else{None}).unwrap_or(false);
                        if !already&&connected.len()<32{let _=swarm.dial(address.clone());}
                    }
                }
                event=swarm.select_next_some()=>match event {
                    SwarmEvent::NewListenAddr{listener_id,address}=>{
                        let address=address.with(libp2p::multiaddr::Protocol::P2p(peer));
                        let mut listeners=event_host.listeners.lock().map_err(|_|Error::State)?;
                        if let Some(listener)=listeners.iter_mut().find(|l|l.id==listener_id) {
                            if listener.addresses.len()<64&&!listener.addresses.contains(&address){listener.addresses.push(address);}
                        }
                    }
                    SwarmEvent::ExpiredListenAddr{listener_id,address}=>{
                        let address=address.with(libp2p::multiaddr::Protocol::P2p(peer));
                        let mut listeners=event_host.listeners.lock().map_err(|_|Error::State)?;
                        if let Some(listener)=listeners.iter_mut().find(|l|l.id==listener_id){listener.addresses.retain(|a|a!=&address);}
                    }
                    SwarmEvent::ListenerClosed{..}=>{result=Err(stopped());break;}
                    SwarmEvent::ConnectionEstablished{peer_id,..}=>{connected.insert(peer_id);swarm.behaviour_mut().gossip.add_explicit_peer(&peer_id);}
                    SwarmEvent::ConnectionClosed{peer_id,num_established:0,..}=>{connected.remove(&peer_id);swarm.behaviour_mut().gossip.remove_explicit_peer(&peer_id);}
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received{peer_id,info,..}))=>{for a in info.listen_addrs.into_iter().take(8){swarm.add_peer_address(peer_id,a);}}
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(peers)))=>{for (p,a) in peers.into_iter().take(64){swarm.add_peer_address(p,a.clone());if connected.len()<32 {let _=swarm.dial(a.with(libp2p::multiaddr::Protocol::P2p(p)));}}}
                    SwarmEvent::Behaviour(BehaviourEvent::Gossip(gossipsub::Event::Message{propagation_source,message_id,message}))=>{
                        let status=if Announcement::from_bytes(&message.data).is_err(){gossipsub::MessageAcceptance::Reject}
                        else if jobs.try_send(Work::Announcement(propagation_source,message.data)).is_ok(){gossipsub::MessageAcceptance::Accept}else{gossipsub::MessageAcceptance::Ignore};
                        swarm.behaviour_mut().gossip.report_message_validation_result(&message_id,&propagation_source,status);
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Repairs(e))=>handle_rpc(e,true,&jobs,&reads,&mut pending,swarm.behaviour_mut()),
                    SwarmEvent::Behaviour(BehaviourEvent::Delivery(e))=>handle_rpc(e,false,&jobs,&reads,&mut pending,swarm.behaviour_mut()),
                SwarmEvent::Behaviour(BehaviourEvent::Governance(e))=>{
                    match e {
                        rr::Event::Message{message:rr::Message::Request{request,channel,..},..}=>{
                            governance.dispatch(request,GovernanceAnswer::Forward(channel),&owner_jobs,swarm.behaviour_mut());
                        }
                        rr::Event::Message{message:rr::Message::Response{request_id,response},..}=>{if let Some(answer)=governance.pending.remove(&request_id){answer_governance(answer,response,swarm.behaviour_mut());}}
                        rr::Event::OutboundFailure{request_id,..}=>{if let Some(answer)=governance.pending.remove(&request_id){answer_governance(answer,reply(Err(stopped())),swarm.behaviour_mut());}}
                        _=>{}
                    }
                }
                    _=>{}
                }
            }
        }
        event_host
            .listeners
            .lock()
            .map_err(|_| Error::State)?
            .clear();
        for (_, answer) in pending {
            let _ = answer.send(Err(stopped()));
        }
        for (_, answer) in governance.pending {
            if let GovernanceAnswer::Local(answer) = answer {
                let _ = answer.send(Err(stopped()));
            }
        }
        drop(input);
        drop(swarm);
        drop(jobs);
        drop(reads);
        drop(owner_jobs);
        tokio::task::spawn_blocking(move || {
            worker.join().map_err(|_| Error::State)?;
            read_worker.join().map_err(|_| Error::State)?;
            if let Some(worker) = owner_worker {
                worker.join().map_err(|_| Error::State)?;
            }
            result
        })
        .await
        .map_err(err)?
    });
    Ok((host, task))
}
fn handle_rpc(
    event: rr::Event<Request, Reply>,
    repair: bool,
    jobs: &sync::SyncSender<Work>,
    reads: &sync::SyncSender<ReadWork>,
    pending: &mut BTreeMap<(bool, rr::OutboundRequestId), Answer>,
    behaviour: &mut Behaviour,
) {
    match event {
        rr::Event::Message {
            message: rr::Message::Request {
                request, channel, ..
            },
            ..
        } => {
            let failed = if repair {
                reads
                    .try_send(ReadWork {
                        bytes: request.bytes,
                        channel,
                    })
                    .err()
                    .map(|e| match e {
                        sync::TrySendError::Full(x) | sync::TrySendError::Disconnected(x) => {
                            x.channel
                        }
                    })
            } else {
                jobs.try_send(Work::Client(request.bytes, channel))
                    .err()
                    .map(|e| match e {
                        sync::TrySendError::Full(Work::Client(_, c))
                        | sync::TrySendError::Disconnected(Work::Client(_, c)) => c,
                        _ => unreachable!(),
                    })
            };
            if let Some(channel) = failed {
                let rpc = if repair {
                    &mut behaviour.repairs
                } else {
                    &mut behaviour.delivery
                };
                let _ = rpc.send_response(channel, reply(Err(Error::Limit)));
            }
        }
        rr::Event::Message {
            message:
                rr::Message::Response {
                    request_id,
                    response,
                },
            ..
        } => {
            if let Some(tx) = pending.remove(&(repair, request_id)) {
                let _ = tx.send(if response.ok {
                    Ok(response.bytes)
                } else {
                    Err(Error::Unauthorized)
                });
            }
        }
        rr::Event::OutboundFailure { request_id, .. } => {
            if let Some(tx) = pending.remove(&(repair, request_id)) {
                let _ = tx.send(Err(stopped()));
            }
        }
        _ => {}
    }
}

/// Read or exclusively create a server transport identity. These are server-only Ed25519
/// transport keys, never a member's Falcon identity or any E2EE payload key.
pub fn server_identity(path: impl AsRef<Path>) -> Result<identity::Keypair> {
    use std::io::{Read, Write};
    let path = path.as_ref();
    if path.exists() {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(err)?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(err)?;
        if bytes.len() > 4096 {
            return Err(Error::Limit);
        }
        let bytes = zeroize::Zeroizing::new(bytes);
        return identity::Keypair::from_protobuf_encoding(&bytes).map_err(err);
    }
    let key = identity::Keypair::generate_ed25519();
    let bytes = zeroize::Zeroizing::new(key.to_protobuf_encoding().map_err(err)?);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(err)?;
    file.write_all(&bytes).map_err(err)?;
    file.sync_all().map_err(err)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_wildcard_addresses_cannot_mask_an_unready_listener() {
        let (commands, _input) = mpsc::channel(QUEUE);
        let host = RelayHandle {
            commands,
            peer: identity::Keypair::generate_ed25519().public().to_peer_id(),
            listeners: Arc::new(Mutex::new(vec![
                Listener {
                    id: ListenerId::next(),
                    addresses: vec![
                        "/ip4/127.0.0.1/tcp/9000".parse().unwrap(),
                        "/ip4/192.0.2.1/tcp/9000".parse().unwrap(),
                    ],
                },
                Listener {
                    id: ListenerId::next(),
                    addresses: vec![],
                },
            ])),
        };
        assert_eq!(host.listen_addresses().unwrap().len(), 2);
        assert!(!host.listeners_ready().unwrap());
        host.listeners.lock().unwrap()[1]
            .addresses
            .push("/ip6/::1/tcp/9000".parse().unwrap());
        assert!(host.listeners_ready().unwrap());
        host.listeners.lock().unwrap()[0].addresses.clear();
        assert!(!host.listeners_ready().unwrap());
        host.listeners.lock().unwrap().clear();
        assert!(!host.listeners_ready().unwrap());
    }
}
