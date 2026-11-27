# Permissionless delivery servers

`ReplicaServer<S, P>` is the self-hosted ciphertext service. `ReplicaStore` is its
persistence interface; `SqliteReplicaStore` implements indexed, transactional
objects, selectors, mailboxes, announcement outboxes, quotas and local retirement.
`ReplicaNetwork` is the host's libp2p bridge. The application runs the swarm and
supplies server discovery, connections, timeouts, scheduling and resource policy.
The optional `libp2p` feature supplies a Tokio reference host and `coppice-relay`
binary. Core protocol users can still supply another runtime/transport.

```sh
cargo run --features libp2p --bin coppice-relay -- relay.sqlite relay.peer \
  --listen /ip4/127.0.0.1/tcp/7000 --group delivery-config.bin \
  --peer /ip4/127.0.0.1/tcp/7001/p2p/REMOTE_PEER_ID
```

Create the bootstrap file from `config.delivery_config().to_service_bytes()`.
It contains shared service authorization and the public owner anchor; never give
a server `GroupConfig::to_secret_bytes()` or an endpoint/owner database. Default
binds are loopback; select public binds explicitly. Server Ed25519/libp2p Noise
transport keys are separate from all Falcon owner/member identities and the
unchanged Coppice E2EE suite. `--mdns` enables LAN server discovery. Bootstrap
peers are retried; Identify learns server listen addresses.

`spawn_relay(RelayOptions, transport_key)` returns a cloneable host handle and
shutdown task. `host.delivery(peer)` implements `DeliveryTransport`; run the
synchronous Driver on a blocking worker with `ReplicatedDelivery`. The swarm owns
bounded queues, timeouts, connection limits, gossip retries and reconciliation.
Peer repair rotates through connections; unknown groups are not downloaded.
An independent read-only SQLite worker serves repairs while the writer fetches
objects, avoiding reciprocal repair deadlocks.

`--owner-peer OWNER_PEER_ID` forwards sealed governance RPCs to a member-held
endpoint. Include it among bootstrap addresses. The relay never loads owner keys.
The member device runs `spawn_member_owner` with its private `OwnerGovernance`;
client code uses `host.governance(relay, contact.route())` wrapped in
`SealedAuthorityTransport` and `RemoteMembership`. Forwarding has a hop bound.
Altered routes/responses cannot replace the independently pinned owner. See
[owner governance](owner-governance.md). The reference binary has no owner-key or
owner-database option.

```rust,ignore
let store = SqliteReplicaStore::open("relay.sqlite")?;
let mut relay = ReplicaServer::new(store, QuotaAdmission, ReplicaLimits::default());
relay.configure(&config.delivery_config())?; // private local service bootstrap
relay.tick(persisted_monotonic_seconds)?;
relay.publish_pending(&mut network, 128)?;
// Incoming gossipsub message, with its relay's opaque host peer handle:
relay.receive_announcement(&mut network, &relay_peer, &announcement_bytes, 9_000_000)?;
// Incoming request/response stream:
let reply = relay.handle_peer(&request_bytes)?;
// Client-facing delivery RPC uses relay.handle(&request_bytes).
```

Applications can host delivery and replication on the same server. Its libp2p
PeerId identifies the server transport, never a Coppice member or author.
Permissionless means no protocol server allowlist or server-count voting rule.
Operators can choose groups, retention horizons and admission policies locally.

## Swarm wiring

Subscribe to the shared `REPLICA_GOSSIP_TOPIC` (`/coppice/announcements/1`). Gossip
contains only a 68-byte `Announcement`: opaque group, publication hash and exact
transfer size. Use `gossip_message_id(message.data)` as the gossipsub message ID.
Validate announcement framing before propagating it. Rate-limit requests and
concurrent transfers; a valid hash/announcement is not evidence of an authorized
member or a useful object. A failed content fetch does not make the announcement
malformed: try another relay or the next reconciliation round.

For rust-libp2p, use `MessageAuthenticity::Anonymous` with
`ValidationMode::Anonymous` and a content-based message ID. Enable
`validate_messages()` when the host performs manual validation. The default
strict signature validation does not accept anonymous messages. See the upstream
[authenticity contract](https://libp2p.github.io/rust-libp2p/libp2p_gossipsub/enum.MessageAuthenticity.html)
and [configuration API](https://libp2p.github.io/rust-libp2p/libp2p/gossipsub/struct.ConfigBuilder.html).
This omits the gossipsub author field; it does not conceal the first-hop peer or IP.

Register request/response protocol `REPLICA_REQUEST_PROTOCOL`
(`/coppice/replication/1`). Implement `ReplicaNetwork::exchange` with opaque
request/response bytes and `publish` with gossipsub publication. Reject requests
over 256 bytes and responses over `CHUNK_BYTES + 256` before full allocation.
Transfers use 32 KiB chunks with canonical padded framing; whole objects are
bounded to 8 MiB. The library verifies complete publication hashes, ciphertext
IDs, group context, chunk sizes and positions. It stages incomplete transfers
without inserting partially verified objects.

Bridge synchronous trait calls to the host's asynchronous worker/event loop;
never block the swarm event loop waiting for a request it must itself service.
`RepairBuffer` and `receive_chunk` are also available to a custom transfer
scheduler. Their staging limits and expiry use local time, not peer timestamps.

## Loss, partitions and failover

Gossipsub is a prompt, not durable delivery. Periodically call `reconcile` for each
chosen group/peer, continuing from `ReconcileProgress.next` until `None`. Start
new rounds from `None`: an object inserted below an earlier sorted cursor must
be discovered in a later round. Exchange with multiple peers as availability
allows. Retained objects converge under eventual honest delivery and compatible
admission/retention policies; no global mailbox order or simultaneous quorum is
required. A malicious peer can withhold data, and gossip cannot repair an object
that nobody retained.

Use `ReplicatedDelivery<T>` at endpoints that can fail over between replicas.
`DeliveryTransport::server_identity()` must be bound by the host to the actual
authenticated server route used for the exchange. Pin that route for each
exchange; changing it mid-request fails closed. The default zero identity is
rejected by this adapter: implement the host method explicitly. The adapter binds saved offsets
to both this route and the server's durable arrival-stream ID. Different arrival
orders therefore cannot silently skip another server's messages. A server
claiming another server's stream ID cannot poison its cursor. Endpoint replay
and key-consumption markers remain independent of mailbox scan offsets.

The endpoint retains at most 64 stream cursors. Use `forget_delivery_stream` to
rescan an abandoned stream without deleting replay protection. After restoring
or cloning a server database, call `SqliteReplicaStore::rotate_stream()` before
serving clients. Ordinary restart preserves its stream. `RemoteDelivery` remains
the fixed-server adapter; it must not be used for transparent replica failover.

## Admission, storage and retention

Public replication carries no client bearer authorization, secret group
configuration, live-upload registration, plaintext identity or decryption key.
`Publication` includes ciphertext and opaque index/dependency claims. Its ID
commits those claims as well as the bytes. Alternative claims for the same
ciphertext coexist, so an attacker publishing incorrect index metadata first
cannot overwrite a later correct placement. Endpoints still authenticate all
encrypted protocol content. Claims can consume resources or pin dependencies;
content addressing alone does not authenticate a group's writer.

Local client RPC uploads enforce group control/live capabilities. Public peer
ingestion instead enforces framing, hashes, `ReplicaAdmission` and atomic store
quotas. `QuotaAdmission` provides resource bounding only. `ReplicaLimits` now includes
atomic per-group object/byte budgets and per-ciphertext metadata-variant caps;
these indexed counters survive restart and release on collection. Deployments
needing additional abuse resistance implement the policy hook. Do not treat a peer's
membership assertion or live-upload claim as verified. Capability-protected
client RPC and public replication have intentionally different access surfaces.

SQLite inserts atomically update objects, indexes, mailbox positions, quota
counters and gossip outboxes. Quota accounting is incremental. Chunk serving
reads only the requested SQL slice. The persistent retention clock rejects
rewind across restart. Supply a meaningful nondecreasing local time with `tick`;
elapsed time while offline does not advance automatically.

`collect(group, roots, minimum_age)` preserves the group-scoped dependency closure
and all objects younger than the local horizon. Root selection is the operator's
application policy. Retirement records local tombstones and does not send a
global delete: one server cannot erase another's retained objects. Exact retired
publications cannot reappear through repair. Tombstones are capped at one million;
the store fails closed at that bound. A new metadata variant is a distinct object
and remains subject to admission/quotas. Choose a horizon supporting the promised
offline interval and deliberately retain enrollment/history dependencies.

Permissionless servers supply availability, not membership authority. The
[consistency and metadata notes](finality-and-metadata.md) explain that boundary.
The spec's concealed-origin requirement still applies to endpoint submission,
retrieval and enrollment. Directly contacting one's own identifiable server can
link activity to its operator; anonymous gossipsub fields alone do not meet it.


Owner succession records (D2 kind 24) update the configured owner anchor only
along its signed predecessor chain. Configuration never downgrades or changes
the group control capability. Delivery RPC kind 7 recovers signed proof chains
from stored configuration even after record collection. Operators can change the
untrusted libp2p owner-forward hint without restart through
`RelayHandle::set_owner_forward`; endpoints verify contacts independently.
