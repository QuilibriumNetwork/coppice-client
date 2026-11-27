#![cfg(feature = "sqlite")]
use coppice::*;
use std::{cell::Cell, collections::BTreeMap, rc::Rc};
fn objects(tickets: u32) -> (GroupConfig, Vec<Publication>, Id) {
    let mut auth = TrustedAuthority::new();
    let cfg = GroupConfig::new(auth.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(MemoryStore::default(), cfg.clone()).unwrap();
    let offer = client.join_request().unwrap();
    let req = client
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), tickets)
        .unwrap();
    client
        .complete_cohort(auth.approve_setup(&req).unwrap())
        .unwrap();
    let out = client.outbox().unwrap();
    let cap = out[0].authorization;
    (
        cfg,
        out.iter()
            .map(|o| Publication::from_outbound(o).unwrap())
            .collect(),
        cap,
    )
}
fn server(path: &std::path::Path) -> ReplicaServer<SqliteReplicaStore> {
    ReplicaServer::new(
        SqliteReplicaStore::open(path).unwrap(),
        QuotaAdmission,
        ReplicaLimits::default(),
    )
}
struct Link<'a>(&'a ReplicaServer<SqliteReplicaStore>);
impl ReplicaNetwork for Link<'_> {
    fn publish(&mut self, topic: &str, _: Id, bytes: &[u8]) -> Result<()> {
        assert_eq!(topic, REPLICA_GOSSIP_TOPIC);
        Announcement::from_bytes(bytes)?;
        Ok(())
    }
    fn exchange(&mut self, _: &[u8], protocol: &str, request: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(protocol, REPLICA_REQUEST_PROTOCOL);
        self.0.handle_peer(request)
    }
}
#[test]
fn independent_servers_repair_missed_gossip_and_preserve_objects_outboxes_and_streams_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, objects, cap) = objects(2);
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let mut first = server(&a);
    let mut second = server(&b);
    first.configure(&cfg.delivery_config()).unwrap();
    second.configure(&cfg.delivery_config()).unwrap();
    for p in &objects {
        assert!(first.ingest(p.clone()).unwrap());
        assert!(!first.ingest(p.clone()).unwrap());
        assert!(!p.to_bytes().unwrap().windows(32).any(|w| w == cap));
    }
    let received = second
        .receive_announcement(
            &mut Link(&first),
            b"relay",
            &objects[0].announcement().to_bytes(),
            8 * 1024 * 1024,
        )
        .unwrap();
    assert_eq!(received.inserted, 1);
    assert_eq!(
        second
            .receive_announcement(
                &mut Link(&first),
                b"relay",
                &objects[0].announcement().to_bytes(),
                8 * 1024 * 1024
            )
            .unwrap()
            .requests,
        0
    );
    let mut after = None;
    loop {
        let r = second
            .reconcile(
                &mut Link(&first),
                b"any-server",
                cfg.group_id(),
                after,
                2,
                8 * 1024 * 1024,
            )
            .unwrap();
        match r.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(
        first.storage().usage().unwrap(),
        second.storage().usage().unwrap()
    );
    for p in &objects {
        let f = Fetch {
            selector: p.selector,
            authorization: cap,
            kind: FetchKind::Object,
        };
        assert_eq!(first.fetch(&f).unwrap(), second.fetch(&f).unwrap());
    }
    let stream = second.stream_id().unwrap();
    let pending = second.storage().announcements(256).unwrap().len();
    assert_eq!(pending, objects.len());
    drop(second);
    let mut second = server(&b);
    assert_eq!(second.stream_id().unwrap(), stream);
    assert_eq!(second.storage().announcements(256).unwrap().len(), pending);
    assert_eq!(
        second.publish_pending(&mut Link(&first), 256).unwrap(),
        pending
    );
    assert!(second.storage().announcements(256).unwrap().is_empty());
}
#[test]
fn first_untrusted_index_claim_cannot_overwrite_the_correct_placement_and_retirement_cannot_resurrect(
) {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, objects, cap) = objects(1);
    let mut node = server(&dir.path().join("db"));
    node.configure(&cfg.delivery_config()).unwrap();
    let good = objects[0].clone();
    let mut bad = good.clone();
    bad.selector = [7; 32];
    assert_ne!(good.id(), bad.id());
    node.ingest(bad.clone()).unwrap();
    node.ingest(good.clone()).unwrap();
    let f = Fetch {
        selector: good.selector,
        authorization: cap,
        kind: FetchKind::Object,
    };
    assert!(node.fetch(&f).unwrap().contains(&good.bytes));
    node.collect(cfg.group_id(), &[good.id()], 0).unwrap();
    assert!(node.storage().object(good.id()).unwrap().is_some());
    assert!(matches!(node.ingest(bad), Err(Error::Replay)));
}
#[test]
fn chunk_repairs_are_bounded_duplicate_tolerant_and_hash_checked() {
    let (_, objects, _) = objects(24);
    let p = objects.iter().max_by_key(|p| p.bytes.len()).unwrap();
    let chunks = p.chunks().unwrap();
    assert!(chunks.len() > 1);
    let mut buffer = RepairBuffer::new(8 * 1024 * 1024, 2).unwrap();
    buffer.request(p.announcement(), 1).unwrap();
    assert!(buffer.push(chunks[0].clone()).unwrap().is_none());
    assert!(buffer.push(chunks[0].clone()).unwrap().is_none());
    let mut done = None;
    for c in chunks[1..].iter().rev() {
        done = buffer.push(c.clone()).unwrap();
    }
    assert_eq!(done.unwrap().id(), p.id());
    buffer.request(p.announcement(), 2).unwrap();
    let mut tampered = chunks.clone();
    tampered.last_mut().unwrap().bytes[0] ^= 1;
    let mut rejected = false;
    for c in tampered {
        if buffer.push(c).is_err() {
            rejected = true;
        }
    }
    assert!(rejected);
    let mut bounded = RepairBuffer::new(8, 1).unwrap();
    assert!(matches!(
        bounded.request(p.announcement(), 1),
        Err(Error::Limit)
    ));
    buffer.request(p.announcement(), 3).unwrap();
    assert_eq!(buffer.expire(10, 5).unwrap(), 1);
    assert!(buffer.expire(9, 5).is_err());
}
#[test]
fn quota_failure_changes_neither_index_nor_announcement_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (_, objects, _) = objects(1);
    let store = SqliteReplicaStore::open(dir.path().join("db")).unwrap();
    let mut node = ReplicaServer::new(
        store,
        QuotaAdmission,
        ReplicaLimits {
            objects: 0,
            bytes: 0,
            ..ReplicaLimits::default()
        },
    );
    assert!(matches!(node.ingest(objects[0].clone()), Err(Error::Limit)));
    assert_eq!(node.storage().usage().unwrap(), (0, 0));
    assert!(node.storage().announcements(256).unwrap().is_empty());
}

struct Switched {
    peers: Vec<ReplicaServer<SqliteReplicaStore>>,
    selected: Rc<Cell<usize>>,
}
struct Unbound;
impl DeliveryTransport for Unbound {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
        panic!("an unbound server route must fail before any exchange")
    }
}
impl DeliveryTransport for Switched {
    fn server_identity(&self) -> Id {
        [self.selected.get() as u8 + 1; 32]
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        self.peers[self.selected.get()].handle(request)
    }
}
#[test]
fn failover_uses_peer_bound_offsets_even_when_another_server_claims_the_same_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, mut objects, _) = objects(1);
    let client = Client::create(MemoryStore::default(), cfg.clone()).unwrap();
    let mailbox = client.inbox().unwrap();
    let mut unbound = ReplicatedDelivery::new(Unbound);
    assert!(matches!(unbound.stream_id(), Err(Error::Unauthorized)));
    assert!(matches!(
        unbound.poll_scoped(&mailbox, &BTreeMap::new(), 1),
        Err(Error::Unauthorized)
    ));
    for p in &mut objects {
        p.mailbox = Some(mailbox.selector);
    }
    let paths = [dir.path().join("a"), dir.path().join("b")];
    let mut peers: Vec<_> = paths.iter().map(|p| server(p)).collect();
    for (i, peer) in peers.iter_mut().enumerate() {
        peer.configure(&cfg.delivery_config()).unwrap();
        for p in if i == 0 {
            vec![objects[0].clone(), objects[1].clone()]
        } else {
            vec![objects[1].clone(), objects[0].clone()]
        } {
            peer.ingest(p).unwrap();
        }
        // A server may lie about its raw stream. Authenticated host route binding must
        // still prevent it from selecting another server's saved offset.
        rusqlite::Connection::open(&paths[i])
            .unwrap()
            .execute(
                "UPDATE replica_meta SET value=?1 WHERE name='stream'",
                [[88u8; 32].as_slice()],
            )
            .unwrap();
    }
    let selected = Rc::new(Cell::new(0));
    let mut transport = ReplicatedDelivery::new(Switched {
        peers,
        selected: selected.clone(),
    });
    let mut cursors = BTreeMap::new();
    let a = transport.poll_scoped(&mailbox, &cursors, 1).unwrap();
    assert_eq!(a.page.items[0].bytes, objects[0].bytes);
    cursors.insert(a.stream, a.page.next_cursor);
    selected.set(1);
    let b = transport.poll_scoped(&mailbox, &cursors, 1).unwrap();
    assert_ne!(a.stream, b.stream);
    assert_eq!(b.page.items[0].bytes, objects[1].bytes);
    cursors.insert(b.stream, b.page.next_cursor);
    selected.set(0);
    let a2 = transport.poll_scoped(&mailbox, &cursors, 1).unwrap();
    assert_eq!(a2.page.items[0].bytes, objects[1].bytes);
    cursors.insert(a2.stream, a2.page.next_cursor);
    selected.set(1);
    assert_eq!(
        transport
            .poll_scoped(&mailbox, &cursors, 1)
            .unwrap()
            .page
            .items[0]
            .bytes,
        objects[0].bytes
    );
}

#[test]
fn retention_clock_and_incremental_quota_counters_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let (cfg, mut objects, _) = objects(1);
    objects[0].dependencies.clear();
    let mut node = server(&path);
    node.tick(100).unwrap();
    node.ingest(objects[0].clone()).unwrap();
    let first = node.storage().usage().unwrap();
    drop(node);
    let mut node = server(&path);
    assert!(matches!(node.tick(99), Err(Error::Conflict)));
    node.ingest(objects[1].clone()).unwrap();
    assert_eq!(
        node.storage()
            .object(objects[1].id())
            .unwrap()
            .unwrap()
            .accepted_at,
        100
    );
    assert_eq!(node.collect(cfg.group_id(), &[], 1).unwrap(), 0);
    node.tick(102).unwrap();
    assert_eq!(
        node.collect(cfg.group_id(), &[objects[0].id()], 1).unwrap(),
        1
    );
    assert_eq!(node.storage().usage().unwrap(), first);
}

#[test]
fn per_group_and_ciphertext_variant_quotas_are_atomic_and_released_by_collection() {
    let dir = tempfile::tempdir().unwrap();
    let (cfg, objects, _) = objects(2);
    let mut node = ReplicaServer::new(
        SqliteReplicaStore::open(dir.path().join("variants")).unwrap(),
        QuotaAdmission,
        ReplicaLimits {
            objects_per_group: 3,
            variants_per_ciphertext: 2,
            ..ReplicaLimits::default()
        },
    );
    node.configure(&cfg.delivery_config()).unwrap();
    let original = objects[0].clone();
    node.ingest(original.clone()).unwrap();
    let mut alternative = original.clone();
    alternative.selector = [1; 32];
    node.ingest(alternative.clone()).unwrap();
    let used = node.storage().usage().unwrap();
    let mut excess = original.clone();
    excess.selector = [2; 32];
    assert!(matches!(node.ingest(excess.clone()), Err(Error::Limit)));
    assert_eq!(node.storage().usage().unwrap(), used);
    node.collect(cfg.group_id(), &[], 0).unwrap();
    assert_eq!(node.storage().usage().unwrap(), (0, 0));
    node.ingest(excess).unwrap();
    for p in &objects[1..] {
        if node.storage().usage().unwrap().0 == 3 {
            assert!(matches!(node.ingest(p.clone()), Err(Error::Limit)));
            break;
        } else {
            node.ingest(p.clone()).unwrap();
        }
    }
    drop(node);
    let node = server(&dir.path().join("variants"));
    assert!(node.storage().usage().unwrap().0 <= 3);
}
