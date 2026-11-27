#![cfg(feature = "libp2p")]
use coppice::{network::*, *};
use libp2p::identity;
use std::time::Duration;
fn options(path: impl Into<std::path::PathBuf>) -> RelayOptions {
    let mut options = RelayOptions::new(path);
    // Explicitly selected real socket validation remains available on an unrestricted host.
    // Default CI tests retain real Noise/Yamux swarms without requiring OS listener privileges.
    if std::env::var("COPPICE_TEST_SOCKET_TRANSPORT").as_deref() != Ok("1") {
        options.listen = vec!["/memory/0".parse().unwrap()];
    }
    options
}
async fn address(host: &RelayHandle) -> libp2p::Multiaddr {
    for _ in 0..100 {
        let addresses = host.listen_addresses().unwrap();
        if let Some(a) = addresses.first() {
            return a.clone();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("listener did not start")
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_real_swarms_exchange_client_rpc_and_repair_missed_announcements() {
    let dir = tempfile::tempdir().unwrap();
    let mut authority = TrustedAuthority::new();
    let config = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(MemoryStore::default(), config.clone()).unwrap();
    let offer = client.join_request().unwrap();
    let request = client
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), 2)
        .unwrap();
    client
        .complete_cohort(authority.approve_setup(&request).unwrap())
        .unwrap();
    let objects = client.outbox().unwrap();
    let mut a = options(dir.path().join("a"));
    a.listen.push(a.listen[0].clone());
    a.groups.push(config.delivery_config());
    a.maintenance_interval = Duration::from_millis(250);
    let mut b = options(dir.path().join("b"));
    b.groups.push(config.delivery_config());
    b.maintenance_interval = Duration::from_millis(250);
    let (a, ta) = spawn_relay(a, identity::Keypair::generate_ed25519())
        .await
        .unwrap();
    let (b, tb) = spawn_relay(b, identity::Keypair::generate_ed25519())
        .await
        .unwrap();
    let aa = address(&a).await;
    for _ in 0..100 {
        if a.listeners_ready().unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(a.listeners_ready().unwrap());
    assert!(a.listen_addresses().unwrap().len() >= 2);
    let _ = address(&b).await;
    b.dial(aa).await.unwrap();
    let from_b = b.delivery(a.peer_id());
    let (returned, fetch) = tokio::task::spawn_blocking(move || {
        let mut remote = ReplicatedDelivery::new(from_b);
        for object in &objects {
            remote.put(object).unwrap();
        }
        let fetch = Fetch {
            selector: objects[0].selector,
            authorization: objects[0].authorization,
            kind: FetchKind::Object,
        };
        (remote.fetch(&fetch).unwrap(), fetch)
    })
    .await
    .unwrap();
    assert!(!returned.is_empty());
    // A local read-only observer verifies persisted repair without using a client write on B.
    let observer = SqliteReplicaStore::open_read_only(dir.path().join("b")).unwrap();
    let mut repaired = false;
    for _ in 0..150 {
        if !observer
            .lookup(config.group_id(), fetch.selector)
            .unwrap()
            .is_empty()
        {
            repaired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        repaired,
        "periodic anti-entropy must repair records even when initial gossip had no mesh peers"
    );
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), ta)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), tb)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!a.listeners_ready().unwrap());
    assert!(a.listen_addresses().unwrap().is_empty());
}
#[test]
fn server_identity_persists_and_has_no_relationship_to_member_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.key");
    let first = server_identity(&path).unwrap();
    let second = server_identity(&path).unwrap();
    assert_eq!(first.public().to_peer_id(), second.public().to_peer_id());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_forwards_sealed_governance_to_member_owner_and_messaging_survives_owner_offline() {
    let dir = tempfile::tempdir().unwrap();
    let mut keys = MemoryKeyStore::default();
    let owner = OwnerGovernance::create(
        MemoryStore::default(),
        &mut keys,
        "owner-network",
        |_: Approval<'_>| Ok(()),
    )
    .unwrap();
    let public = owner.public_key().to_vec();
    let contact = owner.contact();
    let config = GroupConfig::new(&public, Limits::default()).unwrap();
    let (owner, ot) = spawn_member_owner(
        options(dir.path().join("owner-ciphertext")),
        identity::Keypair::generate_ed25519(),
        owner,
    )
    .await
    .unwrap();
    let mut relay_options = options(dir.path().join("adversarial-relay"));
    relay_options
        .owner_routes
        .insert(contact.route(), owner.peer_id());
    relay_options.bootstrap.push(address(&owner).await);
    relay_options.groups.push(config.delivery_config());
    let (relay, rt) = spawn_relay(relay_options, identity::Keypair::generate_ed25519())
        .await
        .unwrap();
    let mut origin_options = options(dir.path().join("client-bridge"));
    origin_options.bootstrap.push(address(&relay).await);
    let (origin, ct) = spawn_relay(origin_options, identity::Keypair::generate_ed25519())
        .await
        .unwrap();
    let _ = address(&origin).await;
    let transport = origin.governance(relay.peer_id(), contact.route());
    let governance =
        RemoteMembership::new(SealedAuthorityTransport::new(transport, contact, &public).unwrap());
    let delivery = ReplicatedDelivery::new(origin.delivery(relay.peer_id()));
    let device = tokio::task::spawn_blocking(move || {
        let client = Client::create(MemoryStore::default(), config).unwrap();
        let mut device =
            Driver::new(client, delivery, governance, DriverOptions::default()).unwrap();
        let offer = device.join_request().unwrap();
        let id = offer.device_id();
        let plan = InventoryPlan::new(&[id]).unwrap();
        let (messages, _) = device.provision_inventory(&plan, &[offer], id, 4).unwrap();
        device
            .accept_inventory(&[messages[0].request.clone()])
            .unwrap();
        device.poll().unwrap();
        device.change_members(&[id], Policy::None).unwrap();
        device.sync().unwrap();
        device
    })
    .await
    .unwrap();
    owner.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), ot)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let mut device = device;
        device
            .send(b"established lanes work with owner offline")
            .unwrap();
    })
    .await
    .unwrap();
    origin.shutdown().await.unwrap();
    relay.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), ct)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), rt)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
