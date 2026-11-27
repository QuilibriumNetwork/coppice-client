//! Runnable composition/real-process regression. The local provider below uses direct
//! loopback libp2p for testing; it DOES NOT conceal source addresses. Replace that daemon
//! with a reviewed concealed-origin provider in an actual deployment. No endpoint fallback.
#[cfg(unix)]
mod demo {
    use coppice::{network::*, *};
    use libp2p::{identity, Multiaddr, PeerId};
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixListener,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };
    type Db = SqliteStore<MemoryWitness>;
    type Device = ProtectedDriver<Db, SocketOrigin, SocketOrigin>;
    struct ProcessRelay {
        child: Child,
        peer: PeerId,
        address: Multiaddr,
    }
    impl Drop for ProcessRelay {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    impl ProcessRelay {
        fn start(
            binary: &Path,
            root: &Path,
            name: &str,
            group: &Path,
            peer: &Multiaddr,
            owner: Option<PeerId>,
        ) -> std::result::Result<Self, Box<dyn std::error::Error + Send + Sync>> {
            let mut command = Command::new(binary);
            command
                .arg(root.join(format!("{name}.sqlite")))
                .arg(root.join(format!("{name}.key")))
                .arg("--group")
                .arg(group)
                .arg("--peer")
                .arg(peer.to_string())
                .args(["--maintenance-seconds", "1"]);
            if let Some(owner) = owner {
                command.arg("--owner-peer").arg(owner.to_string());
            }
            let mut child = command
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            let stderr = child.stderr.take().ok_or("missing child stderr")?;
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines() {
                    match line {
                        Ok(line) => {
                            let _ = tx.send(line);
                        }
                        Err(_) => break,
                    }
                }
            });
            let result = (|| {
                let deadline = Instant::now() + Duration::from_secs(20);
                let mut peer = None;
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let line = rx.recv_timeout(remaining)?;
                    if let Some(p) = line.strip_prefix("server ") {
                        peer = Some(p.parse()?);
                    }
                    if let Some(a) = line.strip_prefix("listening ") {
                        return Ok((peer.ok_or("missing child identity")?, a.parse()?));
                    }
                }
            })();
            match result {
                Ok((peer, address)) => Ok(Self {
                    child,
                    peer,
                    address,
                }),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(e)
                }
            }
        }
    }
    async fn address(h: &RelayHandle) -> Result<Multiaddr> {
        for _ in 0..200 {
            if let Some(a) = h.listen_addresses()?.first() {
                return Ok(a.clone());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(Error::State)
    }
    fn db(root: &Path, name: &str) -> Result<Db> {
        SqliteStore::open(
            root.join(format!("{name}.sqlite")),
            MemoryWitness::default(),
            [7; 32],
        )
    }
    fn provider(socket: &Path) -> Result<SocketOrigin> {
        SocketOrigin::new(socket, Duration::from_secs(20))
    }
    fn route(bridge: &RelayHandle, peer: PeerId) -> Result<ConcealedRoute> {
        ConcealedRoute::new(bridge.delivery(peer).server_identity(), peer.to_bytes())
    }
    fn pump(ds: &mut [Device], exchange: &mut StoredEnrollment<Db>) -> Result<()> {
        for d in ds {
            let member = d.client().device_id()?;
            for item in exchange.pending(member, None, 64)? {
                match &item {
                    PrivateEnrollment::Delivery(delivery) => {
                        d.accept_inventory(std::slice::from_ref(&delivery.request))?;
                    }
                    PrivateEnrollment::Work(work) => {
                        d.execute_inventory_work(work, exchange)?;
                    }
                }
                exchange.acknowledge(member, item.id())?;
            }
            let mut drained = false;
            for _ in 0..4096 {
                let report = d.poll()?;
                if !report.mailbox_more {
                    drained = true;
                    break;
                }
            }
            if !drained {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
    fn provision(
        ds: &mut [Device],
        exchange: &mut StoredEnrollment<Db>,
        producer: Id,
    ) -> Result<()> {
        let ids = ds
            .iter()
            .map(|d| d.client().device_id())
            .collect::<Result<Vec<_>>>()?;
        let plan = InventoryPlan::new(&ids)?;
        for publisher in plan.publishers() {
            let work = coppice_work_id(&plan, publisher, producer);
            let mut offers = Vec::new();
            for id in plan.required_offers(publisher, producer)? {
                let index = ids.iter().position(|v| *v == id).ok_or(Error::State)?;
                let offers_for_member = ds[index].client_mut().reserve_enrollment(1)?;
                exchange.publish_offer(&offers_for_member[0])?;
                offers.push(exchange.claim_offer(id, work)?);
            }
            let index = ids
                .iter()
                .position(|id| *id == publisher)
                .ok_or(Error::State)?;
            let (deliveries, _) = ds[index].provision_inventory(&plan, &offers, producer, 8)?;
            for delivery in deliveries {
                exchange.deliver(&delivery)?;
            }
            pump(ds, exchange)?;
        }
        Ok(())
    }
    // Application-local ceremony idempotency token; protocol work emitted by Driver has its own ID.
    fn coppice_work_id(plan: &InventoryPlan, publisher: Id, producer: Id) -> Id {
        use sha3::{
            digest::{ExtendableOutput, Update, XofReader},
            Shake256,
        };
        let mut h = Shake256::default();
        h.update(b"deployment fixture ceremony");
        h.update(&plan.to_private_bytes());
        h.update(&publisher);
        h.update(&producer);
        let mut id = [0; 32];
        h.finalize_xof().read(&mut id);
        id
    }
    pub async fn run() -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let binary = std::env::args()
            .nth(1)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("target/debug/coppice-relay"));
        let n: usize = std::env::args()
            .nth(2)
            .map(|s| s.parse())
            .transpose()?
            .unwrap_or(4);
        if !(2..=64).contains(&n) {
            return Err("expected 2..=64 fixture members".into());
        }
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let approvals = Arc::new(Mutex::new(StoredApprovals::create(db(root, "approvals")?)?));
        let allowed = Arc::new(Mutex::new(Vec::<Id>::new()));
        let expected_group = Arc::new(Mutex::new([0; 32]));
        let policy = {
            let approvals = approvals.clone();
            let allowed = allowed.clone();
            let group = expected_group.clone();
            move |d: Approval<'_>| {
                let ids = allowed.lock().map_err(|_| Error::State)?;
                let group = *group.lock().map_err(|_| Error::State)?;
                // Explicit fixture application policy, supplied independently of requester signatures.
                // A real UI reads StoredApprovals::pending and records permit/reject locally.
                let accepted = match &d {
                    Approval::Inventory(r) => {
                        r.group_id() == group
                            && r.members().iter().all(|id| ids.contains(id))
                            && r.producers().iter().all(|id| ids.contains(id))
                            && ids.contains(&r.publisher())
                    }
                    Approval::Membership(r) => {
                        r.group_id() == group
                            && r.members().len() == ids.len()
                            && r.members().iter().all(|id| ids.contains(id))
                            && *r.policy() == Policy::AllRetained
                    }
                    _ => false,
                };
                let mut a = approvals.lock().map_err(|_| Error::State)?;
                let commitment = d.commitment();
                match a.authorize(d) {
                    Ok(()) => return Ok(()),
                    Err(Error::Unauthorized) => (),
                    Err(e) => return Err(e),
                }
                if !accepted {
                    return Err(Error::Unauthorized);
                }
                a.permit(commitment, u64::MAX)?;
                Ok(())
            }
        };
        let mut keys = MemoryKeyStore::default();
        let owner = OwnerGovernance::create(db(root, "owner")?, &mut keys, "owner", policy)?;
        let contact = owner.contact();
        let config = GroupConfig::new(owner.public_key(), Limits::default())?;
        *expected_group.lock().unwrap() = config.group_id();
        let clients = (0..n)
            .map(|i| Client::create(db(root, &format!("member-{i}"))?, config.clone()))
            .collect::<Result<Vec<_>>>()?;
        *allowed.lock().unwrap() = clients
            .iter()
            .map(Client::device_id)
            .collect::<Result<Vec<_>>>()?;
        let (owner, owner_task) = spawn_member_owner(
            RelayOptions::new(root.join("owner-relay.sqlite")),
            identity::Keypair::generate_ed25519(),
            owner,
        )
        .await?;
        let service = root.join("group.service");
        let mut file = std::fs::OpenOptions::new();
        file.create_new(true).write(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        {
            use std::io::Write;
            file.open(&service)?
                .write_all(&config.delivery_config().to_service_bytes())?;
        }
        let a = ProcessRelay::start(
            &binary,
            root,
            "relay-a",
            &service,
            &address(&owner).await?,
            Some(owner.peer_id()),
        )?;
        let b = ProcessRelay::start(
            &binary,
            root,
            "relay-b",
            &service,
            &a.address,
            Some(owner.peer_id()),
        )?;
        let mut opts = RelayOptions::new(root.join("provider-relay.sqlite"));
        opts.bootstrap = vec![a.address.clone(), b.address.clone()];
        let (bridge, bridge_task) =
            spawn_relay(opts, identity::Keypair::generate_ed25519()).await?;
        let _ = address(&bridge).await?;
        let socket = root.join("protected-provider.sock");
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_worker = stop.clone();
        let provider_bridge = bridge.clone();
        let proxy = std::thread::spawn(move || {
            while !stop_worker.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
                let request = match ProtectedProxyRequest::read_from(&mut stream) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("fixture provider input: {e}");
                        continue;
                    }
                };
                let result = (|| {
                    let peer =
                        PeerId::from_bytes(request.handle()).map_err(|_| Error::Malformed)?;
                    let server = provider_bridge.delivery(peer).server_identity();
                    if server != request.expected_server() {
                        return Err(Error::Unauthorized);
                    }
                    let bytes = if let Some(owner) = request.owner_route() {
                        AuthorityTransport::exchange(
                            &mut provider_bridge.governance(peer, owner),
                            request.request(),
                        )?
                    } else {
                        DeliveryTransport::exchange(
                            &mut provider_bridge.delivery(peer),
                            request.request(),
                        )?
                    };
                    if bytes.len() > request.max_response_bytes() {
                        return Err(Error::Limit);
                    }
                    Ok(ConcealedReply { server, bytes })
                })();
                if let Err(e) = &result {
                    eprintln!("fixture provider exchange: {e}");
                }
                let _ = request.write_reply(&mut stream, result);
            }
        });
        let socket_worker = socket.clone();
        let bridge_worker = bridge.clone();
        let root_worker = root.to_owned();
        let contact_worker = contact.clone();
        let (mut ds, mut exchange) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut ds = clients
                .into_iter()
                .map(|c| {
                    connect_protected(
                        c,
                        provider(&socket_worker)?,
                        route(&bridge_worker, a.peer)?,
                        provider(&socket_worker)?,
                        route(&bridge_worker, a.peer)?,
                        contact_worker.clone(),
                        DriverOptions::default(),
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let mut ex = StoredEnrollment::create(
                db(&root_worker, "enrollment")?,
                config.group_id(),
                EnrollmentLimits::default(),
            )?;
            let ids = ds
                .iter()
                .map(|d| d.client().device_id())
                .collect::<Result<Vec<_>>>()?;
            provision(&mut ds, &mut ex, ids[0])?;
            ds[0].change_members(&ids, Policy::AllRetained)?;
            for d in &mut ds[1..] {
                d.sync()?;
            }
            ds[0].send(b"before owner offline")?;
            pump(&mut ds, &mut ex)?;
            Ok((ds, ex))
        })
        .await??;
        // Wait for independently running B to repair every ciphertext from A, then restart B.
        // Read-only observers do not insert data or supply protocol responses.
        let observer_a = SqliteReplicaStore::open_read_only(root.join("relay-a.sqlite"))?;
        let observer_b = SqliteReplicaStore::open_read_only(root.join("relay-b.sqlite"))?;
        let mut repaired = false;
        for _ in 0..200 {
            if observer_a.usage()?.0 == observer_b.usage()?.0 {
                repaired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !repaired {
            return Err("independent relay repair did not complete".into());
        }
        drop(observer_a);
        drop(observer_b);
        let b_peer = b.peer;
        drop(b);
        let b = ProcessRelay::start(
            &binary,
            root,
            "relay-b",
            &service,
            &a.address,
            Some(owner.peer_id()),
        )?;
        if b.peer != b_peer {
            return Err("relay identity changed after restart".into());
        }
        bridge.dial(b.address.clone()).await?;
        // Stop governance; established reception and sending must continue asynchronously.
        owner.shutdown().await?;
        owner_task.await??;
        let socket_restart = socket.clone();
        let bridge_restart = bridge.clone();
        let ds = tokio::task::spawn_blocking(move || -> Result<_> {
            ds[0].send(b"owner offline")?;
            pump(&mut ds, &mut exchange)?;
            for d in &ds[1..] {
                if d.client().storage().messages()?.len() != 2 {
                    eprintln!("fixture: missing owner-offline message");
                    return Err(Error::State);
                }
            }
            Ok((ds, exchange))
        })
        .await??;
        // A is now unavailable. Reopened endpoints move to B without querying the absent owner.
        drop(a);
        tokio::task::spawn_blocking(move || -> Result<_> {
            let (ds, exchange) = ds;
            let mut reopened = Vec::new();
            for d in ds {
                let (c, t, a) = d.into_parts();
                reopened.push(Driver::new(
                    Client::open(c.into_store())?,
                    {
                        drop(t);
                        ReplicatedDelivery::new(ConcealedChannel::new(
                            provider(&socket_restart)?,
                            route(&bridge_restart, b_peer)?,
                        ))
                    },
                    a,
                    DriverOptions::default(),
                )?);
            }
            let mut exchange =
                StoredEnrollment::open(exchange.into_store(), EnrollmentLimits::default())?;
            reopened[0].send(b"after endpoint restart")?;
            pump(&mut reopened, &mut exchange)?;
            for d in &reopened[1..] {
                if d.client().storage().messages()?.len() != 3 {
                    eprintln!("fixture: missing message after failover");
                    return Err(Error::State);
                }
            }
            Ok(())
        })
        .await??;
        stop.store(true, Ordering::SeqCst);
        proxy.join().map_err(|_| "provider thread panicked")?;
        bridge.shutdown().await?;
        bridge_task.await??;
        drop(b);
        println!("{{\"members\":{n},\"relay_processes\":2,\"messages_per_recipient\":3,\"owner_offline\":true,\"endpoint_restart\":true,\"relay_restart\":true,\"relay_failover\":true,\"protected_provider_ipc\":true,\"source_concealment\":false,\"native_keystore\":false}}");
        Ok(())
    }
}
#[cfg(unix)]
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    demo::run().await
}
#[cfg(not(unix))]
fn main() {
    eprintln!("The local Unix provider demo requires Unix. connect_protected is portable.");
}
