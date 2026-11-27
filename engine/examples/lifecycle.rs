//! Persistent multi-producer lifecycle and adversarial relay measurement, using real primitives.
use coppice::*;
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
type Db = SqliteStore<MemoryWitness>;
struct Allow;
impl ApprovalPolicy for Allow {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        Ok(())
    }
}
type Owner = Arc<Mutex<OwnerGovernance<Db, Allow>>>;
type Nodes = Arc<Mutex<Vec<ReplicaServer<SqliteReplicaStore>>>>;
#[derive(Default)]
struct Meter {
    delivery_up: u64,
    delivery_down: u64,
    owner_up: u64,
    owner_down: u64,
    repair_up: u64,
    repair_down: u64,
}
type M = Arc<Mutex<Meter>>;
struct Governance {
    owner: Owner,
    meter: M,
    online: Arc<AtomicBool>,
}
impl AuthorityTransport for Governance {
    fn exchange(&mut self, b: &[u8]) -> Result<Vec<u8>> {
        if !self.online.load(Ordering::SeqCst) {
            return Err(Error::Storage("fixture owner offline".into()));
        }
        let r = self.owner.lock().unwrap().handle(b)?;
        let mut m = self.meter.lock().unwrap();
        m.owner_up += b.len() as u64;
        m.owner_down += r.len() as u64;
        Ok(r)
    }
}
struct Relay {
    nodes: Nodes,
    selected: Arc<AtomicUsize>,
    meter: M,
    tamper: Arc<AtomicBool>,
}
impl DeliveryTransport for Relay {
    fn server_identity(&self) -> Id {
        let mut id = [0; 32];
        id[0] = self.selected.load(Ordering::SeqCst) as u8 + 1;
        id
    }
    fn exchange(&mut self, b: &[u8]) -> Result<Vec<u8>> {
        let n = self.selected.load(Ordering::SeqCst);
        let mut r = self.nodes.lock().unwrap()[n].handle(b)?;
        let mut m = self.meter.lock().unwrap();
        m.delivery_up += b.len() as u64;
        m.delivery_down += r.len() as u64;
        drop(m);
        if self.tamper.load(Ordering::SeqCst) && !r.is_empty() {
            r[0] ^= 1;
        }
        Ok(r)
    }
}
type Device =
    Driver<Db, ReplicatedDelivery<Relay>, RemoteMembership<SealedAuthorityTransport<Governance>>>;
fn drain(d: &mut Device) -> Result<()> {
    for _ in 0..4096 {
        let r = d.poll()?;
        if r.events.is_empty() && !r.mailbox_more {
            return Ok(());
        }
    }
    Err(Error::Limit)
}
fn db(root: &Path, name: &str) -> Result<Db> {
    SqliteStore::open(
        root.join(format!("{name}.sqlite")),
        MemoryWitness::default(),
        [7; 32],
    )
}
#[derive(Default)]
struct Exchange {
    offers: BTreeMap<Id, VecDeque<JoinRequest>>,
    leases: BTreeMap<(Id, Id), JoinRequest>,
    queued: Vec<EnrollmentDelivery>,
}
impl EnrollmentExchange for Exchange {
    fn claim_offer(&mut self, member: Id, work: Id) -> Result<JoinRequest> {
        if let Some(o) = self.leases.get(&(member, work)) {
            return Ok(o.clone());
        }
        let o = self
            .offers
            .get_mut(&member)
            .and_then(VecDeque::pop_front)
            .ok_or(Error::Inventory)?;
        self.leases.insert((member, work), o.clone());
        Ok(o)
    }
    fn deliver(&mut self, d: &EnrollmentDelivery) -> Result<()> {
        if !self
            .queued
            .iter()
            .any(|o| o.request.selector == d.request.selector)
        {
            self.queued.push(d.clone());
        }
        Ok(())
    }
}
fn deliver(ds: &mut [Device], ids: &[Id], ex: &mut Exchange, offline: Option<usize>) -> Result<()> {
    let mut deferred = Vec::new();
    for d in std::mem::take(&mut ex.queued) {
        let i = ids
            .iter()
            .position(|id| *id == d.recipient)
            .ok_or(Error::State)?;
        if Some(i) == offline {
            deferred.push(d);
        } else {
            ds[i].accept_inventory(&[d.request])?;
        }
    }
    ex.queued = deferred;
    for (i, d) in ds.iter_mut().enumerate() {
        if Some(i) != offline {
            drain(d)?;
        }
    }
    Ok(())
}
struct Link<'a> {
    source: &'a ReplicaServer<SqliteReplicaStore>,
    meter: M,
}
impl ReplicaNetwork for Link<'_> {
    fn publish(&mut self, _: &str, _: Id, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn exchange(&mut self, _: &[u8], _: &str, b: &[u8]) -> Result<Vec<u8>> {
        let r = self.source.handle_peer(b)?;
        let mut m = self.meter.lock().unwrap();
        m.repair_up += b.len() as u64;
        m.repair_down += r.len() as u64;
        Ok(r)
    }
}
fn repair(nodes: &Nodes, group: Id, meter: &M) -> Result<()> {
    let mut ns = nodes.lock().unwrap();
    let (a, b) = ns.split_at_mut(1);
    let mut after = None;
    loop {
        let p = b[0].reconcile(
            &mut Link {
                source: &a[0],
                meter: meter.clone(),
            },
            b"untrusted peer",
            group,
            after,
            64,
            8 * 1024 * 1024,
        )?;
        match p.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok(())
}
fn disk(root: &Path, prefix: &str) -> u64 {
    std::fs::read_dir(root)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .map(|e| e.metadata().unwrap().len())
        .sum()
}
fn phase(
    label: &str,
    ds: &[Device],
    nodes: &Nodes,
    meter: &M,
    root: &Path,
    time: Instant,
) -> Result<String> {
    eprintln!("completed phase {label}");
    let m = std::mem::take(&mut *meter.lock().unwrap());
    let sizes = ds
        .iter()
        .map(|d| d.client().storage().load().map(|s| s.unwrap().bytes.len()))
        .collect::<Result<Vec<_>>>()?;
    let ns = nodes.lock().unwrap();
    Ok(format!("{{\"phase\":\"{label}\",\"seconds\":{:.4},\"delivery_upload\":{},\"delivery_download\":{},\"owner_upload\":{},\"owner_download\":{},\"repair_request\":{},\"repair_response\":{},\"snapshot_total\":{},\"snapshot_max\":{},\"endpoint_file_bytes\":{},\"owner_file_bytes\":{},\"relay_file_bytes\":{},\"relay0_objects\":{},\"relay1_objects\":{}}}",time.elapsed().as_secs_f64(),m.delivery_up,m.delivery_down,m.owner_up,m.owner_down,m.repair_up,m.repair_down,sizes.iter().sum::<usize>(),sizes.iter().max().unwrap(),disk(root,"device"),disk(root,"owner"),disk(root,"relay"),ns[0].storage().usage()?.0,ns[1].storage().usage()?.0))
}
fn main() -> Result<()> {
    let n = std::env::args()
        .nth(1)
        .map(|s| s.parse::<usize>().unwrap())
        .unwrap_or(8);
    if !(4..=64).contains(&n) {
        return Err(Error::Limit);
    }
    let root = tempfile::tempdir().map_err(|e| Error::Storage(e.to_string()))?;
    let root = root.path();
    let start = Instant::now();
    let mut time = Instant::now();
    let meter = M::default();
    let online = Arc::new(AtomicBool::new(true));
    let owner = OwnerGovernance::create(
        db(root, "owner")?,
        &mut MemoryKeyStore::default(),
        "fixture owner",
        Allow,
    )?;
    let contact = owner.contact();
    let config = GroupConfig::new(
        owner.public_key(),
        Limits {
            roster_capacity: (n * 2).next_power_of_two() as u64,
            catalogs: 8 * n,
            private_ticket_bytes: 64 * 1024 * 1024,
            retained_eras: 16,
            ..Limits::default()
        },
    )?;
    let pinned = owner.public_key().to_vec();
    let owner = Arc::new(Mutex::new(owner));
    let mut ns = Vec::new();
    for i in 0..2 {
        let mut node = ReplicaServer::new(
            SqliteReplicaStore::open(root.join(format!("relay{i}.sqlite")))?,
            QuotaAdmission,
            ReplicaLimits::default(),
        );
        node.configure(&config.delivery_config())?;
        ns.push(node);
    }
    let nodes = Arc::new(Mutex::new(ns));
    let selected = Arc::new(AtomicUsize::new(0));
    let tamper = Arc::new(AtomicBool::new(false));
    let mut ds = Vec::new();
    for i in 0..n {
        ds.push(Driver::new(
            Client::create(db(root, &format!("device{i}"))?, config.clone())?,
            ReplicatedDelivery::new(Relay {
                nodes: nodes.clone(),
                selected: selected.clone(),
                meter: meter.clone(),
                tamper: tamper.clone(),
            }),
            RemoteMembership::new(SealedAuthorityTransport::new(
                Governance {
                    owner: owner.clone(),
                    meter: meter.clone(),
                    online: online.clone(),
                },
                contact.clone(),
                &pinned,
            )?),
            DriverOptions {
                download_bytes: 32 * 1024 * 1024,
                ..DriverOptions::default()
            },
        )?);
    }
    let ids = ds
        .iter()
        .map(|d| d.join_request().map(|o| o.device_id()))
        .collect::<Result<Vec<_>>>()?;
    let plan = InventoryPlan::new(&ids)?;
    for producer in &ids[..3] {
        for publisher in plan.publishers() {
            let i = ids.iter().position(|id| *id == publisher).unwrap();
            let needed = plan.required_offers(publisher, *producer)?;
            let offers = ds
                .iter()
                .map(Driver::join_request)
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .filter(|o| needed.contains(&o.device_id()))
                .collect::<Vec<_>>();
            let (deliveries, _) = ds[i].provision_inventory(&plan, &offers, *producer, 3)?;
            for d in deliveries {
                let j = ids.iter().position(|id| *id == d.recipient).unwrap();
                ds[j].accept_inventory(std::slice::from_ref(&d.request))?;
                ds[i]
                    .client_mut()
                    .acknowledge_enrollment(d.request.selector)?;
            }
            for d in &mut ds {
                drain(d)?;
            }
        }
    }
    let mut phases = vec![phase(
        "three-producer-inventory",
        &ds,
        &nodes,
        &meter,
        root,
        time,
    )?];
    time = Instant::now();
    ds[0].change_members(&ids, Policy::AllRetained)?;
    for d in &mut ds[1..] {
        d.sync()?;
    }
    phases.push(phase("genesis", &ds, &nodes, &meter, root, time)?);
    time = Instant::now();
    online.store(false, Ordering::SeqCst);
    for d in &mut ds[..3] {
        d.refresh_keys()?;
        for _ in 0..4 {
            d.send(b"persistent asynchronous producer")?;
        }
    }
    for d in &mut ds[..n - 1] {
        drain(d)?;
    }
    online.store(true, Ordering::SeqCst);
    phases.push(phase(
        "three-producer-offline-owner-backlog",
        &ds,
        &nodes,
        &meter,
        root,
        time,
    )?);
    time = Instant::now();
    let mut ex = Exchange::default();
    for (i, d) in ds.iter_mut().enumerate() {
        ex.offers.insert(
            ids[i],
            d.client_mut()
                .reserve_enrollment(plan.publishers().len() as u32 + 1)?
                .into(),
        );
    }
    let policy = InventoryPolicy {
        low_water: 32,
        target_tickets: 36,
        forecast: 64,
    };
    let work = ds[0].maintain_inventory(policy.clone())?.0;
    if work.is_empty() {
        return Err(Error::Storage(
            "fixture did not reach replenishment low water".into(),
        ));
    }
    let repeated = ds[0].maintain_inventory(policy.clone())?.0;
    if work.iter().map(InventoryWork::id).collect::<Vec<_>>()
        != repeated.iter().map(InventoryWork::id).collect::<Vec<_>>()
    {
        return Err(Error::State);
    }
    for w in &work {
        let i = ids.iter().position(|id| *id == w.recipient()).unwrap();
        if i == n - 1 {
            continue;
        }
        ds[i].execute_inventory_work(w, &mut ex)?;
        let leases = ex.leases.len();
        ds[i].execute_inventory_work(w, &mut ex)?;
        if ex.leases.len() != leases {
            return Err(Error::State);
        }
        deliver(&mut ds, &ids, &mut ex, Some(n - 1))?;
    }
    let incomplete = ds[0].client().inventory_status(32)?;
    if incomplete.retired_catalogs != 0 {
        return Err(Error::State);
    }
    phases.push(phase(
        "offline-holder-maintenance-deferred",
        &ds,
        &nodes,
        &meter,
        root,
        time,
    )?);
    time = Instant::now();
    for w in &work {
        if w.recipient() == ids[n - 1] {
            ds[n - 1].execute_inventory_work(w, &mut ex)?;
        }
    }
    deliver(&mut ds, &ids, &mut ex, None)?;
    ds[0].maintain_inventory(policy)?;
    if ds[0].client().inventory_status(32)?.retired_catalogs == 0 {
        return Err(Error::State);
    }
    phases.push(phase(
        "holder-return-readiness-retirement",
        &ds,
        &nodes,
        &meter,
        root,
        time,
    )?);
    time = Instant::now();
    repair(&nodes, config.group_id(), &meter)?;
    selected.store(1, Ordering::SeqCst);
    let before = ds[n - 1].client().storage().load()?.unwrap().revision;
    tamper.store(true, Ordering::SeqCst);
    if ds[n - 1].poll().is_ok() {
        return Err(Error::State);
    }
    tamper.store(false, Ordering::SeqCst);
    if ds[n - 1].client().storage().load()?.unwrap().revision != before {
        return Err(Error::State);
    }
    for d in &mut ds {
        drain(d)?;
    }
    phases.push(phase(
        "repair-failover-forged-response",
        &ds,
        &nodes,
        &meter,
        root,
        time,
    )?);
    time = Instant::now();
    selected.store(0, Ordering::SeqCst);
    ds[0].change_members(&ids[..n - 1], Policy::AllRetained)?;
    for d in &mut ds[1..n - 1] {
        d.sync()?;
    }
    let old = ds[n - 1].client().current_era()?;
    ds[n - 1].sync()?;
    if ds[n - 1].client().current_era()? != old {
        return Err(Error::State);
    }
    ds[0].send(b"after removal")?;
    for d in &mut ds[..n - 1] {
        drain(d)?;
    }
    ds[0].change_members(&ids, Policy::AllRetained)?;
    for d in &mut ds[1..] {
        d.sync()?;
    }
    for i in 0..n {
        let d = ds.remove(i);
        let (c, t, a) = d.into_parts();
        ds.insert(
            i,
            Driver::new(
                Client::open(c.into_store())?,
                t,
                a,
                DriverOptions::default(),
            )?,
        );
    }
    phases.push(phase(
        "removal-return-restart",
        &ds,
        &nodes,
        &meter,
        root,
        time,
    )?);
    println!("{{\"devices\":{n},\"producers\":3,\"providers\":\"SQLite endpoints/owner/two replicas; volatile independent witnesses and owner KEM; in-process framed RPC; real suite\",\"phases\":[{}],\"seconds\":{:.4}}}",phases.join(","),start.elapsed().as_secs_f64());
    #[cfg(feature = "metrics")]
    print_metrics();
    Ok(())
}

#[cfg(feature = "metrics")]
fn print_metrics() {
    for m in take_protocol_metrics() {
        eprintln!(
            "metric {} calls={} seconds={:.6} max_seconds={:.6}",
            m.operation,
            m.calls,
            m.nanos as f64 / 1e9,
            m.max_nanos as f64 / 1e9
        );
    }
}
