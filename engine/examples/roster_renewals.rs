//! Isolated delivery/owner accounting for unchanged-roster renewals. Uses real primitives.
use coppice::*;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
#[derive(Default)]
struct Bytes {
    up: u64,
    down: u64,
    calls: u64,
}
type Meter = Arc<Mutex<Bytes>>;
fn count(m: &Meter, request: &[u8], response: &[u8]) {
    assert_eq!(request.len() % 128, 0);
    assert_eq!(response.len() % 128, 0);
    let mut m = m.lock().unwrap();
    m.up += request.len() as u64;
    m.down += response.len() as u64;
    m.calls += 1;
}
fn take(m: &Meter) -> Bytes {
    std::mem::take(&mut *m.lock().unwrap())
}
struct Allow;
impl ApprovalPolicy for Allow {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        Ok(())
    }
}
type Owner = Arc<Mutex<OwnerGovernance<MemoryStore, Allow>>>;
struct OwnerRpc {
    owner: Owner,
    meter: Meter,
    online: Arc<AtomicBool>,
}
impl AuthorityTransport for OwnerRpc {
    fn exchange(&mut self, r: &[u8]) -> Result<Vec<u8>> {
        if !self.online.load(Ordering::SeqCst) {
            return Err(Error::Storage("benchmark owner is offline".into()));
        }
        let response = self.owner.lock().unwrap().handle(r)?;
        count(&self.meter, r, &response);
        Ok(response)
    }
}
struct DeliveryRpc {
    inner: MemoryDelivery,
    meter: Meter,
}
impl DeliveryTransport for DeliveryRpc {
    fn exchange(&mut self, r: &[u8]) -> Result<Vec<u8>> {
        let response = self.inner.handle(r)?;
        count(&self.meter, r, &response);
        Ok(response)
    }
}
#[derive(Default)]
struct Publications {
    count: usize,
    bytes: usize,
    largest: usize,
}
type Published = Arc<Mutex<Publications>>;
struct Observed {
    inner: RemoteDelivery<DeliveryRpc>,
    published: Published,
}
impl Transport for Observed {
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        self.inner.register(r)
    }
    fn put(&mut self, o: &Outbound) -> Result<()> {
        self.inner.put(o)?;
        let mut p = self.published.lock().unwrap();
        p.count += 1;
        p.bytes += o.bytes.len();
        p.largest = p.largest.max(o.bytes.len());
        Ok(())
    }
    fn fetch(&mut self, r: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.inner.fetch(r)
    }
    fn fetch_batch(&mut self, r: &[Fetch]) -> Result<Vec<Vec<Vec<u8>>>> {
        self.inner.fetch_batch(r)
    }
    fn poll(&mut self, m: &Fetch, after: u64, limit: usize) -> Result<DeliveryPage> {
        self.inner.poll(m, after, limit)
    }
    fn poll_scoped(
        &mut self,
        m: &Fetch,
        c: &std::collections::BTreeMap<Id, u64>,
        limit: usize,
    ) -> Result<ScopedDeliveryPage> {
        self.inner.poll_scoped(m, c, limit)
    }
}
type Device = Driver<MemoryStore, Observed, RemoteMembership<SealedAuthorityTransport<OwnerRpc>>>;
fn phase(
    label: &str,
    d: &Device,
    delivery: &MemoryDelivery,
    dm: &Meter,
    om: &Meter,
    p: &Published,
    elapsed: f64,
) -> Result<String> {
    let delivery_bytes = take(dm);
    let owner_bytes = take(om);
    let published = std::mem::take(&mut *p.lock().unwrap());
    let endpoint = d
        .client()
        .storage()
        .load()?
        .ok_or(Error::State)?
        .bytes
        .len();
    Ok(format!("{{\"phase\":\"{label}\",\"delivery_upload\":{},\"delivery_download\":{},\"delivery_rpcs\":{},\"owner_upload\":{},\"owner_download\":{},\"owner_rpcs\":{},\"published_records\":{},\"record_bytes\":{},\"largest_record_bytes\":{},\"endpoint_snapshot_bytes\":{endpoint},\"relay_objects\":{},\"seconds\":{elapsed:.3}}}",delivery_bytes.up,delivery_bytes.down,delivery_bytes.calls,owner_bytes.up,owner_bytes.down,owner_bytes.calls,published.count,published.bytes,published.largest,delivery.object_count()?))
}
fn main() -> Result<()> {
    let n = std::env::args()
        .nth(1)
        .map(|s| s.parse::<usize>().expect("device count"))
        .unwrap_or(16);
    if !(3..=256).contains(&n) {
        return Err(Error::Limit);
    }
    let start = Instant::now();
    let owner = OwnerGovernance::create(
        MemoryStore::default(),
        &mut MemoryKeyStore::default(),
        "roster-renewal-owner",
        Allow,
    )?;
    let contact = owner.contact();
    let config = GroupConfig::new(
        owner.public_key(),
        Limits {
            roster_capacity: n.next_power_of_two() as u64,
            catalogs: n + 8,
            ..Limits::default()
        },
    )?;
    let owner = Arc::new(Mutex::new(owner));
    let online = Arc::new(AtomicBool::new(true));
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config())?;
    let dm = Meter::default();
    let om = Meter::default();
    let published = Published::default();
    let mut devices: Vec<Device> = (0..n)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), config.clone()).unwrap(),
                Observed {
                    inner: RemoteDelivery::new(DeliveryRpc {
                        inner: delivery.clone(),
                        meter: dm.clone(),
                    }),
                    published: published.clone(),
                },
                RemoteMembership::new(
                    SealedAuthorityTransport::new(
                        OwnerRpc {
                            owner: owner.clone(),
                            meter: om.clone(),
                            online: online.clone(),
                        },
                        contact.clone(),
                        &config.delivery_config().authority_key,
                    )
                    .unwrap(),
                ),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    devices.sort_by_key(|d| d.join_request().unwrap().device_id());
    let ids: Vec<_> = devices
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    let plan = InventoryPlan::new(&ids)?;
    let mut offers = devices
        .iter()
        .map(Driver::join_request)
        .collect::<Result<Vec<_>>>()?;
    for publisher in plan.publishers() {
        let i = ids.binary_search(&publisher).unwrap();
        let required = plan.required_offers(publisher, ids[0])?;
        let selected: Vec<_> = required
            .iter()
            .map(|id| offers[ids.binary_search(id).unwrap()].clone())
            .collect();
        let (messages, _) = devices[i].provision_inventory(&plan, &selected, ids[0], 5)?;
        for m in messages {
            let recipient = ids.binary_search(&m.recipient).unwrap();
            devices[recipient].accept_inventory(std::slice::from_ref(&m.request))?;
            offers[recipient] = devices[recipient].join_request()?;
            devices[i]
                .client_mut()
                .acknowledge_enrollment(m.request.selector)?;
        }
        loop {
            let report = devices[0].poll()?;
            if report.events.is_empty() && !report.mailbox_more {
                break;
            }
        }
    }
    let setup = phase(
        "setup",
        &devices[0],
        &delivery,
        &dm,
        &om,
        &published,
        start.elapsed().as_secs_f64(),
    )?;
    let time = Instant::now();
    devices[0].change_members(&ids, Policy::None)?;
    let genesis = phase(
        "genesis",
        &devices[0],
        &delivery,
        &dm,
        &om,
        &published,
        time.elapsed().as_secs_f64(),
    )?;
    let mut renewals = Vec::new();
    for i in 0..3 {
        let time = Instant::now();
        // Reopen from committed storage before each renewal. Reuse must survive restart.
        let d = devices.remove(0);
        let (client, transport, authority) = d.into_parts();
        devices.insert(
            0,
            Driver::new(
                Client::open(client.into_store())?,
                transport,
                authority,
                DriverOptions::default(),
            )?,
        );
        devices[0].change_members(&ids, Policy::None)?;
        renewals.push(phase(
            &format!("renewal-{i}"),
            &devices[0],
            &delivery,
            &dm,
            &om,
            &published,
            time.elapsed().as_secs_f64(),
        )?);
    }
    // A recipient which missed every previous era can still authenticate the latest entry
    // and then resolve the shared roster object through a new contribution, owner offline.
    let time = Instant::now();
    devices[1].sync()?;
    if devices[1].client().current_era()? != devices[0].client().current_era()? {
        return Err(Error::State);
    }
    let returned = phase(
        "cold-latest-return",
        &devices[1],
        &delivery,
        &dm,
        &om,
        &published,
        time.elapsed().as_secs_f64(),
    )?;
    online.store(false, Ordering::SeqCst);
    let time = Instant::now();
    devices[0].refresh_keys()?;
    let mut installed = false;
    for _ in 0..(n * n * 2) {
        let report = devices[1].poll()?;
        if report
            .events
            .iter()
            .any(|e| matches!(e, Event::ContributionInstalled { .. }))
        {
            installed = true;
            break;
        }
    }
    if !installed || om.lock().unwrap().calls != 0 {
        return Err(Error::State);
    }
    let refreshed = phase(
        "refresh-owner-offline",
        &devices[1],
        &delivery,
        &dm,
        &om,
        &published,
        time.elapsed().as_secs_f64(),
    )?;
    println!("{{\"devices\":{n},\"renewals\":3,\"providers\":\"volatile endpoints, owner and relay; real sealed owner RPCs\",\"phases\":[{setup},{genesis},{},{returned},{refreshed}],\"latest_sequence\":{},\"seconds\":{:.3}}}",renewals.join(","),devices[0].client().current_era()?.ok_or(Error::State)?.1,start.elapsed().as_secs_f64());
    Ok(())
}
