//! Real-primitive, padded-RPC entry measurement. Run with --release; setup is timed/accounted.
use coppice::*;
use std::sync::{Arc, Mutex};
#[derive(Default, Clone)]
struct Counts {
    up: u64,
    down: u64,
    requests: u64,
}
type Meter = Arc<Mutex<Counts>>;
fn count(m: &Meter, request: &[u8], response: &[u8]) {
    assert_eq!(request.len() % 128, 0);
    assert_eq!(response.len() % 128, 0);
    let mut m = m.lock().unwrap();
    m.up += request.len() as u64;
    m.down += response.len() as u64;
    m.requests += 1;
}
struct Allow;
impl ApprovalPolicy for Allow {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        Ok(())
    }
}
type Authority = Arc<Mutex<OwnerGovernance<MemoryStore, Allow>>>;
struct Governance {
    authority: Authority,
    meter: Meter,
}
impl AuthorityTransport for Governance {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let response = self.authority.lock().unwrap().handle(request)?;
        count(&self.meter, request, &response);
        Ok(response)
    }
}
struct Delivery {
    delivery: MemoryDelivery,
    meter: Meter,
}
impl DeliveryTransport for Delivery {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let response = self.delivery.handle(request)?;
        count(&self.meter, request, &response);
        Ok(response)
    }
}
type Device = Driver<
    MemoryStore,
    RemoteDelivery<Delivery>,
    RemoteMembership<SealedAuthorityTransport<Governance>>,
>;
fn reset(m: &Meter) -> Counts {
    std::mem::take(&mut *m.lock().unwrap())
}
fn private_exchange_bytes(
    n: usize,
    config: &GroupConfig,
    offer: &JoinRequest,
    contact_bytes: usize,
) -> Result<usize> {
    // Fixed-size IDs/offers make these counts independent of generated key material.
    let ids: Vec<Id> = (0..n)
        .map(|i| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            id
        })
        .collect();
    let plan = InventoryPlan::new(&ids)?;
    let offer_bytes = offer.to_private_bytes().len();
    let mut total = n
        * (config.to_secret_bytes()?.len()
            + offer_bytes
            + plan.to_private_bytes().len()
            + contact_bytes);
    for publisher in plan.publishers() {
        total += plan.required_offers(publisher, ids[0])?.len() * offer_bytes;
        // Collect refreshed offers and forward each EnrollmentDelivery's 97 raw bytes.
        // Metadata-only deliveries also consume the assigned producer's offer.
        total += plan.required_offers(publisher, ids[0])?.len() * (offer_bytes + 97);
    }
    Ok(total)
}
fn run(n: usize) -> Result<()> {
    let start = std::time::Instant::now();
    let authority = OwnerGovernance::create(
        MemoryStore::default(),
        &mut MemoryKeyStore::default(),
        "benchmark-owner",
        Allow,
    )?;
    let contact = authority.contact();
    let limits = Limits {
        roster_capacity: n.next_power_of_two() as u64,
        catalogs: n + 8,
        ..Limits::default()
    };
    let config = GroupConfig::new(authority.public_key(), limits)?;
    let authority = Arc::new(Mutex::new(authority));
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config())?;
    let meter = Meter::default();
    let mut devices: Vec<Device> = (0..n)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), config.clone()).unwrap(),
                RemoteDelivery::new(Delivery {
                    delivery: delivery.clone(),
                    meter: meter.clone(),
                }),
                RemoteMembership::new(
                    SealedAuthorityTransport::new(
                        Governance {
                            authority: authority.clone(),
                            meter: meter.clone(),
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
    let private_bytes = private_exchange_bytes(
        n,
        &config,
        &devices[0].join_request()?,
        contact.to_public_bytes().len(),
    )?;
    let tickets = if n == 128 { 8 } else { 4 };
    // A setup coordinator updates only offers changed by the preceding private import.
    let mut offers = devices
        .iter()
        .map(Driver::join_request)
        .collect::<Result<Vec<_>>>()?;
    for (step, publisher) in plan.publishers().iter().enumerate() {
        let i = ids.binary_search(publisher).unwrap();
        let required = plan.required_offers(*publisher, ids[0])?;
        let selected: Vec<_> = required
            .iter()
            .map(|id| offers[ids.binary_search(id).unwrap()].clone())
            .collect();
        let (deliveries, _) = devices[i].provision_inventory(&plan, &selected, ids[0], tickets)?;
        for delivery in deliveries {
            let recipient = ids.binary_search(&delivery.recipient).unwrap();
            devices[recipient].accept_inventory(std::slice::from_ref(&delivery.request))?;
            offers[recipient] = devices[recipient].join_request()?;
            devices[i]
                .client_mut()
                .acknowledge_enrollment(delivery.request.selector)?;
        }
        // Only the selected producer needs every catalog's readiness for the complete cover.
        loop {
            let report = devices[0].poll()?;
            if report.events.is_empty() && !report.mailbox_more {
                break;
            }
        }
        if step % 32 == 0 {
            eprintln!(
                "{n} devices: provisioned {}/{} publishers ({:.1}s)",
                step + 1,
                n,
                start.elapsed().as_secs_f64()
            );
        }
    }
    let setup = reset(&meter);
    devices[0].change_members(&ids, Policy::None)?;
    devices[1].sync()?; // Cache authenticated identity/slot and preinstalled receiving reserves.
    let genesis = reset(&meter);
    let offline = 1;
    let removals = if n == 128 { 7 } else { 2 };
    let mut active = ids.clone();
    for step in 1..=removals {
        let removed = ids[(step * n / (removals + 1)).max(2)];
        active.retain(|id| *id != removed);
        devices[0].change_members(&active, Policy::None)?;
    }
    let changes = reset(&meter);
    devices[offline].client_mut().tick(7 * 24 * 60 * 60)?;
    let report = devices[offline].sync()?;
    let returned = reset(&meter);
    assert_eq!(report.io.membership_reads, 0);
    assert_eq!(
        devices[offline].client().current_era()?.unwrap().1,
        removals as u64
    );
    assert!(returned.down <= 64_000, "{}", returned.down);
    assert!(returned.requests <= 4, "{}", returned.requests);
    println!("{{\"private_exchange_raw_bytes\":{private_bytes},\"devices\":{n},\"removals\":{removals},\"tickets_per_node_purpose\":{tickets},\"setup_upload\":{},\"setup_download\":{},\"setup_requests\":{},\"genesis_upload\":{},\"genesis_download\":{},\"changes_upload\":{},\"changes_download\":{},\"return_upload\":{},\"return_download\":{},\"return_requests\":{},\"return_membership_reads\":{},\"seconds\":{:.2}}}",setup.up,setup.down,setup.requests,genesis.up,genesis.down,changes.up,changes.down,returned.up,returned.down,returned.requests,report.io.membership_reads,start.elapsed().as_secs_f64());
    Ok(())
}
fn main() -> Result<()> {
    let n = std::env::args()
        .nth(1)
        .map(|a| a.parse::<usize>().expect("device count"))
        .unwrap_or(128);
    assert!(n == 128 || n == 1000);
    if std::env::args().any(|a| a == "--private-cost-only") {
        let a = OwnerGovernance::create(
            MemoryStore::default(),
            &mut MemoryKeyStore::default(),
            "benchmark-owner",
            Allow,
        )?;
        let config = GroupConfig::new(
            a.public_key(),
            Limits {
                roster_capacity: n.next_power_of_two() as u64,
                catalogs: n + 8,
                ..Limits::default()
            },
        )?;
        let client = Client::create(MemoryStore::default(), config.clone())?;
        println!(
            "{}",
            private_exchange_bytes(
                n,
                &config,
                &client.join_request()?,
                a.contact().to_public_bytes().len()
            )?
        );
        return Ok(());
    }
    run(n)
}
