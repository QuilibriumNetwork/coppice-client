use coppice::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
struct PolicyGate(Arc<AtomicBool>);
impl ApprovalPolicy for PolicyGate {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        if self.0.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}
type Server = AuthorityServer<DurableAuthority<MemoryStore>, PolicyGate>;
struct Governance(Arc<Mutex<Option<Server>>>);
impl AuthorityTransport for Governance {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(request.len() % 128, 0);
        let response = self.0.lock().unwrap().as_mut().unwrap().handle(request)?;
        assert_eq!(response.len() % 128, 0);
        Ok(response)
    }
}
struct Delivery(MemoryDelivery);
impl DeliveryTransport for Delivery {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(request.len() % 128, 0);
        let response = self.0.handle(request)?;
        assert_eq!(response.len() % 128, 0);
        Ok(response)
    }
}
#[test]
fn remote_protocol_enforces_independent_policy_and_survives_service_and_client_restart() {
    let authority = DurableAuthority::create(MemoryStore::default()).unwrap();
    let key = authority.public_key().to_vec();
    let config = GroupConfig::new(&key, Limits::default()).unwrap();
    let gate = Arc::new(AtomicBool::new(false));
    let server = Arc::new(Mutex::new(Some(AuthorityServer::new(
        authority,
        PolicyGate(gate.clone()),
    ))));
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config()).unwrap();
    let client = Client::create(MemoryStore::default(), config).unwrap();
    let mut driver = Driver::new(
        client,
        RemoteDelivery::new(Delivery(delivery)),
        RemoteMembership::new(Governance(server.clone())),
        DriverOptions::default(),
    )
    .unwrap();
    let offer = driver.join_request().unwrap();
    let id = offer.device_id();
    let plan = InventoryPlan::new(&[id]).unwrap();
    assert!(matches!(
        driver.provision_inventory(&plan, &[offer], id, 3),
        Err(Error::Unauthorized)
    ));
    gate.store(true, Ordering::SeqCst);
    let (deliveries, _) = driver.resume_inventory().unwrap();
    // Simulate losing the returned private deliveries after successful service publication.
    let (client, transport, authority) = driver.into_parts();
    let client = Client::open(client.into_store()).unwrap();
    let mut driver = Driver::new(client, transport, authority, DriverOptions::default()).unwrap();
    let (retried, _) = driver.resume_inventory().unwrap();
    assert_eq!(
        retried[0].to_private_bytes(),
        deliveries[0].to_private_bytes()
    );
    driver
        .accept_inventory(&[retried[0].request.clone()])
        .unwrap();
    driver
        .client_mut()
        .acknowledge_enrollment(retried[0].request.selector)
        .unwrap();
    driver.poll().unwrap();
    gate.store(false, Ordering::SeqCst);
    assert!(matches!(
        driver.change_members(&[id], Policy::None),
        Err(Error::Unauthorized)
    ));
    gate.store(true, Ordering::SeqCst);
    driver.resume_change().unwrap();
    let (authority, _) = server.lock().unwrap().take().unwrap().into_parts();
    let reopened = DurableAuthority::open(authority.into_store()).unwrap();
    assert_eq!(reopened.public_key(), key);
    *server.lock().unwrap() = Some(AuthorityServer::new(reopened, PolicyGate(gate)));
    assert!(driver
        .sync()
        .unwrap()
        .events
        .iter()
        .all(|e| !matches!(e, Event::EraInstalled { .. })));
    driver.send(b"opaque RPC").unwrap();
}
#[test]
fn delivery_authentication_is_group_scoped_and_mailboxes_cannot_be_injected() {
    let mut authority = TrustedAuthority::new();
    let first = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let second = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut delivery = MemoryDelivery::default();
    delivery.register_group(first.delivery_config()).unwrap();
    delivery.register_group(second.delivery_config()).unwrap();
    let mut client = Client::create(MemoryStore::default(), first.clone()).unwrap();
    let offer = client.join_request().unwrap();
    let request = client
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), 1)
        .unwrap();
    client
        .complete_cohort(authority.approve_setup(&request).unwrap())
        .unwrap();
    let out = client.outbox().unwrap().remove(0);
    delivery.put(&out).unwrap();
    let wrong = Fetch {
        kind: FetchKind::Object,
        selector: out.id,
        authorization: second.delivery_config().control_capability,
    };
    assert!(delivery.fetch(&wrong).unwrap().is_empty());
    let inbox = client.inbox().unwrap();
    let wrong_inbox = Fetch {
        authorization: wrong.authorization,
        ..inbox.clone()
    };
    assert!(matches!(
        delivery.poll(&wrong_inbox, 0, 1),
        Err(Error::Unauthorized)
    ));
    let mut injected = out;
    injected.mailbox = Some([4; 32]);
    assert!(matches!(delivery.put(&injected), Err(Error::Unauthorized)));
    assert!(delivery.handle(&[0; 128]).is_err());
}
