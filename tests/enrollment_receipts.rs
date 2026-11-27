use coppice_client::*;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Stored {
    inner: MemoryStore,
    commits: usize,
    fail: Option<(usize, bool)>,
    fired: bool,
}
#[derive(Clone, Default)]
struct FaultStore(Arc<Mutex<Stored>>);
impl Store for FaultStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.0.lock().unwrap().inner.load()
    }
    fn commit(
        &mut self,
        prior: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        s.commits += 1;
        let fault = s.fail.filter(|(at, _)| *at == s.commits);
        if fault.is_some() {
            s.fired = true;
        }
        if matches!(fault, Some((_, false))) {
            return Err(Error::Storage("before commit".into()));
        }
        s.inner.commit(prior, next, messages)?;
        if matches!(fault, Some((_, true))) {
            return Err(Error::Storage("after commit".into()));
        }
        Ok(())
    }
}
#[derive(Default)]
struct Behavior {
    target: Option<Id>,
    substitute: Option<Vec<Vec<u8>>>,
    reject_fetch: bool,
    fail_put: bool,
    fetches: usize,
    uploads: Vec<Outbound>,
}
#[derive(Clone, Default)]
struct Delivery {
    inner: MemoryDelivery,
    control: Arc<Mutex<Behavior>>,
}
impl Transport for Delivery {
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        self.inner.register(r)
    }
    fn put(&mut self, out: &Outbound) -> Result<()> {
        self.inner.put(out)?;
        let mut b = self.control.lock().unwrap();
        b.uploads.push(out.clone());
        if b.fail_put {
            Err(Error::Storage("lost readiness upload reply".into()))
        } else {
            Ok(())
        }
    }
    fn fetch(&mut self, f: &Fetch) -> Result<Vec<Vec<u8>>> {
        let mut b = self.control.lock().unwrap();
        b.fetches += 1;
        if b.reject_fetch {
            return Err(Error::Storage("fetch refused".into()));
        }
        if b.target == Some(f.selector) {
            if let Some(records) = &b.substitute {
                return Ok(records.clone());
            }
        }
        drop(b);
        self.inner.fetch(f)
    }
    fn poll(&mut self, f: &Fetch, cursor: u64, limit: usize) -> Result<DeliveryPage> {
        self.inner.poll(f, cursor, limit)
    }
}
type Owner = Arc<Mutex<TrustedAuthority>>;
type Device<S> = Driver<S, Delivery, Owner>;
fn fixture<S: Store>(storage: S) -> (Device<S>, Delivery, EnrollmentDelivery) {
    let owner = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(owner.lock().unwrap().public_key(), Limits::default()).unwrap();
    let transport = Delivery::default();
    transport
        .inner
        .register_group(config.delivery_config())
        .unwrap();
    let mut driver = Driver::new(
        Client::create(storage, config).unwrap(),
        transport.clone(),
        owner,
        DriverOptions::default(),
    )
    .unwrap();
    let member = driver.client().device_id().unwrap();
    let plan = InventoryPlan::new(&[member]).unwrap();
    let (mut deliveries, _) = driver
        .provision_inventory(&plan, &[driver.join_request().unwrap()], member, 3)
        .unwrap();
    assert_eq!(deliveries.len(), 1);
    let item = deliveries.pop().unwrap();
    assert!(!driver.client().enrollment_received(&item).unwrap());
    assert!(transport
        .control
        .lock()
        .unwrap()
        .uploads
        .iter()
        .any(|out| out.id == item.request.selector));
    (driver, transport, item)
}
fn reopen<S: Store>(driver: Device<S>) -> Device<S> {
    let (client, transport, owner) = driver.into_parts();
    Driver::new(
        Client::open(client.into_store()).unwrap(),
        transport,
        owner,
        DriverOptions::default(),
    )
    .unwrap()
}

#[test]
fn exact_import_receipt_survives_restart_and_never_refetches_consumed_keys() {
    let (mut driver, transport, item) = fixture(FaultStore::default());
    let before = driver.join_request().unwrap().to_private_bytes();
    let imported = driver.accept_enrollment(&item).unwrap();
    assert!(imported.accepted);
    assert!(imported
        .report
        .events
        .iter()
        .any(|e| matches!(e, Event::InventoryInstalled { .. })));
    let after = driver.join_request().unwrap().to_private_bytes();
    assert_ne!(before, after);
    driver = reopen(driver);
    let fetches = transport.control.lock().unwrap().fetches;
    transport.control.lock().unwrap().reject_fetch = true;
    let retry = driver.accept_enrollment(&item).unwrap();
    assert!(retry.accepted);
    assert!(retry.report.events.is_empty());
    assert_eq!(driver.join_request().unwrap().to_private_bytes(), after);
    assert_eq!(transport.control.lock().unwrap().fetches, fetches);
    let mut foreign = item.clone();
    foreign.recipient = [1; 32];
    assert!(driver.accept_enrollment(&foreign).is_err());
    foreign = item.clone();
    foreign.request.authorization[0] ^= 1;
    assert!(driver.accept_enrollment(&foreign).is_err());
    foreign = item.clone();
    foreign.request.kind = FetchKind::Discovery;
    assert!(driver.accept_enrollment(&foreign).is_err());
    foreign = item.clone();
    foreign.request.selector = [0; 32];
    assert!(driver.accept_enrollment(&foreign).is_err());
    assert_eq!(transport.control.lock().unwrap().fetches, fetches);
}

#[test]
fn missing_tampered_and_unrelated_processed_records_never_acknowledge_an_item() {
    let (mut driver, transport, item) = fixture(FaultStore::default());
    let original = driver.join_request().unwrap().to_private_bytes();
    let records = transport.control.lock().unwrap().uploads.clone();
    let exact = records
        .iter()
        .find(|out| out.id == item.request.selector)
        .unwrap();
    transport.control.lock().unwrap().target = Some(item.request.selector);
    transport.control.lock().unwrap().substitute = Some(Vec::new());
    let missing = driver.accept_enrollment(&item).unwrap();
    assert!(!missing.accepted);
    assert!(!missing.report.unavailable.is_empty());
    let unrelated = records
        .iter()
        .filter(|out| out.id != item.request.selector)
        .map(|out| out.bytes.clone())
        .collect::<Vec<_>>();
    assert!(!unrelated.is_empty());
    transport.control.lock().unwrap().substitute = Some(unrelated);
    let wrong = driver.accept_enrollment(&item).unwrap();
    assert!(!wrong.accepted);
    assert!(wrong.report.unavailable.is_empty()); // The old success heuristic would falsely ack here.
    assert!(wrong
        .report
        .events
        .iter()
        .any(|e| matches!(e, Event::Processed { .. })));
    let mut tampered = exact.bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    transport.control.lock().unwrap().substitute = Some(vec![tampered]);
    assert!(!driver.accept_enrollment(&item).is_ok_and(|r| r.accepted));
    assert!(!driver.client().enrollment_received(&item).unwrap());
    assert_eq!(driver.join_request().unwrap().to_private_bytes(), original);
    transport.control.lock().unwrap().substitute = None;
    assert!(driver.accept_enrollment(&item).unwrap().accepted);
    let mut alias = item.clone();
    alias.request.selector = exact.selector;
    assert_ne!(alias.request.selector, item.request.selector);
    assert!(!driver.client().enrollment_received(&alias).unwrap());
    // A previously imported valid package still cannot confirm another selector.
    transport.control.lock().unwrap().target = Some(alias.request.selector);
    transport.control.lock().unwrap().substitute = Some(vec![exact.bytes.clone()]);
    assert!(!driver.accept_enrollment(&alias).unwrap().accepted);
}

#[test]
fn missing_pool_dependency_defers_receipt_and_preserves_the_one_use_key() {
    let (mut driver, transport, item) = fixture(FaultStore::default());
    let original = driver.join_request().unwrap().to_private_bytes();
    let blocked = transport
        .control
        .lock()
        .unwrap()
        .uploads
        .iter()
        .find(|out| out.id != item.request.selector && out.dependencies.is_empty())
        .unwrap()
        .id;
    {
        let mut b = transport.control.lock().unwrap();
        b.target = Some(blocked);
        b.substitute = Some(Vec::new());
    }
    let deferred = driver.accept_enrollment(&item).unwrap();
    assert!(!deferred.accepted);
    assert!(deferred
        .report
        .unavailable
        .iter()
        .any(|f| f.selector == blocked));
    assert_eq!(driver.join_request().unwrap().to_private_bytes(), original);
    driver = reopen(driver);
    assert!(!driver.client().enrollment_received(&item).unwrap());
    transport.control.lock().unwrap().substitute = None;
    assert!(driver.accept_enrollment(&item).unwrap().accepted);
    assert_ne!(driver.join_request().unwrap().to_private_bytes(), original);
}

#[test]
fn key_import_and_receipt_are_atomic_at_every_store_commit() {
    let mut failures = 0;
    for after in [false, true] {
        for offset in 1..=16 {
            let storage = FaultStore::default();
            let (mut driver, _, item) = fixture(storage.clone());
            let before = driver.join_request().unwrap().to_private_bytes();
            {
                let mut s = storage.0.lock().unwrap();
                s.fail = Some((s.commits + offset, after));
            }
            let result = driver.accept_enrollment(&item);
            let fired = storage.0.lock().unwrap().fired;
            if !fired {
                assert!(result.unwrap().accepted);
                break;
            }
            failures += 1;
            assert!(result.is_err());
            storage.0.lock().unwrap().fail = None;
            driver = reopen(driver);
            let receipt = driver.client().enrollment_received(&item).unwrap();
            let changed = driver.join_request().unwrap().to_private_bytes() != before;
            assert_eq!(
                receipt, changed,
                "receipt and one-use key erasure disagreed at {offset}/{after}"
            );
            let saved = driver.join_request().unwrap().to_private_bytes();
            assert!(driver.accept_enrollment(&item).unwrap().accepted);
            if receipt {
                assert_eq!(driver.join_request().unwrap().to_private_bytes(), saved);
            }
        }
    }
    assert!(failures >= 4);
}

#[test]
fn lost_readiness_upload_retries_exact_outbox_with_a_committed_receipt() {
    let (mut driver, transport, item) = fixture(FaultStore::default());
    transport.control.lock().unwrap().fail_put = true;
    assert!(driver.accept_enrollment(&item).is_err());
    assert!(driver.client().enrollment_received(&item).unwrap());
    let saved = driver.join_request().unwrap().to_private_bytes();
    let outbox = driver.client().outbox().unwrap();
    assert!(!outbox.is_empty());
    driver = reopen(driver);
    {
        let mut b = transport.control.lock().unwrap();
        b.fail_put = false;
        b.reject_fetch = true;
        b.uploads.clear();
    }
    assert!(driver.accept_enrollment(&item).unwrap().accepted);
    assert_eq!(driver.join_request().unwrap().to_private_bytes(), saved);
    for expected in outbox {
        assert!(transport
            .control
            .lock()
            .unwrap()
            .uploads
            .iter()
            .any(|out| out.to_bytes() == expected.to_bytes()));
    }
}

#[cfg(feature = "sqlite")]
#[test]
fn encrypted_receipts_reopen_and_stale_or_missing_storage_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoint.sqlite");
    let witness = MemoryWitness::default();
    let (driver, transport, item) =
        fixture(SqliteStore::open(&path, witness.clone(), [17; 32]).unwrap());
    let (client, t, owner) = driver.into_parts();
    drop(client);
    let prior = std::fs::read(&path).unwrap();
    let mut driver = Driver::new(
        Client::open(SqliteStore::open(&path, witness.clone(), [17; 32]).unwrap()).unwrap(),
        t,
        owner.clone(),
        DriverOptions::default(),
    )
    .unwrap();
    assert!(driver.accept_enrollment(&item).unwrap().accepted);
    drop(driver);
    let ciphertext = std::fs::read(&path).unwrap();
    assert!(!ciphertext.windows(32).any(|b| b == item.request.selector));
    transport.control.lock().unwrap().reject_fetch = true;
    let mut driver = Driver::new(
        Client::open(SqliteStore::open(&path, witness.clone(), [17; 32]).unwrap()).unwrap(),
        transport,
        owner,
        DriverOptions::default(),
    )
    .unwrap();
    assert!(driver.accept_enrollment(&item).unwrap().accepted);
    drop(driver);
    std::fs::write(&path, prior).unwrap();
    assert!(SqliteStore::open(&path, witness.clone(), [17; 32]).is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(SqliteStore::open(&path, witness, [17; 32]).is_err());
}
