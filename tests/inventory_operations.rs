use coppice_client::*;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Stored {
    inner: MemoryStore,
    commits: usize,
    fault: Option<(usize, bool)>,
    fired: bool,
}
#[derive(Clone, Default)]
struct Storage(Arc<Mutex<Stored>>);
impl Store for Storage {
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
        let fault = s.fault.filter(|(at, _)| *at == s.commits);
        if fault.is_some() {
            s.fired = true;
        }
        if matches!(fault, Some((_, false))) {
            return Err(Error::Storage("before commit".into()));
        }
        s.inner.commit(prior, next, messages)?;
        if matches!(fault, Some((_, true))) {
            return Err(Error::Storage("lost commit reply".into()));
        }
        Ok(())
    }
}
#[derive(Default)]
struct WireControl {
    fail: bool,
    sent: Vec<Vec<u8>>,
}
#[derive(Clone, Default)]
struct Delivery {
    inner: MemoryDelivery,
    control: Arc<Mutex<WireControl>>,
}
impl Transport for Delivery {
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        self.inner.register(r)
    }
    fn put(&mut self, out: &Outbound) -> Result<()> {
        self.inner.put(out)?;
        let mut c = self.control.lock().unwrap();
        c.sent.push(out.to_bytes());
        if c.fail {
            Err(Error::Storage("lost upload response".into()))
        } else {
            Ok(())
        }
    }
    fn fetch(&mut self, f: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.inner.fetch(f)
    }
    fn poll(&mut self, f: &Fetch, cursor: u64, limit: usize) -> Result<DeliveryPage> {
        self.inner.poll(f, cursor, limit)
    }
}
struct Policy {
    owner: TrustedAuthority,
    allow: bool,
    requests: Vec<Vec<u8>>,
}
impl MembershipService for Policy {
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.requests.push(r.to_private_bytes());
        if !self.allow {
            return Err(Error::Unauthorized);
        }
        self.owner.authorize_setup(r)
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        self.owner.finalize(r)
    }
    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.owner.head(r)
    }
    fn membership(&mut self, g: Id, c: Id) -> Result<MembershipView> {
        self.owner.membership(g, c)
    }
}
type Owner = Arc<Mutex<Policy>>;
type Device<S> = Driver<S, Delivery, Owner>;
struct Fixture<S: Store> {
    driver: Device<S>,
    transport: Delivery,
    owner: Owner,
    plan: InventoryPlan,
    offers: Vec<JoinRequest>,
    member: Id,
}
impl<S: Store> Fixture<S> {
    fn new(store: S) -> Self {
        let owner = TrustedAuthority::new();
        let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
        let owner = Arc::new(Mutex::new(Policy {
            owner,
            allow: true,
            requests: Vec::new(),
        }));
        let transport = Delivery::default();
        transport
            .inner
            .register_group(config.delivery_config())
            .unwrap();
        let driver = Driver::new(
            Client::create(store, config).unwrap(),
            transport.clone(),
            owner.clone(),
            DriverOptions::default(),
        )
        .unwrap();
        let member = driver.client().device_id().unwrap();
        let offers = vec![driver.join_request().unwrap()];
        Self {
            driver,
            transport,
            owner,
            plan: InventoryPlan::new(&[member]).unwrap(),
            offers,
            member,
        }
    }
    fn run(&mut self, id: Id) -> Result<InventoryOperation> {
        self.driver
            .provision_inventory_once(id, &self.plan, &self.offers, self.member, 3)
            .map(|r| r.0)
    }
    fn reopen(self) -> Self {
        let (client, t, a) = self.driver.into_parts();
        Self {
            driver: Driver::new(
                Client::open(client.into_store()).unwrap(),
                t,
                a,
                DriverOptions::default(),
            )
            .unwrap(),
            ..self
        }
    }
}
fn deliveries(op: &InventoryOperation) -> Vec<Vec<u8>> {
    op.deliveries
        .iter()
        .map(EnrollmentDelivery::to_private_bytes)
        .collect()
}

fn retire<S: Store>(f: &mut Fixture<S>, id: Id, offer: Option<&JoinRequest>) -> Result<()> {
    f.driver
        .client_mut()
        .retire_inventory_operation(id, &f.plan, f.member, f.member, 3, offer)
}
#[test]
fn cancellation_is_atomic_before_setup_after_upload_and_after_import() {
    for phase in 0..5 {
        for after in [false, true] {
            let store = Storage::default();
            let mut f = Fixture::new(store.clone());
            let id = [61; 32];
            let offer = f.offers[0].clone();
            let mut delivery = None;
            match phase {
                1 => {
                    f.owner.lock().unwrap().allow = false;
                    assert!(f.run(id).is_err());
                }
                2..=4 => {
                    f.transport.control.lock().unwrap().fail = phase == 2;
                    let _ = f.run(id);
                    let op = f.driver.client().inventory_operation(id).unwrap().unwrap();
                    assert!(op.completed);
                    delivery = op.deliveries.first().cloned();
                    if phase >= 3 {
                        f.driver
                            .client_mut()
                            .acknowledge_inventory_operation(id)
                            .unwrap();
                    }
                    if phase == 4 {
                        assert!(
                            f.driver
                                .accept_enrollment(delivery.as_ref().unwrap())
                                .unwrap()
                                .accepted
                        );
                    }
                }
                _ => {}
            }
            let before = f.driver.join_request().unwrap().to_private_bytes();
            {
                let mut s = store.0.lock().unwrap();
                s.fault = Some((s.commits + 1, after));
            }
            assert!(retire(&mut f, id, Some(&offer)).is_err());
            store.0.lock().unwrap().fault = None;
            f = f.reopen();
            if !after {
                assert_eq!(f.driver.join_request().unwrap().to_private_bytes(), before);
            }
            retire(&mut f, id, Some(&offer)).unwrap();
            let replacement = f.driver.join_request().unwrap().to_private_bytes();
            if phase == 4 {
                assert_eq!(replacement, before);
            } else {
                assert_ne!(replacement, before);
            }
            let revision = store.load().unwrap().unwrap().revision;
            f = f.reopen();
            retire(&mut f, id, Some(&offer)).unwrap();
            assert_eq!(store.load().unwrap().unwrap().revision, revision);
            assert_eq!(
                f.driver.join_request().unwrap().to_private_bytes(),
                replacement
            );
            assert!(retire(&mut f, id, None).is_err());
            assert!(f.run(id).is_err());
            assert!(f.driver.resume_inventory_operation(id).is_err());
            assert!(f
                .driver
                .client_mut()
                .acknowledge_inventory_operation(id)
                .is_err());
            assert!(f
                .driver
                .client()
                .pending_inventory_operations(None, 16)
                .unwrap()
                .is_empty());
            assert!(f.driver.client().setup_request().is_err());
            if let Some(op) = f.driver.client().inventory_operation(id).unwrap() {
                assert!(
                    op.cancelled
                        && !op.completed
                        && !op.forwarded
                        && !op.upload_pending
                        && op.deliveries.is_empty()
                );
            }
            if let Some(d) = delivery {
                let result = f.driver.accept_enrollment(&d);
                if phase == 4 {
                    assert!(result.unwrap().accepted);
                } else {
                    assert!(!result.is_ok_and(|r| r.accepted));
                }
            }
            f.plan = InventoryPlan::new(&[f.member]).unwrap();
            f.offers = vec![f.driver.join_request().unwrap()];
            f.owner.lock().unwrap().allow = true;
            f.transport.control.lock().unwrap().fail = false;
            assert!(f.run([62; 32]).unwrap().completed);
        }
    }
}

#[test]
fn cancellation_preserves_unrelated_setup_outbox_and_reserved_offers() {
    let mut f = Fixture::new(Storage::default());
    let offers = f.driver.client_mut().reserve_enrollment(2).unwrap();
    let current = f.driver.join_request().unwrap().to_private_bytes();
    retire(&mut f, [63; 32], Some(&offers[0])).unwrap();
    assert_eq!(f.driver.join_request().unwrap().to_private_bytes(), current);
    assert_eq!(f.driver.client().enrollment_reserves().unwrap().len(), 1);
    assert_eq!(
        f.driver.client().enrollment_reserves().unwrap()[0].to_private_bytes(),
        offers[1].to_private_bytes()
    );
    f.transport.control.lock().unwrap().fail = true;
    assert!(f.run([64; 32]).is_err());
    let outbox = f
        .driver
        .client()
        .outbox()
        .unwrap()
        .iter()
        .map(Outbound::to_bytes)
        .collect::<Vec<_>>();
    let original_plan = f.plan.clone();
    f.plan = InventoryPlan::new(&[f.member]).unwrap();
    f.driver
        .client_mut()
        .prepare_inventory_once([65; 32], &f.plan, &f.offers, f.member, 3)
        .unwrap();
    let setup = f
        .driver
        .client()
        .setup_request()
        .unwrap()
        .to_private_bytes();
    retire(&mut f, [66; 32], None).unwrap();
    assert_eq!(
        f.driver
            .client()
            .setup_request()
            .unwrap()
            .to_private_bytes(),
        setup
    );
    assert_eq!(
        f.driver
            .client()
            .outbox()
            .unwrap()
            .iter()
            .map(Outbound::to_bytes)
            .collect::<Vec<_>>(),
        outbox
    );
    f.plan = original_plan;
    retire(&mut f, [64; 32], None).unwrap();
    assert!(f.driver.client().outbox().unwrap().is_empty());
    assert_eq!(
        f.driver
            .client()
            .setup_request()
            .unwrap()
            .to_private_bytes(),
        setup
    );
    assert_eq!(
        f.driver
            .client()
            .pending_inventory_operations(None, 16)
            .unwrap()[0]
            .id,
        [65; 32]
    );
}

#[test]
fn approval_restart_and_conflicting_retries_keep_the_exact_prepared_job() {
    let store = Storage::default();
    let mut f = Fixture::new(store.clone());
    let id = [1; 32];
    f.owner.lock().unwrap().allow = false;
    assert!(f.run(id).is_err());
    let op = f.driver.client().inventory_operation(id).unwrap().unwrap();
    assert!(!op.completed && !op.forwarded && op.deliveries.is_empty());
    let request = f
        .driver
        .client()
        .setup_request()
        .unwrap()
        .to_private_bytes();
    let revision = store.load().unwrap().unwrap().revision;
    assert!(f
        .driver
        .client()
        .inventory_operation_for(id, &f.plan, f.member, 3)
        .unwrap()
        .is_some());
    assert!(f
        .driver
        .client()
        .inventory_operation_for(id, &f.plan, f.member, 4)
        .is_err());
    assert!(f
        .driver
        .client()
        .inventory_operation_for(id, &InventoryPlan::new(&[f.member]).unwrap(), f.member, 3)
        .is_err());
    assert!(f
        .driver
        .client_mut()
        .acknowledge_inventory_operation(id)
        .is_err());
    assert!(f.driver.resume_inventory_operation([2; 32]).is_err());
    assert_eq!(revision, store.load().unwrap().unwrap().revision);
    f.driver.client_mut().reserve_enrollment(1).unwrap();
    let changed = vec![f.driver.client().enrollment_reserves().unwrap()[0].clone()];
    assert!(f
        .driver
        .provision_inventory_once(id, &f.plan, &changed, f.member, 3)
        .is_err());
    assert_eq!(
        f.driver
            .client()
            .setup_request()
            .unwrap()
            .to_private_bytes(),
        request
    );
    f = f.reopen();
    f.owner.lock().unwrap().allow = true;
    let done = f.driver.resume_inventory_operation(id).unwrap().0;
    assert!(done.completed && !done.forwarded && !done.upload_pending);
    assert_eq!(
        f.owner.lock().unwrap().requests,
        vec![request.clone(), request]
    );
    let prior = deliveries(&done);
    assert_eq!(deliveries(&f.run(id).unwrap()), prior);
    // A separate legacy setup cannot be accidentally adopted as this job.
    let mut other = Fixture::new(Storage::default());
    other
        .driver
        .client_mut()
        .prepare_inventory(&other.plan, &other.offers, other.member, 3)
        .unwrap();
    let original = other
        .driver
        .client()
        .setup_request()
        .unwrap()
        .to_private_bytes();
    assert!(other.run(id).is_err());
    assert!(other
        .driver
        .client()
        .inventory_operation(id)
        .unwrap()
        .is_none());
    assert_eq!(
        other
            .driver
            .client()
            .setup_request()
            .unwrap()
            .to_private_bytes(),
        original
    );
}

#[test]
fn lost_upload_reopens_original_ciphertext_without_reapproval_or_early_forwarding() {
    let mut f = Fixture::new(Storage::default());
    let id = [3; 32];
    f.transport.control.lock().unwrap().fail = true;
    assert!(f.run(id).is_err());
    let committed = f.driver.client().inventory_operation(id).unwrap().unwrap();
    assert!(committed.completed && committed.upload_pending);
    assert!(f
        .driver
        .client_mut()
        .acknowledge_inventory_operation(id)
        .is_err());
    let outbox = f
        .driver
        .client()
        .outbox()
        .unwrap()
        .iter()
        .map(Outbound::to_bytes)
        .collect::<Vec<_>>();
    assert!(!outbox.is_empty());
    f = f.reopen();
    f.owner.lock().unwrap().allow = false;
    let count = f.owner.lock().unwrap().requests.len();
    {
        let mut c = f.transport.control.lock().unwrap();
        c.fail = false;
        c.sent.clear();
    }
    let done = f.driver.resume_inventory_operation(id).unwrap().0;
    assert_eq!(deliveries(&done), deliveries(&committed));
    assert!(!done.upload_pending);
    assert_eq!(f.owner.lock().unwrap().requests.len(), count);
    assert_eq!(f.transport.control.lock().unwrap().sent, outbox);
}

#[test]
fn every_preparation_completion_and_upload_commit_recovers_one_immutable_job() {
    let mut failures = 0;
    for after in [false, true] {
        let mut exhausted = false;
        for offset in 1..=32 {
            let store = Storage::default();
            let mut f = Fixture::new(store.clone());
            let id = [4; 32];
            {
                let mut s = store.0.lock().unwrap();
                s.fault = Some((s.commits + offset, after));
            }
            let result = f.run(id);
            if !store.0.lock().unwrap().fired {
                assert!(result.unwrap().completed);
                exhausted = true;
                break;
            }
            failures += 1;
            assert!(result.is_err());
            store.0.lock().unwrap().fault = None;
            let prior = f.driver.client().inventory_operation(id).unwrap();
            let setup = f
                .driver
                .client()
                .setup_request()
                .ok()
                .map(|r| r.to_private_bytes());
            f = f.reopen();
            let done = f.run(id).unwrap();
            assert!(done.completed && !done.upload_pending);
            if let Some(prior) = prior {
                if prior.completed {
                    assert_eq!(deliveries(&done), deliveries(&prior));
                }
            }
            if let Some(request) = setup {
                assert!(f
                    .owner
                    .lock()
                    .unwrap()
                    .requests
                    .iter()
                    .all(|r| r == &request));
            }
            let settled = deliveries(&done);
            assert_eq!(deliveries(&f.run(id).unwrap()), settled);
        }
        assert!(exhausted, "fault sweep failed to cover every commit");
    }
    assert!(failures >= 6);
}

#[test]
fn private_forwarding_and_lost_acknowledgment_keep_permanent_job_tombstones() {
    for after in [false, true] {
        let store = Storage::default();
        let mut f = Fixture::new(store.clone());
        let id = [5; 32];
        let done = f.run(id).unwrap();
        let mut queue = StoredEnrollment::create(
            MemoryStore::default(),
            f.driver.client().group_id().unwrap(),
            EnrollmentLimits::default(),
        )
        .unwrap();
        for item in &done.deliveries {
            queue.deliver(item).unwrap();
        }
        {
            let mut s = store.0.lock().unwrap();
            s.fault = Some((s.commits + 1, after));
        }
        assert!(f
            .driver
            .client_mut()
            .acknowledge_inventory_operation(id)
            .is_err());
        store.0.lock().unwrap().fault = None;
        f = f.reopen();
        let op = f.driver.client().inventory_operation(id).unwrap().unwrap();
        assert_eq!(op.forwarded, after);
        for item in &op.deliveries {
            queue.deliver(item).unwrap();
        }
        assert_eq!(queue.pending(f.member, None, 16).unwrap().len(), 1);
        f.driver
            .client_mut()
            .acknowledge_inventory_operation(id)
            .unwrap();
        let revision = store.load().unwrap().unwrap().revision;
        let calls = f.owner.lock().unwrap().requests.len();
        f.transport.control.lock().unwrap().sent.clear();
        f.owner.lock().unwrap().allow = false;
        let retry = f.run(id).unwrap();
        assert!(
            retry.forwarded
                && retry.completed
                && !retry.upload_pending
                && retry.deliveries.is_empty()
        );
        f.driver
            .client_mut()
            .acknowledge_inventory_operation(id)
            .unwrap();
        assert_eq!(store.load().unwrap().unwrap().revision, revision);
        assert_eq!(f.owner.lock().unwrap().requests.len(), calls);
        assert!(f.transport.control.lock().unwrap().sent.is_empty());
        assert!(f
            .driver
            .client()
            .pending_inventory_operations(None, 16)
            .unwrap()
            .is_empty());
        assert!(f.driver.client().pending_enrollments().unwrap().is_empty());
        assert!(f
            .driver
            .client()
            .inventory_operation_for(id, &f.plan, f.member, 4)
            .is_err());
        let items = queue.pending(f.member, None, 16).unwrap();
        let PrivateEnrollment::Delivery(item) = &items[0] else {
            panic!("delivery expected")
        };
        assert!(f.driver.accept_enrollment(item).unwrap().accepted);
        queue.acknowledge(f.member, items[0].id()).unwrap();
        queue.deliver(item).unwrap();
        assert!(queue.pending(f.member, None, 16).unwrap().is_empty());
    }
}

#[test]
fn recovery_pages_keep_other_prepared_jobs_and_durable_delivery_copies() {
    let mut f = Fixture::new(Storage::default());
    let first = f.run([1; 32]).unwrap();
    // Older bulk acknowledgment cannot erase this job's exact forwarding receipt.
    f.driver
        .client_mut()
        .acknowledge_enrollments(
            &first
                .deliveries
                .iter()
                .map(|d| d.request.selector)
                .collect::<Vec<_>>(),
        )
        .unwrap();
    for d in &first.deliveries {
        assert!(f.driver.accept_enrollment(d).unwrap().accepted);
    }
    f.plan = InventoryPlan::new(&[f.member]).unwrap();
    f.offers = vec![f.driver.join_request().unwrap()];
    f.owner.lock().unwrap().allow = false;
    assert!(f.run([2; 32]).is_err());
    let request = f
        .driver
        .client()
        .setup_request()
        .unwrap()
        .to_private_bytes();
    assert_eq!(
        deliveries(&f.driver.resume_inventory_operation([1; 32]).unwrap().0),
        deliveries(&first)
    );
    assert_eq!(
        f.driver
            .client()
            .setup_request()
            .unwrap()
            .to_private_bytes(),
        request
    );
    let page = f
        .driver
        .client()
        .pending_inventory_operations(None, 1)
        .unwrap();
    assert_eq!(page[0].id, [1; 32]);
    let page = f
        .driver
        .client()
        .pending_inventory_operations(Some(page[0].id), 1)
        .unwrap();
    assert_eq!(page[0].id, [2; 32]);
    assert!(!page[0].completed);
    assert!(f
        .driver
        .client()
        .pending_inventory_operations(None, 0)
        .is_err());
    assert!(f
        .driver
        .client()
        .pending_inventory_operations(None, 129)
        .is_err());
    assert!(f
        .driver
        .client()
        .pending_inventory_operations(Some([0; 32]), 1)
        .is_err());
    f.driver
        .client_mut()
        .acknowledge_inventory_operation([1; 32])
        .unwrap();
    assert_eq!(
        f.driver
            .client()
            .pending_inventory_operations(None, 1)
            .unwrap()[0]
            .id,
        [2; 32]
    );
    f.owner.lock().unwrap().allow = true;
    assert!(
        f.driver
            .resume_inventory_operation([2; 32])
            .unwrap()
            .0
            .completed
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn encrypted_job_state_survives_reopen_and_refuses_rollback_or_missing_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("publisher.sqlite");
    let witness = MemoryWitness::default();
    let f = Fixture::new(SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap());
    let (client, t, a) = f.driver.into_parts();
    drop(client);
    let before = std::fs::read(&path).unwrap();
    let mut driver = Driver::new(
        Client::open(SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap()).unwrap(),
        t,
        a,
        DriverOptions::default(),
    )
    .unwrap();
    let id = [77; 32];
    let done = driver
        .provision_inventory_once(id, &f.plan, &f.offers, f.member, 3)
        .unwrap()
        .0;
    let (client, t, a) = driver.into_parts();
    drop(client);
    let disk = std::fs::read(&path).unwrap();
    assert!(!disk.windows(id.len()).any(|bytes| bytes == id));
    let mut reopened = Driver::new(
        Client::open(SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap()).unwrap(),
        t,
        a,
        DriverOptions::default(),
    )
    .unwrap();
    assert_eq!(
        deliveries(&reopened.resume_inventory_operation(id).unwrap().0),
        deliveries(&done)
    );
    drop(reopened);
    std::fs::write(&path, before).unwrap();
    assert!(SqliteStore::open(&path, witness.clone(), [9; 32])
        .and_then(Client::open)
        .is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(SqliteStore::open(&path, witness, [9; 32]).is_err());
}
