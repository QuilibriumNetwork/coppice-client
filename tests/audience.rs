use coppice_client::*;
use coppice_client::{
    audience::{AccountMember, FixedAccounts},
    identity::{AccountIdentity, DeviceIdentity},
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

#[derive(Clone)]
struct AvailableOwner {
    authority: Arc<Mutex<TrustedAuthority>>,
    online: Arc<AtomicBool>,
}
impl AvailableOwner {
    fn call<T>(&self, f: impl FnOnce(&mut TrustedAuthority) -> Result<T>) -> Result<T> {
        if !self.online.load(Ordering::SeqCst) {
            return Err(Error::State);
        }
        f(&mut self.authority.lock().unwrap())
    }
}
impl MembershipService for AvailableOwner {
    fn authorize_setup(&mut self, request: &SetupRequest) -> Result<SetupApproval> {
        self.call(|a| a.authorize_setup(request))
    }
    fn finalize(&mut self, request: &FinalizationRequest) -> Result<FinalityCertificate> {
        self.call(|a| a.finalize(request))
    }
    fn head(&mut self, request: &HeadRequest) -> Result<HeadResponse> {
        self.call(|a| a.head(request))
    }
    fn membership(&mut self, group: Id, capability: Id) -> Result<MembershipView> {
        self.call(|a| a.membership(group, capability))
    }
    fn authenticated_membership(&mut self, request: &MembershipRequest) -> Result<MembershipView> {
        self.call(|a| a.authenticated_membership(request))
    }
}

#[derive(Clone, Default)]
struct SharedStore(Arc<Mutex<MemoryStore>>);
impl Store for SharedStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.0.lock().unwrap().load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        self.0.lock().unwrap().commit(expected, next, messages)
    }
}

#[test]
fn malicious_owner_cannot_expand_a_dm_and_account_revocation_blocks_new_sends() {
    let owner = AvailableOwner {
        authority: Arc::new(Mutex::new(TrustedAuthority::new())),
        online: Arc::new(AtomicBool::new(true)),
    };
    let config = GroupConfig::new(
        owner.authority.lock().unwrap().public_key(),
        Limits::default(),
    )
    .unwrap();
    let transport = MemoryDelivery::default();
    transport.register_group(config.delivery_config()).unwrap();
    let roots: Vec<_> = (1..=3)
        .map(|i| AccountIdentity::from_seed("test.dm", &[i; 64]).unwrap())
        .collect();
    let devices: Vec<_> = (0..3)
        .map(|_| DeviceIdentity::generate().unwrap())
        .collect();
    let mut statements: Vec<_> = roots
        .iter()
        .zip(&devices)
        .map(|(r, d)| r.statement([1; 32], None, vec![d.authorization()]).unwrap())
        .collect();
    let stores: Vec<_> = (0..3).map(|_| SharedStore::default()).collect();
    let mut drivers: Vec<_> = stores
        .iter()
        .map(|store| {
            Driver::new(
                Client::create(store.clone(), config.clone()).unwrap(),
                transport.clone(),
                owner.clone(),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = drivers
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let i = ids.iter().position(|id| *id == publisher).unwrap();
        let offers = drivers
            .iter()
            .map(|d| d.join_request().unwrap())
            .collect::<Vec<_>>();
        let (deliveries, _) = drivers[i]
            .provision_inventory(&plan, &offers, ids[0], 3)
            .unwrap();
        for item in deliveries {
            let i = ids.iter().position(|id| *id == item.recipient).unwrap();
            drivers[i].accept_inventory(&[item.request]).unwrap();
        }
        for d in &mut drivers {
            d.poll().unwrap();
        }
    }
    drivers[0].change_members(&ids[..2], Policy::None).unwrap();
    drivers[1].sync().unwrap();
    let members: Vec<_> = drivers
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let offer = d.join_request().unwrap();
            let binding = devices[i]
                .bind_group(
                    &statements[i],
                    config.group_id(),
                    offer.device_id(),
                    &offer.to_private_bytes(),
                )
                .unwrap();
            AccountMember { binding, offer }
        })
        .collect();
    let pair = FixedAccounts::direct(
        "test.dm",
        [1; 32],
        config.group_id(),
        [roots[0].account_id(), roots[1].account_id()],
    )
    .unwrap();
    let sent = pair
        .send(
            &mut drivers[0],
            1,
            b"for two accounts",
            &statements[..2],
            &members,
        )
        .unwrap();
    assert!(sent.upload.is_ok());
    drivers[1].poll().unwrap();
    // A verified roster remains usable without the owner. Fresh account statements
    // are still required. Strict membership freshness explicitly waits for the owner.
    owner.online.store(false, Ordering::SeqCst);
    let mut strict = Driver::new(
        Client::open(stores[0].clone()).unwrap(),
        transport.clone(),
        owner.clone(),
        DriverOptions {
            sync_before_send: true,
            ..DriverOptions::default()
        },
    )
    .unwrap();
    assert!(pair
        .send(&mut strict, 2, b"owner offline", &statements[..2], &members)
        .is_err());
    assert!(strict.client().send_operation(2).unwrap().is_none());
    pair.send(
        &mut drivers[0],
        2,
        b"owner offline",
        &statements[..2],
        &members,
    )
    .unwrap()
    .upload
    .unwrap();
    drivers[1].poll().unwrap();
    owner.online.store(true, Ordering::SeqCst);
    // Adding a device to an account does not invalidate that account's existing bindings.
    let added = DeviceIdentity::generate().unwrap();
    statements[1] = roots[1]
        .statement(
            [1; 32],
            Some(&statements[1]),
            vec![devices[1].authorization(), added.authorization()],
        )
        .unwrap();
    pair.send(&mut drivers[0], 3, b"same pair", &statements[..2], &members)
        .unwrap()
        .upload
        .unwrap();
    // The underlying owner can approve another member, but the sender refuses its audience.
    // Simulate an incorrect second host changing the shared snapshot *after* the
    // audience callback. The checked checkpoint must survive all preparation loads.
    let mut other_writer = Driver::new(
        Client::open(stores[0].clone()).unwrap(),
        transport,
        owner,
        DriverOptions::default(),
    )
    .unwrap();
    assert!(drivers[0]
        .send_once_checked(4, b"racing admission", |group, roster| {
            FixedAccounts::check(&pair, group, roster, &statements[..2], &members)?;
            other_writer.change_members(&ids, Policy::None)?;
            Ok(())
        })
        .is_err());
    assert!(drivers[0].client().send_operation(4).unwrap().is_none());
    assert!(pair
        .send(
            &mut drivers[0],
            4,
            b"must not encrypt",
            &statements[..2],
            &members
        )
        .is_err());
    assert!(drivers[0].client().send_operation(4).unwrap().is_none());
    // A retry of already committed ciphertext preserves its original audience and ID.
    assert_eq!(
        pair.send(
            &mut drivers[0],
            1,
            b"for two accounts",
            &statements[..2],
            &members
        )
        .unwrap()
        .operation
        .message_id,
        sent.operation.message_id
    );
    drivers[0].change_members(&ids[..2], Policy::None).unwrap();
    statements[1] = roots[1]
        .statement([1; 32], Some(&statements[1]), vec![added.authorization()])
        .unwrap();
    assert!(pair
        .send(
            &mut drivers[0],
            4,
            b"revoked device",
            &statements[..2],
            &members
        )
        .is_err());
    assert!(drivers[0].client().send_operation(4).unwrap().is_none());
    assert!(FixedAccounts::direct(
        "test.dm",
        [1; 32],
        config.group_id(),
        [roots[0].account_id(); 2]
    )
    .is_err());
}
