use super::*;
use crate::{Driver, DriverOptions, DriverReport, MemoryDelivery, Transport};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Default)]
struct CrashStore {
    inner: MemoryStore,
    fail: bool,
}
impl Store for CrashStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.inner.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        if std::mem::take(&mut self.fail) {
            return Err(Error::Storage("synthetic crash".into()));
        }
        self.inner.commit(expected, next, messages)
    }
}
#[derive(Clone)]
struct Delivery {
    inner: MemoryDelivery,
    records: Arc<Mutex<Vec<Outbound>>>,
}
impl Transport for Delivery {
    fn register(&mut self, r: &crate::DeliveryRegistration) -> Result<()> {
        self.inner.register(r)
    }
    fn put(&mut self, r: &Outbound) -> Result<()> {
        self.inner.put(r)?;
        let mut records = self.records.lock().unwrap();
        if let Some(old) = records.iter().find(|old| old.id == r.id) {
            assert!(
                old.to_bytes() == r.to_bytes(),
                "immutable publication changed"
            );
        } else if records.len() < 512 {
            records.push(r.clone());
        }
        Ok(())
    }
    fn fetch(&mut self, r: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.inner.fetch(r)
    }
    fn poll(&mut self, r: &Fetch, cursor: u64, limit: usize) -> Result<crate::DeliveryPage> {
        self.inner.poll(r, cursor, limit)
    }
}
type Device = Driver<CrashStore, Delivery, Arc<Mutex<TrustedAuthority>>>;
#[derive(Serialize, Deserialize)]
struct Seed {
    config: GroupConfig,
    clients: Vec<Vec<u8>>,
    authority: TrustedAuthority,
    records: Vec<Outbound>,
}
fn seed() -> &'static Seed {
    static SEED: OnceLock<Seed> = OnceLock::new();
    SEED.get_or_init(|| {
        state_codec()
            .deserialize(include_bytes!("../../fuzz/fixtures/stateful.bin"))
            .expect("frozen synthetic fuzz fixture must match the candidate state format")
    })
}
pub(crate) fn export_seed() -> Vec<u8> {
    state_codec().serialize(&build_seed()).unwrap()
}
fn build_seed() -> Seed {
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(
        authority.lock().unwrap().public_key(),
        Limits {
            roster_capacity: 4,
            ..Limits::default()
        },
    )
    .unwrap();
    let delivery = Delivery {
        inner: MemoryDelivery::default(),
        records: Arc::new(Mutex::new(Vec::new())),
    };
    delivery
        .inner
        .register_group(config.delivery_config())
        .unwrap();
    let mut devices: Vec<_> = (0..3)
        .map(|_| {
            Driver::new(
                Client::create(CrashStore::default(), config.clone()).unwrap(),
                delivery.clone(),
                authority.clone(),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = devices
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect();
    let plan = crate::InventoryPlan::new(&ids).unwrap();
    for producer in ids.iter().take(2) {
        for publisher in plan.publishers() {
            let offers: Vec<_> = devices.iter().map(|d| d.join_request().unwrap()).collect();
            let index = ids.iter().position(|id| *id == publisher).unwrap();
            let (messages, _) = devices[index]
                .provision_inventory(&plan, &offers, *producer, 4)
                .unwrap();
            for message in messages {
                let index = ids.iter().position(|id| *id == message.recipient).unwrap();
                devices[index].accept_inventory(&[message.request]).unwrap();
            }
            for device in &mut devices {
                device.poll().unwrap();
            }
        }
    }
    devices[0]
        .change_members(&ids, Policy::AllRetained)
        .unwrap();
    for device in &mut devices[1..] {
        device.sync().unwrap();
    }
    let clients = devices
        .into_iter()
        .map(|d| {
            d.into_parts()
                .0
                .into_store()
                .load()
                .unwrap()
                .unwrap()
                .bytes
                .to_vec()
        })
        .collect();
    let records = delivery.records.lock().unwrap().clone();
    let authority = authority.lock().unwrap().clone();
    Seed {
        config,
        clients,
        authority,
        records,
    }
}

fn assert_invariants(before: &State, after: &State) {
    assert!(
        before.consumed.is_subset(&after.consumed),
        "consumed receiving capability resurrected"
    );
    assert!(
        before.reserved.is_subset(&after.reserved),
        "durable reservation was reset"
    );
    assert!(
        before.aliases.is_subset(&after.aliases),
        "key alias rejection history was reset"
    );
    assert!(
        after.keys.keys().all(|key| !after.consumed.contains(key)),
        "consumed private key retained"
    );
    if let (Some(a), Some(b)) = (&before.session, &after.session) {
        assert!(
            b.checkpoint.sequence >= a.checkpoint.sequence,
            "current membership rewound"
        );
    }
    for (id, out) in &before.outbox {
        if let Some(next) = after.outbox.get(id) {
            assert!(
                out.to_bytes() == next.to_bytes(),
                "retry ciphertext changed"
            );
        }
    }
    assert_eq!(
        before.identity.id, after.identity.id,
        "sending identity changed"
    );
}
#[derive(Clone)]
struct IssuedMessage {
    sender: Id,
    content: Vec<u8>,
    members: BTreeSet<Id>,
}
fn check_report(
    report: Result<DriverReport>,
    expected: &BTreeMap<Id, IssuedMessage>,
    recipient: Id,
) {
    if let Ok(report) = report {
        for event in report.events {
            if let Event::HistoryMessage {
                sender, plaintext, ..
            } = &event
            {
                assert!(
                    expected
                        .values()
                        .any(|m| m.sender == *sender && m.content == plaintext.as_slice()),
                    "unissued historical plaintext accepted"
                );
            }
            if let Event::Message {
                id,
                sender,
                plaintext,
                ..
            } = event
            {
                let original = expected
                    .get(&id)
                    .expect("accepted a message absent from the authentic send set");
                assert_eq!(sender, original.sender);
                assert!(
                    original.members.contains(&recipient),
                    "message accepted by an excluded device"
                );
                assert!(
                    plaintext.as_slice() == original.content,
                    "accepted altered message content"
                );
            }
        }
    }
}
pub(crate) fn run(input: &[u8]) {
    if input.len() < 4 || input.len() > 64 * 1024 {
        return;
    }
    let seed = seed();
    let authority = Arc::new(Mutex::new(seed.authority.clone()));
    let inner = MemoryDelivery::default();
    inner.register_group(seed.config.delivery_config()).unwrap();
    let delivery = Delivery {
        inner,
        records: Arc::new(Mutex::new(seed.records.clone())),
    };
    for record in &seed.records {
        delivery.inner.clone().put(record).unwrap();
    }
    let mut devices: Vec<Option<Device>> = seed
        .clients
        .iter()
        .map(|bytes| {
            let mut store = CrashStore::default();
            store
                .commit(
                    None,
                    Snapshot {
                        revision: 1,
                        bytes: bytes.clone().into(),
                    },
                    &[],
                )
                .unwrap();
            let client = Client::open(store).unwrap();
            delivery
                .inner
                .clone()
                .register(&client.delivery_registration().unwrap().unwrap())
                .unwrap();
            Some(
                Driver::new(
                    client,
                    delivery.clone(),
                    authority.clone(),
                    DriverOptions::default(),
                )
                .unwrap(),
            )
        })
        .collect();
    let ids: Vec<_> = devices
        .iter()
        .map(|d| d.as_ref().unwrap().client().device_id().unwrap())
        .collect();
    let mut expected = BTreeMap::new();
    // Test-only snapshots are copied into isolated worlds; their identities are never used
    // outside this harness. A fuzz input drives at most 24 real cryptographic operations.
    for (step, action) in input.chunks_exact(4).take(24).enumerate() {
        let actor = action[1] as usize % devices.len();
        let before = devices[actor].as_ref().unwrap().client().load().unwrap().1;
        match action[0] % 17 {
            16 => {
                let transition =
                    crate::authority::rotation::synthetic_rotate(&mut authority.lock().unwrap());
                if let Ok(proof) = transition {
                    let _ = devices[actor]
                        .as_mut()
                        .unwrap()
                        .publish_owner_transition(&proof);
                }
            }
            0 | 1 => {
                let body = vec![step as u8, action[2], action[3]];
                if let Ok(out) = devices[actor].as_mut().unwrap().client_mut().encrypt(&body) {
                    let session = before.session.as_ref().unwrap();
                    let cap: Id = session.delivery.0.as_slice().try_into().unwrap();
                    let authorized = authority
                        .lock()
                        .unwrap()
                        .membership(before.config.group, cap)
                        .unwrap()
                        .members()
                        .into_iter()
                        .collect();
                    expected.insert(
                        out.id,
                        IssuedMessage {
                            sender: ids[actor],
                            content: body,
                            members: authorized,
                        },
                    );
                }
                let _ = devices[actor].as_mut().unwrap().flush();
            }
            2 => check_report(
                devices[actor].as_mut().unwrap().poll(),
                &expected,
                ids[actor],
            ),
            3 => {
                let records = delivery.records.lock().unwrap();
                let bytes = records[action[2] as usize % records.len()].bytes.clone();
                drop(records);
                check_report(
                    devices[actor].as_mut().unwrap().receive(&bytes),
                    &expected,
                    ids[actor],
                );
            }
            4 => {
                let records = delivery.records.lock().unwrap();
                let mut record =
                    Record::decode(&records[action[2] as usize % records.len()].bytes).unwrap();
                drop(records);
                // Preserve valid framing and target AEAD/signature authentication.
                if let Some(byte) = record.first.get_mut(action[3] as usize) {
                    *byte ^= 1;
                }
                let client = devices[actor].as_mut().unwrap().client_mut();
                let old = client.storage().load().unwrap().unwrap();
                let result = client.receive(&record.encode());
                if result.is_err() {
                    assert!(
                        old.bytes == client.storage().load().unwrap().unwrap().bytes,
                        "rejected frame changed persisted state"
                    );
                }
                if let Ok(events) = result {
                    check_report(
                        Ok(DriverReport {
                            events,
                            ..DriverReport::default()
                        }),
                        &expected,
                        ids[actor],
                    );
                }
            }
            5 => {
                let (client, transport, authority) = devices[actor].take().unwrap().into_parts();
                let client = Client::open(client.into_store()).unwrap();
                devices[actor] = Some(
                    Driver::new(client, transport, authority, DriverOptions::default()).unwrap(),
                );
            }
            6 => check_report(
                devices[actor].as_mut().unwrap().sync(),
                &expected,
                ids[actor],
            ),
            7 => {
                if let Ok((_, report)) = devices[actor].as_mut().unwrap().refresh_keys() {
                    check_report(Ok(report), &expected, ids[actor]);
                }
            }
            8 => {
                let _ = devices[actor]
                    .as_mut()
                    .unwrap()
                    .change_members(&ids, Policy::AllRetained);
            }
            9 => {
                devices[actor].as_mut().unwrap().client_mut().store.fail = true;
                let _ = devices[actor]
                    .as_mut()
                    .unwrap()
                    .client_mut()
                    .encrypt(b"crash reservation");
                devices[actor].as_mut().unwrap().client_mut().store.fail = false;
            }
            10 => {
                let now = before.now + action[2] as u64;
                let _ = devices[actor].as_mut().unwrap().client_mut().tick(now);
            }
            11 => {
                let keep: Vec<_> = ids
                    .iter()
                    .copied()
                    .filter(|id| *id == ids[actor] || *id != ids[action[2] as usize % ids.len()])
                    .collect();
                let _ = devices[actor]
                    .as_mut()
                    .unwrap()
                    .change_members(&keep, Policy::AllRetained);
            }
            12 => check_report(
                devices[actor].as_mut().unwrap().retry(),
                &expected,
                ids[actor],
            ),
            13 => {
                let _ = devices[actor]
                    .as_mut()
                    .unwrap()
                    .client_mut()
                    .inventory_status(8);
            }
            14 => {
                let recipient = action[2] as usize % devices.len();
                let offer = devices[recipient].as_ref().unwrap().join_request().unwrap();
                let range = crate::HistoryRange {
                    first_era: 0,
                    last_era: before.session.as_ref().unwrap().checkpoint.sequence,
                };
                if let Ok((_, root, _)) = devices[actor]
                    .as_mut()
                    .unwrap()
                    .prepare_history_grant(&offer, range)
                {
                    let report = devices[recipient]
                        .as_mut()
                        .unwrap()
                        .accept_history_grant_from(&root.retrieval_request());
                    check_report(report, &expected, ids[recipient]);
                }
            }
            _ => {
                let imports = devices[actor]
                    .as_ref()
                    .unwrap()
                    .client()
                    .history_imports()
                    .unwrap();
                if !imports.is_empty() {
                    let grant = imports[action[2] as usize % imports.len()].grant;
                    let report = devices[actor].as_mut().unwrap().read_history_page(grant);
                    check_report(report, &expected, ids[actor]);
                }
            }
        }
        let after = devices[actor].as_ref().unwrap().client().load().unwrap().1;
        assert_invariants(&before, &after);
        for stored in devices[actor]
            .as_ref()
            .unwrap()
            .client()
            .store
            .inner
            .messages()
        {
            if !stored.historical {
                let original = expected
                    .get(&stored.id)
                    .expect("unissued plaintext committed");
                assert!(stored.plaintext.as_slice() == original.content);
                assert_eq!(stored.sender, original.sender);
                assert!(
                    original.members.contains(&ids[actor]),
                    "excluded device committed a new-era message"
                );
            }
        }
    }
}
