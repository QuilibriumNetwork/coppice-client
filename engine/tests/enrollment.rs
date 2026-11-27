use coppice::*;
#[test]
fn offers_remain_exclusively_leased_and_private_delivery_retries_survive_restart_and_ack() {
    let owner = TrustedAuthority::new();
    let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
    let mut member = Client::create(MemoryStore::default(), config.clone()).unwrap();
    let offers = member.reserve_enrollment(2).unwrap();
    let id = member.device_id().unwrap();
    let limits = EnrollmentLimits::default();
    let mut ex =
        StoredEnrollment::create(MemoryStore::default(), config.group_id(), limits.clone())
            .unwrap();
    for o in &offers {
        ex.publish_offer(o).unwrap();
    }
    ex.publish_offer(&offers[0]).unwrap();
    let first = ex.claim_offer(id, [1; 32]).unwrap().to_private_bytes();
    let mut ex = StoredEnrollment::open(ex.into_store(), limits.clone()).unwrap();
    assert_eq!(
        first,
        ex.claim_offer(id, [1; 32]).unwrap().to_private_bytes()
    );
    assert_ne!(
        first,
        ex.claim_offer(id, [2; 32]).unwrap().to_private_bytes()
    );
    assert!(matches!(ex.claim_offer(id, [3; 32]), Err(Error::Inventory)));
    ex.publish_offer(&offers[0]).unwrap();
    assert!(matches!(ex.claim_offer(id, [3; 32]), Err(Error::Inventory)));
    let d = EnrollmentDelivery {
        recipient: id,
        request: Fetch {
            selector: [4; 32],
            authorization: [5; 32],
            kind: FetchKind::Object,
        },
    };
    ex.deliver(&d).unwrap();
    ex.deliver(&d).unwrap();
    let pending = ex.pending(id, None, 64).unwrap();
    assert_eq!(pending.len(), 1);
    let bytes = pending[0].to_private_bytes();
    let qid = pending[0].id();
    assert_eq!(
        PrivateEnrollment::from_private_bytes(&bytes).unwrap().id(),
        qid
    );
    let mut ex = StoredEnrollment::open(ex.into_store(), limits).unwrap();
    assert_eq!(
        ex.pending(id, None, 1).unwrap()[0].to_private_bytes(),
        bytes
    );
    assert!(ex.acknowledge([9; 32], qid).is_err());
    ex.acknowledge(id, qid).unwrap();
    ex.deliver(&d).unwrap();
    assert!(ex.pending(id, None, 64).unwrap().is_empty());
    let wrong = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
    let wrong = Client::create(MemoryStore::default(), wrong).unwrap();
    assert!(ex.publish_offer(&wrong.join_request().unwrap()).is_err());
}
#[test]
fn enrollment_quota_failure_is_atomic_and_never_evicts_a_lease() {
    let owner = TrustedAuthority::new();
    let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
    let mut member = Client::create(MemoryStore::default(), config.clone()).unwrap();
    let offers = member.reserve_enrollment(2).unwrap();
    let limits = EnrollmentLimits {
        offers: 1,
        records: 1,
        bytes: 65536,
    };
    let mut ex =
        StoredEnrollment::create(MemoryStore::default(), config.group_id(), limits).unwrap();
    ex.publish_offer(&offers[0]).unwrap();
    let one = ex
        .claim_offer(member.device_id().unwrap(), [1; 32])
        .unwrap();
    assert!(matches!(ex.publish_offer(&offers[1]), Err(Error::Limit)));
    assert_eq!(
        one.to_private_bytes(),
        ex.claim_offer(member.device_id().unwrap(), [1; 32])
            .unwrap()
            .to_private_bytes()
    );
    assert!(matches!(
        ex.claim_offer(member.device_id().unwrap(), [2; 32]),
        Err(Error::Inventory)
    ));
}

#[derive(Default)]
struct Uncertain {
    inner: MemoryStore,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl Store for Uncertain {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.inner.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        self.inner.commit(expected, next, messages)?;
        if self.fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Storage("uncertain committed write".into()));
        }
        Ok(())
    }
}
#[test]
fn an_uncertain_committed_offer_lease_cannot_be_reassigned() {
    let owner = TrustedAuthority::new();
    let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
    let member = Client::create(MemoryStore::default(), config.clone()).unwrap();
    let offer = member.join_request().unwrap();
    let store = Uncertain::default();
    let fail = store.fail.clone();
    let mut ex =
        StoredEnrollment::create(store, config.group_id(), EnrollmentLimits::default()).unwrap();
    ex.publish_offer(&offer).unwrap();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        ex.claim_offer(offer.device_id(), [1; 32]),
        Err(Error::Storage(_))
    ));
    let mut ex = StoredEnrollment::open(ex.into_store(), EnrollmentLimits::default()).unwrap();
    assert!(matches!(
        ex.claim_offer(offer.device_id(), [2; 32]),
        Err(Error::Inventory)
    ));
    assert_eq!(
        ex.claim_offer(offer.device_id(), [1; 32])
            .unwrap()
            .to_private_bytes(),
        offer.to_private_bytes()
    );
}
#[cfg(feature = "sqlite")]
#[test]
fn private_queue_and_approval_intents_survive_closed_databases_without_plaintext_rosters() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("enrollment");
    let witness = MemoryWitness::default();
    let owner = TrustedAuthority::new();
    let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
    let mut member = Client::create(MemoryStore::default(), config.clone()).unwrap();
    let offer = member.join_request().unwrap();
    let mut ex = StoredEnrollment::create(
        SqliteStore::open(&path, witness.clone(), [7; 32]).unwrap(),
        config.group_id(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    ex.publish_offer(&offer).unwrap();
    let leased = ex.claim_offer(offer.device_id(), [1; 32]).unwrap();
    let d = EnrollmentDelivery {
        recipient: offer.device_id(),
        request: Fetch {
            selector: [4; 32],
            authorization: [5; 32],
            kind: FetchKind::Object,
        },
    };
    ex.deliver(&d).unwrap();
    drop(ex);
    let mut ex = StoredEnrollment::open(
        SqliteStore::open(&path, witness, [7; 32]).unwrap(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert_eq!(
        ex.claim_offer(offer.device_id(), [1; 32])
            .unwrap()
            .to_private_bytes(),
        leased.to_private_bytes()
    );
    assert_eq!(ex.pending(offer.device_id(), None, 64).unwrap().len(), 1);
    drop(ex);
    assert!(!std::fs::read(&path)
        .unwrap()
        .windows(32)
        .any(|b| b == offer.device_id()));
    let approvals_path = dir.path().join("approvals");
    let witness = MemoryWitness::default();
    let setup = member
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), 1)
        .unwrap();
    let mut approvals = StoredApprovals::create(
        SqliteStore::open(&approvals_path, witness.clone(), [8; 32]).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        approvals.authorize(Approval::Inventory(&setup)),
        Err(Error::Unauthorized)
    ));
    drop(approvals);
    let approvals =
        StoredApprovals::open(SqliteStore::open(&approvals_path, witness, [8; 32]).unwrap())
            .unwrap();
    let pending = approvals.pending(None, 1).unwrap();
    let ApprovalIntent::Inventory(p) = &pending[0] else {
        panic!("wrong intent")
    };
    assert_eq!(p.to_private_bytes(), setup.to_private_bytes());
    assert!(!std::fs::read(&approvals_path)
        .unwrap()
        .windows(32)
        .any(|b| b == offer.device_id()));
}
