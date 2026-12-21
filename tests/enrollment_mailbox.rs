use coppice_client::{
    enrollment::*,
    identity::{AccountIdentity, AccountStatement, DeviceIdentity, RequestProof},
    *,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const APP: &str = "mailbox.test";
const DEPLOYMENT: Id = [19; 32];
const NOW: u64 = 1000;

#[path = "enrollment_mailbox/cohorts.rs"]
mod cohorts;
#[path = "enrollment_mailbox/publications.rs"]
mod publications;

#[derive(Clone, Default)]
struct Shared {
    data: Arc<Mutex<MemoryStore>>,
    // Fail before (1) or after (2) the next commit, or the specified revision.
    fault: Arc<Mutex<(u8, Option<u64>)>>,
}
impl Shared {
    fn fail(&self, mode: u8, revision: Option<u64>) {
        *self.fault.lock().unwrap() = (mode, revision);
    }
}
impl Store for Shared {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.data.lock().unwrap().load()
    }
    fn commit(
        &mut self,
        old: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let mut fault = self.fault.lock().unwrap();
        let mode = if fault.1.is_none_or(|r| r == next.revision) {
            let mode = fault.0;
            *fault = (0, None);
            mode
        } else {
            0
        };
        if mode == 1 {
            return Err(Error::Storage("test before commit".into()));
        }
        self.data.lock().unwrap().commit(old, next, messages)?;
        if mode == 2 {
            return Err(Error::Storage("test lost commit reply".into()));
        }
        Ok(())
    }
}

struct Fixture {
    roots: Vec<AccountIdentity>,
    devices: Vec<DeviceIdentity>,
    statements: Vec<AccountStatement>,
    clients: Vec<Client<MemoryStore>>,
    scope: EnrollmentScope,
}
impl Fixture {
    fn new(config: GroupConfig, route: Id) -> Self {
        let roots: Vec<_> = (1..=2)
            .map(|n| AccountIdentity::from_seed(APP, &[n; 64]).unwrap())
            .collect();
        // Two devices for the first account, one for the other account.
        let devices: Vec<_> = (0..3)
            .map(|_| DeviceIdentity::generate().unwrap())
            .collect();
        let statements = vec![
            roots[0]
                .statement(
                    DEPLOYMENT,
                    None,
                    vec![devices[0].authorization(), devices[1].authorization()],
                )
                .unwrap(),
            roots[1]
                .statement(DEPLOYMENT, None, vec![devices[2].authorization()])
                .unwrap(),
        ];
        let mut accounts: Vec<_> = roots.iter().map(AccountIdentity::account_id).collect();
        accounts.sort();
        Self {
            roots,
            devices,
            statements,
            clients: (0..3)
                .map(|_| Client::create(MemoryStore::default(), config.clone()).unwrap())
                .collect(),
            scope: EnrollmentScope {
                application: APP.into(),
                deployment: DEPLOYMENT,
                group: config.group_id(),
                owner_route: route,
                accounts,
            },
        }
    }
    fn simple() -> Self {
        let owner = TrustedAuthority::new();
        Self::new(
            GroupConfig::new(owner.public_key(), Limits::default()).unwrap(),
            [29; 32],
        )
    }
    fn root(&self, device: usize) -> &AccountStatement {
        &self.statements[if device < 2 { 0 } else { 1 }]
    }
    fn id(&self, device: usize) -> Id {
        self.clients[device].device_id().unwrap()
    }
    fn pending(&self, device: usize) -> MailboxRequest {
        MailboxRequest::Pending {
            member: self.id(device),
            after: None,
            limit: 16,
        }
    }
    fn proof(&self, device: usize, request: &MailboxRequest, now: u64) -> RequestProof {
        self.devices[device]
            .request(
                self.root(device),
                "POST",
                &self.scope.target().unwrap(),
                &request.to_bytes().unwrap(),
                now,
            )
            .unwrap()
    }
    fn frame(&self, device: usize, request: &MailboxRequest, now: u64) -> Zeroizing<Vec<u8>> {
        request_frame(
            &self.proof(device, request, now),
            &request.to_bytes().unwrap(),
        )
        .unwrap()
    }
    fn init<A: Store, Q: Store>(&self, mailbox: &mut EnrollmentMailbox<A, Q>) {
        for s in &self.statements {
            mailbox.observe(s.clone(), NOW, NOW + 300).unwrap();
        }
        for i in 0..self.clients.len() {
            self.admit(mailbox, i);
        }
    }
    fn admit<A: Store, Q: Store>(&self, mailbox: &mut EnrollmentMailbox<A, Q>, i: usize) {
        let offer = self.clients[i].join_request().unwrap();
        let binding = self.devices[i]
            .bind_group(
                self.root(i),
                self.scope.group,
                offer.device_id(),
                &offer.to_private_bytes(),
            )
            .unwrap();
        mailbox.admit(&binding, &offer, NOW).unwrap();
    }
    fn call<A: Store, Q: Store>(
        &self,
        mailbox: &mut EnrollmentMailbox<A, Q>,
        i: usize,
        request: &MailboxRequest,
        now: u64,
    ) -> Result<MailboxResponse> {
        let bytes = mailbox
            .dispatch(&self.frame(i, request, now), now)
            .unwrap()?;
        MailboxResponse::from_bytes(request, &bytes)
    }
}
fn queue_item(member: Id, n: u8) -> PrivateEnrollment {
    PrivateEnrollment::Delivery(EnrollmentDelivery {
        recipient: member,
        request: Fetch {
            selector: [n; 32],
            authorization: [97; 32],
            kind: FetchKind::Object,
        },
    })
}
fn items(response: MailboxResponse) -> (Vec<PrivateEnrollment>, Option<Id>) {
    match response {
        MailboxResponse::Pending { items, next } => (items, next),
        _ => panic!("unexpected mailbox response"),
    }
}
fn memory(f: &Fixture) -> EnrollmentMailbox<Shared, Shared> {
    EnrollmentMailbox::create(
        Shared::default(),
        Shared::default(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap()
}

#[test]
fn shared_member_evidence_requires_two_selected_current_devices() {
    let f = Fixture::simple();
    let mut mailbox = memory(&f);
    f.init(&mut mailbox);
    let request = MailboxRequest::MemberRecord {
        member: f.id(0),
        subject: f.id(2),
    };
    assert!(f.call(&mut mailbox, 0, &request, NOW).is_err());
    let share = |mailbox: &mut EnrollmentMailbox<Shared, Shared>, i: usize| {
        let offer = f.clients[i].join_request().unwrap();
        let binding = f.devices[i]
            .bind_group(
                f.root(i),
                f.scope.group,
                offer.device_id(),
                &offer.to_private_bytes(),
            )
            .unwrap();
        mailbox.share_member_record(&binding, &offer, NOW).unwrap();
    };
    share(&mut mailbox, 0);
    assert!(f.call(&mut mailbox, 0, &request, NOW).is_err());
    share(&mut mailbox, 2);
    share(&mut mailbox, 2);
    assert!(f.call(&mut mailbox, 1, &request, NOW).is_err());
    let response = f.call(&mut mailbox, 0, &request, NOW).unwrap();
    response.verify_group(f.scope.group).unwrap();
    assert!(response.verify_group([17; 32]).is_err());
    let MailboxResponse::MemberRecord(record) = response else {
        panic!("missing selected member")
    };
    record
        .binding
        .verify(
            f.root(2),
            &f.scope.group,
            &f.id(2),
            &record.offer.to_private_bytes(),
        )
        .unwrap();
    let revoked = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(f.root(0)),
            vec![f.devices[1].authorization()],
        )
        .unwrap();
    mailbox.observe(revoked, NOW, NOW + 300).unwrap();
    assert!(f.call(&mut mailbox, 0, &request, NOW).is_err());
    let reverse = MailboxRequest::MemberRecord {
        member: f.id(2),
        subject: f.id(0),
    };
    assert!(f.call(&mut mailbox, 2, &reverse, NOW).is_err());
}

#[test]
fn account_proofs_do_not_replace_local_admission_or_cross_device_authority() {
    let f = Fixture::simple();
    let mut mailbox = memory(&f);
    for s in &f.statements {
        mailbox.observe(s.clone(), NOW, NOW + 300).unwrap();
    }
    assert!(f.call(&mut mailbox, 0, &f.pending(0), NOW).is_err());
    f.admit(&mut mailbox, 0);
    assert!(items(f.call(&mut mailbox, 0, &f.pending(0), NOW).unwrap())
        .0
        .is_empty());
    // The same account's other device and the peer account cannot act for this member.
    for i in [1, 2] {
        assert!(f.call(&mut mailbox, i, &f.pending(0), NOW).is_err());
    }
    f.admit(&mut mailbox, 1);
    f.admit(&mut mailbox, 2);
    let offer = f.clients[1].join_request().unwrap();
    let replaced = f.devices[0]
        .bind_group(
            f.root(0),
            f.scope.group,
            offer.device_id(),
            &offer.to_private_bytes(),
        )
        .unwrap();
    assert!(mailbox.admit(&replaced, &offer, NOW).is_err());
    let fake_publish = MailboxRequest::Publish {
        member: f.id(0),
        offer: Zeroizing::new(offer.to_private_bytes()),
    };
    assert!(f.call(&mut mailbox, 0, &fake_publish, NOW).is_err());
    let item = queue_item(f.id(1), 3);
    mailbox.deliver(&item, NOW).unwrap();
    let other_ack = MailboxRequest::Acknowledge {
        member: f.id(0),
        id: item.id(),
    };
    assert!(f.call(&mut mailbox, 0, &other_ack, NOW).is_err());
    assert_eq!(
        items(f.call(&mut mailbox, 1, &f.pending(1), NOW).unwrap())
            .0
            .len(),
        1
    );
    // A correctly signed but foreign-group offer is not an enrollment credential here.
    let other = Fixture::simple();
    let offer = other.clients[0].join_request().unwrap();
    let binding = f.devices[0]
        .bind_group(
            f.root(0),
            f.scope.group,
            offer.device_id(),
            &offer.to_private_bytes(),
        )
        .unwrap();
    assert!(mailbox.admit(&binding, &offer, NOW).is_err());
    assert_eq!(format!("{mailbox:?}"), "EnrollmentMailbox([redacted])");
}

#[test]
fn proofs_bind_exact_body_group_route_and_current_root_and_never_supply_discovery() {
    let mut f = Fixture::simple();
    let mut mailbox = memory(&f);
    f.init(&mut mailbox);
    let request = f.pending(0);
    let valid = f.proof(0, &request, NOW);
    let changed = MailboxRequest::Pending {
        member: f.id(0),
        after: None,
        limit: 1,
    };
    assert!(mailbox
        .dispatch(
            &request_frame(&valid, &changed.to_bytes().unwrap()).unwrap(),
            NOW
        )
        .unwrap()
        .is_err());
    for target in [
        "/v2/profile".into(),
        {
            let mut s = f.scope.clone();
            s.group = [4; 32];
            s.target().unwrap()
        },
        {
            let mut s = f.scope.clone();
            s.owner_route = [5; 32];
            s.target().unwrap()
        },
    ] {
        let proof = f.devices[0]
            .request(
                f.root(0),
                "POST",
                &target,
                &request.to_bytes().unwrap(),
                NOW,
            )
            .unwrap();
        assert!(mailbox
            .dispatch(
                &request_frame(&proof, &request.to_bytes().unwrap()).unwrap(),
                NOW
            )
            .unwrap()
            .is_err());
    }
    let old = f.frame(0, &request, NOW);
    let old_head = f.statements[0].clone();
    let revoked = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(&old_head),
            vec![f.devices[1].authorization()],
        )
        .unwrap();
    mailbox.observe(revoked.clone(), NOW, NOW + 300).unwrap();
    assert!(mailbox.dispatch(&old, NOW).unwrap().is_err());
    assert!(mailbox.observe(old_head.clone(), NOW, NOW + 300).is_err());
    let fork = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(&old_head),
            vec![f.devices[0].authorization()],
        )
        .unwrap();
    assert!(mailbox.observe(fork, NOW, NOW + 300).is_err());
    let next = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(&revoked),
            vec![f.devices[1].authorization()],
        )
        .unwrap();
    let skipped = f.roots[0]
        .statement(DEPLOYMENT, Some(&next), vec![f.devices[1].authorization()])
        .unwrap();
    assert!(mailbox.observe(skipped, NOW, NOW + 300).is_err());
    f.statements[0] = revoked;
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW).is_ok());
    assert!(mailbox.claim_offer(f.id(0), [7; 32], NOW).is_err());
    assert!(mailbox.deliver(&queue_item(f.id(0), 2), NOW).is_err());
    assert!(MailboxRequest::from_bytes(br#"{"kind":"observe","statement":{}}"#).is_err());
    assert!(MailboxRequest::from_bytes(br#"{"kind":"admit","member":"00"}"#).is_err());
    let (auth, queue) = mailbox.into_stores();
    let mut mailbox =
        EnrollmentMailbox::open(auth, queue, f.scope.clone(), EnrollmentLimits::default()).unwrap();
    assert!(mailbox.dispatch(&old, NOW).unwrap().is_err());
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW + 300).is_err());
    assert!(mailbox
        .observe(f.statements[0].clone(), NOW + 300, NOW + 601)
        .is_err());
    mailbox
        .observe(f.statements[0].clone(), NOW + 300, NOW + 600)
        .unwrap();
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW + 300).is_ok());
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW + 299).is_err());
}

#[test]
fn uncertain_auth_queue_and_lease_commits_require_new_proofs_and_keep_exact_work() {
    let f = Fixture::simple();
    let auth = Shared::default();
    let queue = Shared::default();
    let mut mailbox = EnrollmentMailbox::create(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    f.init(&mut mailbox);
    let request = MailboxRequest::publish(&f.clients[0].join_request().unwrap());
    let first = f.frame(0, &request, NOW);
    let queue_revision = queue.load().unwrap().unwrap().revision;
    auth.fail(1, None);
    assert!(mailbox.dispatch(&first, NOW).unwrap().is_err());
    assert_eq!(queue.load().unwrap().unwrap().revision, queue_revision);
    auth.fail(2, None);
    assert!(mailbox.dispatch(&first, NOW).unwrap().is_err());
    assert_eq!(queue.load().unwrap().unwrap().revision, queue_revision);
    assert!(matches!(
        mailbox.dispatch(&first, NOW).unwrap(),
        Err(Error::Replay)
    ));
    let second = f.frame(0, &request, NOW);
    queue.fail(2, None);
    assert!(mailbox.dispatch(&second, NOW).unwrap().is_err());
    drop(mailbox);
    let mut mailbox = EnrollmentMailbox::open(
        auth,
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        mailbox.dispatch(&second, NOW).unwrap(),
        Err(Error::Replay)
    ));
    assert!(matches!(
        f.call(&mut mailbox, 0, &request, NOW).unwrap(),
        MailboxResponse::Published
    ));
    queue.fail(2, None);
    assert!(mailbox.claim_offer(f.id(0), [1; 32], NOW).is_err());
    let (auth, queue) = mailbox.into_stores();
    let mut mailbox =
        EnrollmentMailbox::open(auth, queue, f.scope.clone(), EnrollmentLimits::default()).unwrap();
    assert!(matches!(
        mailbox.claim_offer(f.id(0), [2; 32], NOW),
        Err(Error::Inventory)
    ));
    assert_eq!(
        mailbox
            .claim_offer(f.id(0), [1; 32], NOW)
            .unwrap()
            .to_private_bytes(),
        f.clients[0].join_request().unwrap().to_private_bytes()
    );
    f.call(&mut mailbox, 0, &request, NOW).unwrap();
    assert!(matches!(
        mailbox.claim_offer(f.id(0), [2; 32], NOW),
        Err(Error::Inventory)
    ));
}

#[test]
fn pages_are_recipient_bound_and_acked_items_do_not_return_after_restart() {
    let f = Fixture::simple();
    let mut mailbox = memory(&f);
    f.init(&mut mailbox);
    let mut all: Vec<_> = (1..=3).map(|n| queue_item(f.id(0), n)).collect();
    all.sort_by_key(PrivateEnrollment::id);
    for item in &all {
        mailbox.deliver(item, NOW).unwrap();
    }
    let request = MailboxRequest::Pending {
        member: f.id(0),
        after: None,
        limit: 2,
    };
    let (page, next) = items(f.call(&mut mailbox, 0, &request, NOW).unwrap());
    assert_eq!(page.len(), 2);
    assert_eq!(next, Some(all[1].id()));
    let tail = MailboxRequest::Pending {
        member: f.id(0),
        after: next,
        limit: 2,
    };
    let (last, next) = items(f.call(&mut mailbox, 0, &tail, NOW).unwrap());
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].id(), all[2].id());
    assert!(next.is_none());
    let raw = mailbox
        .dispatch(&f.frame(0, &request, NOW), NOW)
        .unwrap()
        .unwrap();
    assert!(MailboxResponse::from_bytes(&f.pending(1), &raw).is_err());
    let mut malformed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    malformed["items"][0]["id"] = serde_json::json!(hex::encode([1; 32]));
    assert!(
        MailboxResponse::from_bytes(&request, &serde_json::to_vec(&malformed).unwrap()).is_err()
    );
    for (key, value) in [
        ("next", serde_json::json!(hex::encode([2; 32]))),
        ("extra", serde_json::json!(true)),
    ] {
        let mut malformed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        malformed[key] = value;
        assert!(
            MailboxResponse::from_bytes(&request, &serde_json::to_vec(&malformed).unwrap())
                .is_err()
        );
    }
    let ack = MailboxRequest::Acknowledge {
        member: f.id(0),
        id: all[0].id(),
    };
    f.call(&mut mailbox, 0, &ack, NOW).unwrap();
    let (auth, queue) = mailbox.into_stores();
    let mut mailbox =
        EnrollmentMailbox::open(auth, queue, f.scope.clone(), EnrollmentLimits::default()).unwrap();
    f.call(&mut mailbox, 0, &ack, NOW).unwrap();
    mailbox.deliver(&all[0], NOW).unwrap();
    let pending = items(f.call(&mut mailbox, 0, &f.pending(0), NOW).unwrap()).0;
    assert_eq!(pending.len(), 2);
    assert!(!pending.iter().any(|v| v.id() == all[0].id()));
}

#[test]
fn nonce_limits_expiry_boundary_and_clock_survive_reopen_without_early_eviction() {
    for (extra_roots, allowance) in [(0, 2_048), (14, 256)] {
        let mut f = Fixture::simple();
        for seed in 3..3 + extra_roots {
            f.scope.accounts.push(
                AccountIdentity::from_seed(APP, &[seed; 64])
                    .unwrap()
                    .account_id(),
            );
        }
        f.scope.accounts.sort();
        let mut mailbox = memory(&f);
        f.init(&mut mailbox);
        let request = f.pending(0);
        // At timestamp + 300 the proof remains valid, so its nonce must remain too.
        let first = f.frame(0, &request, NOW - 300);
        mailbox.dispatch(&first, NOW).unwrap().unwrap();
        for index in 1..allowance {
            let device = index % 2;
            f.call(&mut mailbox, device, &f.pending(device), NOW)
                .unwrap();
        }
        assert!(matches!(
            mailbox.dispatch(&first, NOW).unwrap(),
            Err(Error::Replay)
        ));
        assert!(matches!(
            f.call(&mut mailbox, 0, &request, NOW),
            Err(Error::Limit)
        ));
        assert!(f.call(&mut mailbox, 2, &f.pending(2), NOW).is_ok());
        // The earliest nonce expires strictly after the inclusive boundary.
        f.call(&mut mailbox, 0, &request, NOW + 1).unwrap();
        assert!(mailbox.dispatch(&first, NOW + 1).unwrap().is_err());
        let (auth, queue) = mailbox.into_stores();
        let mut mailbox =
            EnrollmentMailbox::open(auth, queue, f.scope.clone(), EnrollmentLimits::default())
                .unwrap();
        assert!(mailbox.dispatch(&first, NOW).unwrap().is_err());
        mailbox
            .observe(f.statements[0].clone(), NOW + 601, NOW + 901)
            .unwrap();
        assert!(f.call(&mut mailbox, 0, &request, NOW + 601).is_ok());
        assert!(mailbox.dispatch(&first, NOW).unwrap().is_err());
    }
}

#[test]
fn root_catchup_is_atomic_and_incomplete_history_never_authorizes_a_mailbox() {
    let mut f = Fixture::simple();
    let mut mailbox = memory(&f);
    assert!(mailbox
        .account_pin(f.roots[0].account_id())
        .unwrap()
        .is_none());
    assert!(mailbox.account_pin([7; 32]).is_err());
    f.init(&mut mailbox);
    let mut previous = f.statements[0].clone();
    let mut chain = Vec::new();
    for _ in 0..3 {
        let next = f.roots[0]
            .statement(
                DEPLOYMENT,
                Some(&previous),
                vec![f.devices[1].authorization()],
            )
            .unwrap();
        chain.push(next.clone());
        previous = next;
    }
    mailbox.observe_chain(&chain[..1], NOW, None).unwrap();
    let pin = mailbox
        .account_pin(f.roots[0].account_id())
        .unwrap()
        .unwrap();
    assert_eq!(pin.revision, 2);
    assert_eq!(pin.fresh_until, 0);
    f.statements[0] = chain[0].clone();
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW).is_err());
    let (auth, queue) = mailbox.into_stores();
    let mut mailbox = EnrollmentMailbox::open(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW).is_err());
    assert!(mailbox
        .observe_chain(&chain[2..], NOW, Some(NOW + 300))
        .is_err());
    assert!(mailbox
        .observe_chain(&vec![chain[0].clone(); 129], NOW, None)
        .is_err());
    auth.fail(2, None);
    assert!(mailbox.observe_chain(&chain, NOW, Some(NOW + 300)).is_err());
    drop(mailbox);
    let mut mailbox =
        EnrollmentMailbox::open(auth, queue, f.scope.clone(), EnrollmentLimits::default()).unwrap();
    assert_eq!(
        mailbox
            .account_pin(f.roots[0].account_id())
            .unwrap()
            .unwrap()
            .revision,
        4
    );
    mailbox.observe_chain(&chain, NOW, Some(NOW + 300)).unwrap(); // Exact lost-reply retry.
    f.statements[0] = chain[2].clone();
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW).is_ok());
    assert!(mailbox
        .observe_chain(&chain[..1], NOW, Some(NOW + 300))
        .is_err());
    let fork = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(&chain[1]),
            vec![f.devices[0].authorization()],
        )
        .unwrap();
    assert!(mailbox
        .observe_chain(&[fork], NOW, Some(NOW + 300))
        .is_err());
    assert!(f.call(&mut mailbox, 1, &f.pending(1), NOW).is_ok());
}

#[test]
fn partial_creation_scope_substitution_and_malformed_frames_fail_closed() {
    let f = Fixture::simple();
    for mode in [1, 2] {
        let auth = Shared::default();
        let queue = Shared::default();
        queue.fail(mode, None);
        assert!(EnrollmentMailbox::create(
            auth.clone(),
            queue.clone(),
            f.scope.clone(),
            EnrollmentLimits::default()
        )
        .is_err());
        assert!(EnrollmentMailbox::open(
            auth.clone(),
            queue.clone(),
            f.scope.clone(),
            EnrollmentLimits::default()
        )
        .is_err());
        assert!(EnrollmentMailbox::create(
            auth,
            queue,
            f.scope.clone(),
            EnrollmentLimits::default()
        )
        .is_err());
    }
    let auth = Shared::default();
    let queue = Shared::default();
    auth.fail(2, Some(2)); // Lost final initialization reply: complete state may reopen.
    assert!(EnrollmentMailbox::create(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default()
    )
    .is_err());
    let mut mailbox = EnrollmentMailbox::open(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    f.init(&mut mailbox);
    for field in 0..4 {
        let mut wrong = f.scope.clone();
        match field {
            0 => wrong.group = [1; 32],
            1 => wrong.owner_route = [2; 32],
            2 => wrong.deployment = [3; 32],
            _ => {
                wrong.accounts.remove(0);
            }
        };
        assert!(EnrollmentMailbox::open(
            auth.clone(),
            queue.clone(),
            wrong,
            EnrollmentLimits::default()
        )
        .is_err());
    }
    let frame = f.frame(0, &f.pending(0), NOW);
    assert!(mailbox.dispatch(b"ordinary governance", NOW).is_none());
    assert!(mailbox.dispatch(&frame[..8], NOW).unwrap().is_err());
    let mut appended = frame.to_vec();
    appended.push(0);
    assert!(mailbox.dispatch(&appended, NOW).unwrap().is_err());
    let mut excessive = frame.to_vec();
    excessive[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(mailbox.dispatch(&excessive, NOW).unwrap().is_err());
    assert!(MailboxResponse::from_bytes(&f.pending(0), &vec![0; MAX_FRAME_BYTES + 1]).is_err());
}

struct Gate(Rc<Cell<bool>>);
impl ApprovalPolicy for Gate {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        if self.0.get() {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}
struct Server {
    owner: OwnerGovernance<MemoryStore, Gate>,
    mailbox: EnrollmentMailbox<Shared, Shared>,
}
#[derive(Default)]
struct Trace {
    packets: Vec<Vec<u8>>,
    reply: Option<Vec<u8>>,
    replay: bool,
    tamper: bool,
}
#[derive(Clone)]
struct Relay {
    server: Rc<RefCell<Server>>,
    trace: Rc<RefCell<Trace>>,
}
impl AuthorityTransport for Relay {
    fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut trace = self.trace.borrow_mut();
        if trace.replay {
            return trace.reply.clone().ok_or(Error::State);
        }
        let mut bytes = bytes.to_vec();
        if trace.tamper {
            let i = bytes.len() - 1;
            bytes[i] ^= 1;
        }
        trace.packets.push(bytes.clone());
        let Server { owner, mailbox } = &mut *self.server.borrow_mut();
        let response = owner.handle_with(&bytes, |plain| mailbox.dispatch(plain, NOW))?;
        trace.packets.push(response.clone());
        trace.reply = Some(response.clone());
        Ok(response)
    }
}

#[test]
fn sealed_mailbox_and_governance_complete_real_enrollment_and_messaging_together() {
    let gate = Rc::new(Cell::new(false));
    let mut keys = MemoryKeyStore::default();
    let owner = OwnerGovernance::create(
        MemoryStore::default(),
        &mut keys,
        "test-owner",
        Gate(gate.clone()),
    )
    .unwrap();
    let anchor = owner.public_key().to_vec();
    let contact = owner.contact();
    let config = GroupConfig::new(&anchor, Limits::default()).unwrap();
    let mut f = Fixture::new(config.clone(), contact.route());
    let mut mailbox = memory(&f);
    f.init(&mut mailbox);
    let relay = Relay {
        server: Rc::new(RefCell::new(Server { owner, mailbox })),
        trace: Rc::new(RefCell::new(Trace::default())),
    };
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config()).unwrap();
    let mut transport =
        SealedAuthorityTransport::new(relay.clone(), contact.clone(), &anchor).unwrap();
    let mut drivers: Vec<_> = f
        .clients
        .drain(..)
        .map(|c| {
            Driver::new(
                c,
                delivery.clone(),
                RemoteMembership::new(
                    SealedAuthorityTransport::new(relay.clone(), contact.clone(), &anchor).unwrap(),
                ),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = drivers
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect();
    let cohort_id = [81; 32];
    let started = relay
        .server
        .borrow_mut()
        .mailbox
        .begin_cohort(cohort_id, &ids, 3, NOW)
        .unwrap();
    let plan = started.plan;
    for number in 0..started.total {
        let progress = relay
            .server
            .borrow_mut()
            .mailbox
            .advance_cohort(cohort_id, NOW)
            .unwrap();
        assert_eq!(progress.completed, number);
        let task = progress.current.unwrap();
        let publisher = task.publisher();
        for (i, driver) in drivers.iter().enumerate() {
            let request = MailboxRequest::publish(&driver.join_request().unwrap());
            exchange(&mut transport, &f.proof(i, &request, NOW), &request).unwrap();
        }
        let index = ids.iter().position(|id| *id == publisher).unwrap();
        let request = MailboxRequest::PublicationTasks {
            member: publisher,
            after: None,
            limit: 16,
        };
        let response = exchange(&mut transport, &f.proof(index, &request, NOW), &request).unwrap();
        response.verify_group(f.scope.group).unwrap();
        let MailboxResponse::PublicationTasks { tasks } = response else {
            panic!("tasks expected")
        };
        assert_eq!(tasks, vec![task.clone()]);
        let mut offers = Vec::new();
        let mut after = None;
        loop {
            let request = MailboxRequest::PublicationOffers {
                member: publisher,
                id: task.id(),
                after,
                limit: 2,
            };
            let response =
                exchange(&mut transport, &f.proof(index, &request, NOW), &request).unwrap();
            response.verify_group(f.scope.group).unwrap();
            let MailboxResponse::PublicationOffers {
                task: got,
                offers: page,
                next,
            } = response
            else {
                panic!("offers expected")
            };
            assert_eq!(got, task);
            offers.extend(page);
            after = next;
            if after.is_none() {
                break;
            }
        }
        let (operation, _) = if !gate.get() {
            // Successful account/mailbox authentication does not authorize inventory setup.
            assert!(drivers[index]
                .provision_inventory_once(task.id(), &plan, &offers, task.producer(), 3)
                .is_err());
            gate.set(true);
            drivers[index]
                .resume_inventory_operation(task.id())
                .unwrap()
        } else {
            drivers[index]
                .provision_inventory_once(task.id(), &plan, &offers, task.producer(), 3)
                .unwrap()
        };
        assert!(operation.completed && !operation.upload_pending);
        let request = MailboxRequest::CompletePublication {
            member: publisher,
            id: task.id(),
            deliveries: operation
                .deliveries
                .into_iter()
                .map(|d| Zeroizing::new(PrivateEnrollment::Delivery(d).to_private_bytes()))
                .collect(),
        };
        assert!(
            matches!(exchange(&mut transport,&f.proof(index,&request,NOW),&request).unwrap(),MailboxResponse::PublicationCompleted {id} if id==task.id())
        );
        drivers[index]
            .client_mut()
            .acknowledge_inventory_operation(task.id())
            .unwrap();
        let waiting = relay
            .server
            .borrow_mut()
            .mailbox
            .advance_cohort(cohort_id, NOW)
            .unwrap();
        assert_eq!(waiting.completed, number);
        assert_eq!(waiting.current, Some(task.clone()));
        assert_eq!(waiting.waiting, task.required_offers().unwrap());
        for (i, driver) in drivers.iter_mut().enumerate() {
            let request = MailboxRequest::Pending {
                member: ids[i],
                after: None,
                limit: 16,
            };
            let (pending, _) =
                items(exchange(&mut transport, &f.proof(i, &request, NOW), &request).unwrap());
            for item in pending {
                let PrivateEnrollment::Delivery(ref data) = item else {
                    panic!("delivery expected")
                };
                assert!(driver.accept_enrollment(data).unwrap().accepted);
                let request = MailboxRequest::Acknowledge {
                    member: ids[i],
                    id: item.id(),
                };
                exchange(&mut transport, &f.proof(i, &request, NOW), &request).unwrap();
            }
            driver.poll().unwrap();
        }
    }
    let finished = relay
        .server
        .borrow_mut()
        .mailbox
        .advance_cohort(cohort_id, NOW)
        .unwrap();
    assert_eq!(finished.completed, started.total);
    assert!(finished.current.is_none() && finished.waiting.is_empty());
    drivers[0].change_members(&ids, Policy::None).unwrap();
    for driver in &mut drivers {
        driver.sync().unwrap();
    }
    for sender in 0..drivers.len() {
        let body = format!("mailbox-enrolled real encrypted message from device {sender}");
        drivers[sender]
            .send_once(1, body.as_bytes())
            .unwrap()
            .upload
            .unwrap();
        for (recipient, driver) in drivers.iter_mut().enumerate() {
            if recipient != sender {
                assert!(driver.poll().unwrap().events.iter().any(|e| matches!(e, Event::Message { plaintext, .. } if plaintext.as_slice() == body.as_bytes())));
            }
        }
    }
    let request = MailboxRequest::Pending {
        member: ids[0],
        after: None,
        limit: 16,
    };
    exchange(&mut transport, &f.proof(0, &request, NOW), &request).unwrap();
    relay.trace.borrow_mut().replay = true;
    assert!(exchange(&mut transport, &f.proof(0, &request, NOW), &request).is_err());
    relay.trace.borrow_mut().replay = false;
    relay.trace.borrow_mut().tamper = true;
    assert!(exchange(&mut transport, &f.proof(0, &request, NOW), &request).is_err());
    relay.trace.borrow_mut().tamper = false;
    for packet in &relay.trace.borrow().packets {
        for id in ids.iter().chain(f.scope.accounts.iter()) {
            assert!(!packet.windows(32).any(|w| w == id));
            assert!(!packet.windows(64).any(|w| w == hex::encode(id).as_bytes()));
        }
    }
    // The default governance endpoint never recognizes private mailbox/local commands.
    let private = f.frame(0, &request, NOW);
    let Server { owner, .. } = &mut *relay.server.borrow_mut();
    struct Ordinary<'a>(&'a mut OwnerGovernance<MemoryStore, Gate>);
    impl AuthorityTransport for Ordinary<'_> {
        fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
            self.0.handle(bytes)
        }
    }
    let mut direct = SealedAuthorityTransport::new(Ordinary(owner), contact, &anchor).unwrap();
    assert!(direct.exchange(&private).is_err());
}

#[cfg(feature = "sqlite")]
#[test]
fn encrypted_mailbox_reopens_and_rejects_lost_or_rolled_back_authorization_state() {
    let f = Fixture::simple();
    let dir = tempfile::tempdir().unwrap();
    let auth_path = dir.path().join("authorization.sqlite");
    let queue_path = dir.path().join("enrollment.sqlite");
    let auth_witness = MemoryWitness::default();
    let queue_witness = MemoryWitness::default();
    let auth = || SqliteStore::open(&auth_path, auth_witness.clone(), [11; 32]).unwrap();
    let queue = || SqliteStore::open(&queue_path, queue_witness.clone(), [12; 32]).unwrap();
    let mut mailbox = EnrollmentMailbox::create(
        auth(),
        queue(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    f.init(&mut mailbox);
    let request = MailboxRequest::publish(&f.clients[0].join_request().unwrap());
    let frame = f.frame(0, &request, NOW);
    mailbox.dispatch(&frame, NOW).unwrap().unwrap();
    let leased = mailbox
        .claim_offer(f.id(0), [1; 32], NOW)
        .unwrap()
        .to_private_bytes();
    mailbox.deliver(&queue_item(f.id(0), 4), NOW).unwrap();
    drop(mailbox);
    let earlier = std::fs::read(&auth_path).unwrap();
    for path in [&auth_path, &queue_path] {
        let ciphertext = std::fs::read(path).unwrap();
        assert!(!ciphertext.windows(32).any(|b| b == f.id(0)));
        assert!(!ciphertext
            .windows(64)
            .any(|b| b == hex::encode(f.roots[0].account_id()).as_bytes()));
    }
    let mut mailbox = EnrollmentMailbox::open(
        auth(),
        queue(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        mailbox.dispatch(&frame, NOW).unwrap(),
        Err(Error::Replay)
    ));
    assert_eq!(
        mailbox
            .claim_offer(f.id(0), [1; 32], NOW)
            .unwrap()
            .to_private_bytes(),
        leased
    );
    assert_eq!(
        items(f.call(&mut mailbox, 0, &f.pending(0), NOW).unwrap())
            .0
            .len(),
        1
    );
    drop(mailbox);
    std::fs::write(&auth_path, earlier).unwrap();
    assert!(SqliteStore::open(&auth_path, auth_witness.clone(), [11; 32]).is_err());
    std::fs::remove_file(&auth_path).unwrap();
    assert!(SqliteStore::open(&auth_path, auth_witness, [11; 32]).is_err());
}

#[test]
fn managed_channel_reuses_its_witnessed_job_after_interrupted_allocation() {
    let f = Fixture::simple();
    let mut scope = f.scope.clone();
    let founder = f.root(0).account_id();
    scope.accounts = vec![founder];
    let auth = Shared::default();
    let queue = Shared::default();
    let open = || {
        EnrollmentMailbox::open_managed(
            auth.clone(),
            queue.clone(),
            scope.clone(),
            EnrollmentLimits::default(),
        )
        .unwrap()
    };
    let mut mailbox = EnrollmentMailbox::create_managed(
        auth.clone(),
        queue.clone(),
        scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    mailbox
        .replace_accounts(1, f.scope.accounts.clone(), NOW)
        .unwrap();
    f.init(&mut mailbox);
    for i in [0, 2] {
        let offer = f.clients[i].join_request().unwrap();
        let binding = f.devices[i]
            .bind_group(f.root(i), f.scope.group, f.id(i), &offer.to_private_bytes())
            .unwrap();
        mailbox.share_member_record(&binding, &offer, NOW).unwrap();
    }
    assert!(mailbox
        .advance_managed_channel(f.id(2), None, 2, NOW)
        .is_err());
    assert!(mailbox
        .advance_managed_channel(f.id(0), Some([0; 32]), 2, NOW)
        .is_err());
    assert!(mailbox
        .advance_managed_channel(f.id(0), None, 2, NOW + 300)
        .is_err());
    auth.fail(1, None);
    assert!(mailbox
        .advance_managed_channel(f.id(0), None, 2, NOW)
        .is_err());
    auth.fail(2, None);
    assert!(mailbox
        .advance_managed_channel(f.id(0), None, 2, NOW)
        .is_err());
    drop(mailbox);
    let mut mailbox = open();
    let plan = mailbox
        .advance_managed_channel(f.id(0), None, 2, NOW)
        .unwrap();
    assert_eq!(plan.plan.members().len(), 2);
    let job = plan.current.unwrap().id();
    drop(mailbox);
    let mut mailbox = open();
    let resumed = mailbox
        .advance_managed_channel(f.id(0), None, 2, NOW)
        .unwrap();
    assert_eq!(resumed.id, plan.id);
    assert_eq!(resumed.current.unwrap().id(), job);
    assert!(mailbox
        .managed_channel_progress(f.id(2), plan.id, NOW)
        .is_err());
    mailbox.replace_accounts(2, vec![founder], NOW).unwrap();
    assert!(mailbox
        .managed_channel_progress(f.id(0), plan.id, NOW)
        .is_err());
    let replacement = mailbox
        .advance_managed_channel(f.id(0), None, 2, NOW)
        .unwrap();
    assert_ne!(replacement.id, plan.id);
    assert_eq!(replacement.plan.members(), [f.id(0)]);
    assert!(mailbox.cohort_status(plan.id).unwrap().unwrap().cancelled);
}

#[test]
fn owner_managed_accounts_require_local_consent_and_fresh_endpoints_after_removal() {
    let authority = TrustedAuthority::new();
    let config = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut f = Fixture::new(config.clone(), [29; 32]);
    let owner = f.statements[0].account_id();
    let guest = f.statements[1].account_id();
    let mut scope = f.scope.clone();
    scope.accounts = vec![owner];
    let auth = Shared::default();
    let queue = Shared::default();
    let mut mailbox = EnrollmentMailbox::create_managed(
        auth.clone(),
        queue.clone(),
        scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    let all = f.scope.accounts.clone();
    assert_eq!(mailbox.managed_accounts().unwrap().accounts, [owner]);
    assert!(mailbox
        .observe(f.statements[1].clone(), NOW, NOW + 300)
        .is_err());
    assert!(mailbox.replace_accounts(1, vec![guest], NOW).is_err());
    assert!(mailbox
        .replace_accounts(1, vec![owner, owner], NOW)
        .is_err());
    assert!(EnrollmentMailbox::open(
        auth.clone(),
        queue.clone(),
        scope.clone(),
        EnrollmentLimits::default()
    )
    .is_err());
    let fixed = memory(&f);
    assert!(fixed.managed_accounts().is_err());
    assert!(fixed.managed_roster(NOW).is_err());
    auth.fail(2, None);
    assert!(mailbox.replace_accounts(1, all.clone(), NOW).is_err());
    assert_eq!(
        mailbox
            .replace_accounts(1, all.clone(), NOW)
            .unwrap()
            .revision,
        2
    );
    f.init(&mut mailbox);
    assert_eq!(mailbox.managed_roster(NOW).unwrap(), (2, vec![]));
    for i in [0, 2] {
        let offer = f.clients[i].join_request().unwrap();
        let binding = f.devices[i]
            .bind_group(f.root(i), f.scope.group, f.id(i), &offer.to_private_bytes())
            .unwrap();
        mailbox.share_member_record(&binding, &offer, NOW).unwrap();
    }
    let (revision, devices) = mailbox.managed_roster(NOW).unwrap();
    assert_eq!(revision, 2);
    assert_eq!(devices.len(), 2);
    assert!(devices[0].member < devices[1].member);
    assert!(devices.iter().any(|d| d.member == f.id(2)
        && d.account == guest
        && d.device == f.devices[2].authorization().id()));
    assert!(mailbox.managed_roster(NOW + 300).is_err());
    let confirm = MailboxRequest::ConfirmRoster {
        member: f.id(0),
        members: devices.iter().map(|d| d.member).collect(),
    };
    assert!(matches!(
        f.call(&mut mailbox, 0, &confirm, NOW),
        Ok(MailboxResponse::RosterConfirmed(true))
    ));
    // A non-empty subset containing the caller is confirmed so established
    // devices can keep posting while a newly admitted device awaits keys.
    assert!(matches!(
        f.call(
            &mut mailbox,
            0,
            &MailboxRequest::ConfirmRoster {
                member: f.id(0),
                members: vec![f.id(0)]
            },
            NOW
        ),
        Ok(MailboxResponse::RosterConfirmed(true))
    ));
    let mut with_unknown = vec![f.id(0), [99; 32]];
    with_unknown.sort();
    assert!(matches!(
        f.call(
            &mut mailbox,
            0,
            &MailboxRequest::ConfirmRoster {
                member: f.id(0),
                members: with_unknown
            },
            NOW
        ),
        Ok(MailboxResponse::RosterConfirmed(false))
    ));
    assert!(MailboxRequest::ConfirmRoster {
        member: f.id(0),
        members: vec![f.id(0), f.id(0)]
    }
    .to_bytes()
    .is_err());
    assert!(f.call(&mut mailbox, 2, &f.pending(2), NOW).is_ok());
    let id = [81; 32];
    mailbox
        .begin_cohort(id, &[f.id(0), f.id(2)], 2, NOW)
        .unwrap();
    mailbox.advance_cohort(id, NOW).unwrap();
    let old = f.clients[2].join_request().unwrap();
    let old_binding = f.devices[2]
        .bind_group(
            &f.statements[1],
            f.scope.group,
            old.device_id(),
            &old.to_private_bytes(),
        )
        .unwrap();
    auth.fail(2, None);
    assert!(mailbox.replace_accounts(2, vec![owner], NOW).is_err());
    drop(mailbox);
    let mut mailbox =
        EnrollmentMailbox::open_managed(auth, queue, scope, EnrollmentLimits::default()).unwrap();
    assert_eq!(
        mailbox
            .replace_accounts(2, vec![owner], NOW)
            .unwrap()
            .revision,
        3
    );
    assert!(mailbox.cohort_status(id).unwrap().unwrap().cancelled);
    let (revision, devices) = mailbox.managed_roster(NOW).unwrap();
    assert_eq!(revision, 3);
    assert_eq!(
        devices.iter().map(|d| d.member).collect::<Vec<_>>(),
        [f.id(0)]
    );
    assert!(mailbox.account_pin(guest).is_err());
    assert!(matches!(
        f.call(&mut mailbox, 0, &confirm, NOW),
        Ok(MailboxResponse::RosterConfirmed(false))
    ));
    assert!(f.call(&mut mailbox, 2, &f.pending(2), NOW).is_err());
    assert!(mailbox.replace_accounts(1, all.clone(), NOW).is_err());
    assert_eq!(mailbox.replace_accounts(3, all, NOW).unwrap().revision, 4);
    assert_eq!(mailbox.account_pin(guest).unwrap().unwrap().fresh_until, 0);
    assert!(mailbox.admit(&old_binding, &old, NOW).is_err());
    mailbox
        .observe(f.statements[1].clone(), NOW, NOW + 300)
        .unwrap();
    assert!(mailbox.admit(&old_binding, &old, NOW).is_err());
    assert!(mailbox.claim_offer(old.device_id(), [73; 32], NOW).is_err());
    // A new endpoint in the same group can bind to the same account device.
    f.clients[2] = Client::create(MemoryStore::default(), config).unwrap();
    f.admit(&mut mailbox, 2);
    assert!(f.call(&mut mailbox, 2, &f.pending(2), NOW).is_ok());
    let revoked = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(f.root(0)),
            vec![f.devices[1].authorization()],
        )
        .unwrap();
    mailbox.observe(revoked, NOW, NOW + 300).unwrap();
    assert!(mailbox.managed_roster(NOW).unwrap().1.is_empty());
}

#[test]
fn owner_can_pause_an_unreachable_device_and_readmit_it() {
    let authority = TrustedAuthority::new();
    let config = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut f = Fixture::new(config.clone(), [31; 32]);
    let owner = f.statements[0].account_id();
    let guest = f.statements[1].account_id();
    let mut scope = f.scope.clone();
    scope.accounts = vec![owner];
    let auth = Shared::default();
    let queue = Shared::default();
    let mut mailbox = EnrollmentMailbox::create_managed(
        auth.clone(),
        queue.clone(),
        scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    mailbox
        .replace_accounts(1, f.scope.accounts.clone(), NOW)
        .unwrap();
    f.init(&mut mailbox);
    for i in [0, 2] {
        let offer = f.clients[i].join_request().unwrap();
        let binding = f.devices[i]
            .bind_group(f.root(i), f.scope.group, f.id(i), &offer.to_private_bytes())
            .unwrap();
        mailbox.share_member_record(&binding, &offer, NOW).unwrap();
    }
    let both = mailbox.advance_managed_channel(f.id(0), None, 2, NOW).unwrap();
    assert_eq!(both.plan.members().len(), 2);
    assert!(mailbox.paused_members().unwrap().is_empty());

    // Only an admitted device other than the owner's author can be paused.
    assert!(mailbox.pause_member(f.id(0), f.id(0), NOW).is_err());
    assert!(mailbox.pause_member(f.id(2), f.id(2), NOW).is_err());
    assert!(mailbox.pause_member(f.id(0), [77; 32], NOW).is_err());
    assert!(mailbox.readmit_member(f.id(2), NOW).is_err());
    // A failure before the commit changes nothing.
    auth.fail(1, None);
    assert!(mailbox.pause_member(f.id(0), f.id(2), NOW).is_err());
    assert!(mailbox.paused_members().unwrap().is_empty());
    assert!(!mailbox.cohort_status(both.id).unwrap().unwrap().cancelled);
    // A lost reply leaves the pause and the cancellation committed together.
    auth.fail(2, None);
    assert!(mailbox.pause_member(f.id(0), f.id(2), NOW).is_err());
    assert_eq!(mailbox.paused_members().unwrap().len(), 1);
    assert!(mailbox.cohort_status(both.id).unwrap().unwrap().cancelled);

    let paused = mailbox.pause_member(f.id(0), f.id(2), NOW).unwrap();
    assert_eq!(paused.len(), 1);
    assert_eq!(paused[0].member, f.id(2));
    assert_eq!(paused[0].account, guest);
    // Pausing again changes nothing.
    assert_eq!(mailbox.pause_member(f.id(0), f.id(2), NOW).unwrap().len(), 1);
    assert!(mailbox.cohort_status(both.id).unwrap().unwrap().cancelled);
    let (_, roster) = mailbox.managed_roster(NOW).unwrap();
    assert_eq!(roster.iter().map(|d| d.member).collect::<Vec<_>>(), [f.id(0)]);
    assert!(matches!(
        f.call(
            &mut mailbox,
            0,
            &MailboxRequest::ConfirmRoster { member: f.id(0), members: vec![f.id(0)] },
            NOW
        ),
        Ok(MailboxResponse::RosterConfirmed(true))
    ));
    // A roster that still includes the paused device is rejected for both caller and paused member.
    let mut with_paused = vec![f.id(0), f.id(2)];
    with_paused.sort();
    assert!(matches!(
        f.call(
            &mut mailbox,
            0,
            &MailboxRequest::ConfirmRoster { member: f.id(0), members: with_paused.clone() },
            NOW
        ),
        Ok(MailboxResponse::RosterConfirmed(false))
    ));
    assert!(matches!(
        f.call(
            &mut mailbox,
            2,
            &MailboxRequest::ConfirmRoster { member: f.id(2), members: with_paused },
            NOW
        ),
        Ok(MailboxResponse::RosterConfirmed(false))
    ));
    // The paused device keeps its record and private mailbox: it can collect the
    // retirement of the cancelled work, as every returning device does first.
    assert!(f
        .call(
            &mut mailbox,
            2,
            &MailboxRequest::Retirements { member: f.id(2), after: None, limit: 4 },
            NOW
        )
        .is_ok());
    let alone = mailbox.advance_managed_channel(f.id(0), None, 2, NOW).unwrap();
    assert_ne!(alone.id, both.id);
    assert_eq!(alone.plan.members(), [f.id(0)]);

    // The pause is durable.
    drop(mailbox);
    let mut mailbox = EnrollmentMailbox::open_managed(
        auth.clone(),
        queue.clone(),
        scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert_eq!(mailbox.paused_members().unwrap().len(), 1);

    // Readmission retires the old endpoint: it leaves the roster and loses its mailbox,
    // and the same account device enrolls a fresh endpoint through ordinary admission.
    let old = f.id(2);
    assert!(mailbox.readmit_member(old, NOW).unwrap().is_empty());
    assert!(mailbox.readmit_member(old, NOW).is_err());
    let (_, roster) = mailbox.managed_roster(NOW).unwrap();
    assert_eq!(roster.iter().map(|d| d.member).collect::<Vec<_>>(), [f.id(0)]);
    assert!(f
        .call(
            &mut mailbox,
            2,
            &MailboxRequest::Retirements { member: old, after: None, limit: 4 },
            NOW
        )
        .is_err());
    f.clients[2] = Client::create(MemoryStore::default(), config).unwrap();
    assert_ne!(f.id(2), old);
    let offer = f.clients[2].join_request().unwrap();
    let binding = f.devices[2]
        .bind_group(f.root(2), f.scope.group, f.id(2), &offer.to_private_bytes())
        .unwrap();
    mailbox.admit(&binding, &offer, NOW).unwrap();
    mailbox.share_member_record(&binding, &offer, NOW).unwrap();
    let (_, roster) = mailbox.managed_roster(NOW).unwrap();
    assert_eq!(roster.len(), 2);
    assert!(roster.iter().any(|d| d.member == f.id(2) && d.account == guest));
    let again = mailbox.advance_managed_channel(f.id(0), None, 2, NOW).unwrap();
    assert_eq!(again.plan.members().len(), 2);

    // Removing the account clears a pause; nothing paused survives removal.
    mailbox.pause_member(f.id(0), f.id(2), NOW).unwrap();
    mailbox.replace_accounts(2, vec![owner], NOW).unwrap();
    assert!(mailbox.paused_members().unwrap().is_empty());
    drop(mailbox);
    let mailbox =
        EnrollmentMailbox::open_managed(auth, queue, scope, EnrollmentLimits::default()).unwrap();
    assert!(mailbox.paused_members().unwrap().is_empty());
}
