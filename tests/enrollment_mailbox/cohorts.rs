use super::*;
use std::collections::BTreeSet;

const COHORT: Id = [81; 32];
fn members(f: &Fixture) -> Vec<Id> {
    (0..3).map(|i| f.id(i)).collect()
}
fn state(auth: &Shared) -> serde_json::Value {
    serde_json::from_slice(&auth.load().unwrap().unwrap().bytes).unwrap()
}
fn open(f: &Fixture, a: &Shared, q: &Shared) -> EnrollmentMailbox<Shared, Shared> {
    EnrollmentMailbox::open(
        a.clone(),
        q.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap()
}
fn setup() -> (Fixture, EnrollmentMailbox<Shared, Shared>, Shared, Shared) {
    let f = Fixture::simple();
    let mut m = memory(&f);
    f.init(&mut m);
    let (a, q) = m.into_stores();
    let m = open(&f, &a, &q);
    (f, m, a, q)
}
fn outputs(task: &PublicationTask) -> Vec<PrivateEnrollment> {
    task.required_offers()
        .unwrap()
        .into_iter()
        .map(|recipient| {
            PrivateEnrollment::Delivery(EnrollmentDelivery {
                recipient,
                request: Fetch {
                    selector: task.id(),
                    authorization: [97; 32],
                    kind: FetchKind::Object,
                },
            })
        })
        .collect()
}
fn complete(
    f: &Fixture,
    m: &mut EnrollmentMailbox<Shared, Shared>,
    task: &PublicationTask,
) -> Result<MailboxResponse> {
    let publisher = (0..3).find(|i| f.id(*i) == task.publisher()).unwrap();
    f.call(
        m,
        publisher,
        &MailboxRequest::CompletePublication {
            member: task.publisher(),
            id: task.id(),
            deliveries: outputs(task)
                .iter()
                .map(|d| Zeroizing::new(d.to_private_bytes()))
                .collect(),
        },
        NOW,
    )
}
fn ack(f: &Fixture, m: &mut EnrollmentMailbox<Shared, Shared>, item: &PrivateEnrollment) {
    let member = (0..3).find(|i| f.id(*i) == item.recipient()).unwrap();
    f.call(
        m,
        member,
        &MailboxRequest::Acknowledge {
            member: item.recipient(),
            id: item.id(),
        },
        NOW,
    )
    .unwrap();
}
fn ack_all(f: &Fixture, m: &mut EnrollmentMailbox<Shared, Shared>, task: &PublicationTask) {
    for item in outputs(task) {
        ack(f, m, &item)
    }
}

#[test]
fn begin_commits_the_whole_recipe_once_before_any_work_and_rejects_replacement() {
    for mode in [1, 2] {
        let (f, mut m, a, q) = setup();
        let selection = members(&f);
        let before = state(&a);
        a.fail(mode, None);
        assert!(m.begin_cohort(COHORT, &selection, 3, NOW).is_err());
        let uncertain = state(&a);
        drop(m);
        let mut m = open(&f, &a, &q);
        if mode == 1 {
            assert_eq!(uncertain, before)
        } else {
            assert_eq!(uncertain["cohorts"].as_array().unwrap().len(), 1)
        }
        let progress = m.begin_cohort(COHORT, &selection, 3, NOW).unwrap();
        let saved = state(&a);
        if mode == 2 {
            assert_eq!(saved, uncertain)
        }
        assert_eq!(progress.completed, 0);
        assert!(progress.current.is_none());
        assert!(progress.waiting.is_empty());
        assert!(m.publication_tasks(None, None, 16).unwrap().is_empty());
        assert_eq!(
            saved["cohorts"][0]["operations"].as_array().unwrap().len(),
            progress.total
        );
        assert_eq!(format!("{progress:?}"), "CohortProgress([redacted])");
        let mut reversed = selection.clone();
        reversed.reverse();
        assert_eq!(
            m.begin_cohort(COHORT, &reversed, 3, NOW)
                .unwrap()
                .plan
                .to_private_bytes(),
            progress.plan.to_private_bytes()
        );
        assert!(m.begin_cohort(COHORT, &selection, 4, NOW).is_err());
        assert!(m.begin_cohort(COHORT, &selection[..2], 3, NOW).is_err());
        assert!(m.begin_cohort([82; 32], &selection, 3, NOW).is_err());
        let future: Id =
            serde_json::from_value(saved["cohorts"][0]["operations"][1].clone()).unwrap();
        let task = PublicationTask::new(
            future,
            f.scope.group,
            &progress.plan,
            progress.plan.publishers()[0],
            selection[0],
            3,
        )
        .unwrap();
        assert!(m.schedule_publication(task, NOW).is_err());
        assert!(m.claim_offer(selection[0], [99; 32], NOW).is_err());
        assert_eq!(state(&a), saved);
        assert_eq!(m.pending_cohorts(None, 1).unwrap()[0].id, COHORT);
        assert!(m.pending_cohorts(Some(COHORT), 1).unwrap().is_empty());
        assert!(m.pending_cohorts(None, 0).is_err());
        assert!(m.pending_cohorts(None, 17).is_err());
        assert!(MailboxRequest::from_bytes(br#"{"kind":"begin_cohort"}"#).is_err());
    }
}

#[test]
fn every_advance_commit_and_exact_recipient_acknowledgment_survives_restart() {
    for mode in [1, 2] {
        let (f, mut m, a, q) = setup();
        let initial = m.begin_cohort(COHORT, &members(&f), 3, NOW).unwrap();
        let original = state(&a)["cohorts"][0].clone();
        let mut slots = BTreeSet::new();
        for index in 0..=initial.total {
            a.fail(mode, None);
            assert!(m.advance_cohort(COHORT, NOW).is_err());
            drop(m);
            m = open(&f, &a, &q);
            let progress = m.advance_cohort(COHORT, NOW).unwrap();
            assert_eq!(progress.completed, index);
            assert_eq!(state(&a)["cohorts"][0]["plan"], original["plan"]);
            assert_eq!(
                state(&a)["cohorts"][0]["operations"],
                original["operations"]
            );
            if index == initial.total {
                assert!(progress.current.is_none());
                break;
            }
            let task = progress.current.unwrap();
            assert!(slots.insert((task.producer(), task.publisher())));
            assert_eq!(
                task.id(),
                serde_json::from_value::<Id>(original["operations"][index].clone()).unwrap()
            );
            assert_eq!(
                task.plan().unwrap().to_private_bytes(),
                initial.plan.to_private_bytes()
            );
            let unchanged = a.load().unwrap().unwrap().revision;
            assert_eq!(
                m.advance_cohort(COHORT, NOW).unwrap().current,
                Some(task.clone())
            );
            assert_eq!(a.load().unwrap().unwrap().revision, unchanged);
            complete(&f, &mut m, &task).unwrap();
            let mut waiting = task.required_offers().unwrap();
            let unrelated = queue_item(f.id(0), 53);
            m.deliver(&unrelated, NOW).unwrap();
            ack(&f, &mut m, &unrelated);
            for item in outputs(&task) {
                let progress = m.advance_cohort(COHORT, NOW).unwrap();
                assert_eq!(progress.completed, index);
                assert_eq!(progress.current, Some(task.clone()));
                assert_eq!(progress.waiting, waiting);
                ack(&f, &mut m, &item);
                waiting.retain(|id| *id != item.recipient());
                drop(m);
                m = open(&f, &a, &q);
                assert_eq!(m.cohort_status(COHORT).unwrap().unwrap().waiting, waiting);
            }
        }
        assert_eq!(slots.len(), initial.total);
        for producer in initial.plan.members() {
            for publisher in initial.plan.publishers() {
                assert!(slots.contains(&(*producer, publisher)))
            }
        }
        assert!(m.pending_cohorts(None, 16).unwrap().is_empty());
        assert_eq!(
            m.begin_cohort(COHORT, &members(&f), 3, NOW)
                .unwrap()
                .completed,
            initial.total
        );
    }
}

#[test]
fn owner_resumes_captured_forwarding_without_the_publisher_and_never_revives_acked_prefixes() {
    for queue_fault in [true, false] {
        for mode in [1, 2] {
            let (f, mut m, a, q) = setup();
            m.begin_cohort(COHORT, &members(&f), 3, NOW).unwrap();
            let task = m.advance_cohort(COHORT, NOW).unwrap().current.unwrap();
            if queue_fault {
                q.fail(mode, None)
            } else {
                a.fail(mode, Some(a.load().unwrap().unwrap().revision + 3))
            }
            assert!(complete(&f, &mut m, &task).is_err());
            for i in 0..3 {
                for item in items(f.call(&mut m, i, &f.pending(i), NOW).unwrap()).0 {
                    ack(&f, &mut m, &item)
                }
            }
            drop(m);
            m = open(&f, &a, &q);
            let progress = m.advance_cohort(COHORT, NOW).unwrap();
            // No publisher request is retried. The owner retained the authenticated
            // output set and resumes only those exact private bytes.
            assert!(m.publication_status(task.id()).unwrap().unwrap().1);
            if progress.completed == 0 {
                assert_eq!(progress.current, Some(task.clone()));
                for i in 0..3 {
                    let pending = items(f.call(&mut m, i, &f.pending(i), NOW).unwrap()).0;
                    assert_eq!(
                        pending.len(),
                        usize::from(progress.waiting.contains(&f.id(i)))
                    );
                    for item in pending {
                        ack(&f, &mut m, &item)
                    }
                }
                assert_eq!(m.advance_cohort(COHORT, NOW).unwrap().completed, 1);
            } else {
                assert_eq!(progress.completed, 1)
            }
        }
    }
}

#[test]
fn unknown_queue_records_are_not_acks_and_capacity_checks_count_retained_leases_and_tombstones() {
    let f = Fixture::simple();
    let store = Shared::default();
    let mut queue = StoredEnrollment::create(
        store.clone(),
        f.scope.group,
        EnrollmentLimits {
            offers: 3,
            records: 2,
            bytes: 1024 * 1024,
        },
    )
    .unwrap();
    let holders = vec![(f.id(0), 2), (f.id(1), 1)];
    queue.check_capacity(&holders, 2).unwrap();
    let first = f.clients[0].join_request().unwrap();
    queue.publish_offer(&first).unwrap();
    queue.check_capacity(&holders, 2).unwrap(); // An unleased offer reduces future additions.
    queue.claim_offer(f.id(0), [1; 32]).unwrap();
    let before = store.load().unwrap().unwrap().revision;
    assert!(queue.check_capacity(&holders, 2).is_err());
    assert!(queue.check_capacity(&[(f.id(0), usize::MAX)], 2).is_err());
    assert!(queue
        .check_capacity(&[(f.id(0), 1), (f.id(0), 1)], 1)
        .is_err());
    assert!(queue.pending_acknowledgments(&[[91; 32]]).is_err());
    assert_eq!(store.load().unwrap().unwrap().revision, before);
    let item = queue_item(f.id(0), 8);
    let PrivateEnrollment::Delivery(delivery) = &item else {
        unreachable!()
    };
    queue.deliver(delivery).unwrap();
    assert_eq!(
        queue.pending_acknowledgments(&[item.id()]).unwrap(),
        vec![item.id()]
    );
    assert!(queue
        .pending_acknowledgments(&[item.id(), item.id()])
        .is_err());
    queue.acknowledge(f.id(0), item.id()).unwrap();
    assert!(queue
        .pending_acknowledgments(&[item.id()])
        .unwrap()
        .is_empty());
    assert!(queue.check_capacity(&[(f.id(0), 1)], 2).is_err()); // Ack never frees a deduplication slot.
    let mut m = EnrollmentMailbox::create(
        Shared::default(),
        Shared::default(),
        f.scope.clone(),
        EnrollmentLimits {
            offers: 3,
            records: 2,
            bytes: 1024 * 1024,
        },
    )
    .unwrap();
    f.init(&mut m);
    assert!(m.begin_cohort(COHORT, &members(&f), 3, NOW).is_err());
    assert!(m.pending_cohorts(None, 16).unwrap().is_empty());
}

#[test]
fn revocation_blocks_new_cohort_work_without_erasing_the_original_recovery_plan() {
    let (mut f, mut m, a, _) = setup();
    m.begin_cohort(COHORT, &members(&f), 3, NOW).unwrap();
    let task = m.advance_cohort(COHORT, NOW).unwrap().current.unwrap();
    complete(&f, &mut m, &task).unwrap();
    ack_all(&f, &mut m, &task);
    f.statements[0] = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(&f.statements[0]),
            vec![f.devices[1].authorization()],
        )
        .unwrap();
    m.observe(f.statements[0].clone(), NOW, NOW + 300).unwrap();
    let before = state(&a);
    assert!(m.advance_cohort(COHORT, NOW).is_err());
    assert!(m.begin_cohort(COHORT, &members(&f), 3, NOW).is_err());
    assert_eq!(m.pending_cohorts(None, 16).unwrap()[0].current, Some(task));
    assert_eq!(state(&a), before);
}

#[test]
fn old_journals_gain_no_cohorts_and_invalid_reserved_jobs_cannot_skip_steps() {
    let (f, mut m, mut a, q) = setup();
    let mut old = state(&a);
    old["version"] = 2.into();
    old.as_object_mut().unwrap().remove("cohorts");
    publications::replace_state(&mut a, &old);
    drop(m);
    m = open(&f, &a, &q);
    assert!(m.pending_cohorts(None, 16).unwrap().is_empty());
    m.begin_cohort(COHORT, &members(&f), 3, NOW).unwrap();
    let task = m.advance_cohort(COHORT, NOW).unwrap().current.unwrap();
    let valid = state(&a);
    assert_eq!(valid["version"], 4);
    drop(m);
    for variant in 0..8 {
        let mut bad = valid.clone();
        let future = bad["cohorts"][0]["operations"][1].clone();
        match variant {
            0 => bad["version"] = 2.into(),
            1 => bad["cohorts"][0]["completed"] = 1.into(),
            2 => bad["cohorts"][0]["operations"][0] = future,
            3 => bad["cohorts"][0]["operations"][1] = bad["cohorts"][0]["operations"][0].clone(),
            4 => bad["cohorts"][0]["id"] = hex::encode(task.id()).into(),
            5 => {
                bad["cohorts"][0]["operations"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            6 => bad["cohorts"][0]["tickets"] = 4.into(),
            _ => {
                let duplicate = bad["cohorts"][0].clone();
                bad["cohorts"].as_array_mut().unwrap().push(duplicate);
            }
        }
        publications::replace_state(&mut a, &bad);
        assert!(EnrollmentMailbox::open(
            a.clone(),
            q.clone(),
            f.scope.clone(),
            EnrollmentLimits::default()
        )
        .is_err());
    }
    publications::replace_state(&mut a, &valid);
    let mut m = open(&f, &a, &q);
    assert_eq!(m.advance_cohort(COHORT, NOW).unwrap().current, Some(task));
}

fn retirements(
    f: &Fixture,
    m: &mut EnrollmentMailbox<Shared, Shared>,
    i: usize,
) -> Vec<EnrollmentRetirement> {
    match f
        .call(
            m,
            i,
            &MailboxRequest::Retirements {
                member: f.id(i),
                after: None,
                limit: 16,
            },
            NOW,
        )
        .unwrap()
    {
        MailboxResponse::Retirements { retirements, next } => {
            assert!(next.is_none());
            retirements
        }
        _ => panic!("retirements expected"),
    }
}
fn retire(
    f: &Fixture,
    m: &mut EnrollmentMailbox<Shared, Shared>,
    i: usize,
    id: Id,
) -> Result<MailboxResponse> {
    f.call(
        m,
        i,
        &MailboxRequest::AcknowledgeRetirement {
            member: f.id(i),
            id,
        },
        NOW,
    )
}

#[test]
fn cancellation_survives_every_owner_boundary_without_false_delivery_acknowledgments() {
    for phase in 0..4 {
        for boundary in 0..3 {
            if phase < 2 && boundary == 1 {
                continue;
            }
            if phase == 0 && boundary == 2 {
                continue;
            }
            for mode in [1, 2] {
                let (f, mut m, a, q) = setup();
                let selection = members(&f);
                for i in 0..3 {
                    f.call(
                        &mut m,
                        i,
                        &MailboxRequest::publish(&f.clients[i].join_request().unwrap()),
                        NOW,
                    )
                    .unwrap();
                }
                let initial = m.begin_cohort(COHORT, &selection, 3, NOW).unwrap();
                let task = if phase == 0 {
                    None
                } else {
                    m.advance_cohort(COHORT, NOW).unwrap().current
                };
                let mut leased = Vec::new();
                if let Some(task) = &task {
                    let publisher = (0..3).find(|i| f.id(*i) == task.publisher()).unwrap();
                    let response = f
                        .call(
                            &mut m,
                            publisher,
                            &MailboxRequest::PublicationOffers {
                                member: task.publisher(),
                                id: task.id(),
                                after: None,
                                limit: 1,
                            },
                            NOW,
                        )
                        .unwrap();
                    let MailboxResponse::PublicationOffers { offers, .. } = response else {
                        panic!()
                    };
                    leased = offers;
                    if phase == 2 {
                        q.fail(2, None);
                        assert!(complete(&f, &mut m, task).is_err());
                    }
                    if phase == 3 {
                        complete(&f, &mut m, task).unwrap();
                    }
                }
                match boundary {
                    0 => a.fail(mode, None),
                    1 => q.fail(mode, None),
                    _ => a.fail(mode, Some(a.load().unwrap().unwrap().revision + 2)),
                }
                assert!(m.cancel_cohort(COHORT, NOW).is_err());
                drop(m);
                m = open(&f, &a, &q);
                let cancelled = m.cancel_cohort(COHORT, NOW).unwrap();
                assert!(cancelled.cancelled);
                assert_eq!(cancelled.completed, 0);
                assert_eq!(cancelled.total, initial.total);
                assert!(cancelled.waiting.is_empty());
                assert!(m.pending_cohorts(None, 16).unwrap().is_empty());
                assert!(m.publication_tasks(None, None, 16).unwrap().is_empty());
                assert!(m.advance_cohort(COHORT, NOW).is_err());
                let before = state(&a);
                m.cancel_cohort(COHORT, NOW).unwrap();
                assert_eq!(state(&a), before);
                if let Some(task) = &task {
                    assert!(complete(&f, &mut m, task).is_err());
                    assert!(m.schedule_publication(task.clone(), NOW).is_err());
                    if phase >= 2 {
                        for item in outputs(task) {
                            assert!(m.deliver(&item, NOW).is_err());
                        }
                    }
                    let alias = PublicationTask::new(
                        [89; 32],
                        f.scope.group,
                        &initial.plan,
                        task.publisher(),
                        task.producer(),
                        3,
                    )
                    .unwrap();
                    assert!(m.schedule_publication(alias, NOW).is_err());
                }
                // Replacement planning does not wait for any excluded device's ack.
                let replacement = m.begin_cohort([82; 32], &selection[..1], 3, NOW).unwrap();
                assert_ne!(
                    replacement.plan.to_private_bytes(),
                    initial.plan.to_private_bytes()
                );
                for i in 0..3 {
                    let notices = retirements(&f, &mut m, i);
                    let expected = task
                        .as_ref()
                        .is_some_and(|t| t.required_offers().unwrap().contains(&f.id(i)));
                    assert_eq!(notices.len(), usize::from(expected));
                    for notice in notices {
                        assert_eq!(notice.task, *task.as_ref().unwrap());
                        assert_eq!(
                            notice.offer.map(|o| o.to_private_bytes()),
                            leased
                                .iter()
                                .find(|o| o.device_id() == f.id(i))
                                .map(JoinRequest::to_private_bytes)
                        );
                        assert!(f.call(&mut m, i, &f.pending(i), NOW).is_err());
                        retire(&f, &mut m, i, notice.task.id()).unwrap();
                        retire(&f, &mut m, i, notice.task.id()).unwrap();
                    }
                    assert!(items(f.call(&mut m, i, &f.pending(i), NOW).unwrap())
                        .0
                        .is_empty());
                    assert!(retirements(&f, &mut m, i).is_empty());
                }
                if phase >= 2 {
                    let queue =
                        StoredEnrollment::open(q.clone(), EnrollmentLimits::default()).unwrap();
                    let ids = outputs(task.as_ref().unwrap())
                        .iter()
                        .map(PrivateEnrollment::id)
                        .collect::<Vec<_>>();
                    assert!(queue.pending_acknowledgments(&ids).is_err());
                }
            }
        }
    }
}

#[test]
fn revoked_member_never_acks_cancellation_and_smaller_replacement_completes() {
    let (mut f, mut m, a, q) = setup();
    m.begin_cohort(COHORT, &members(&f), 3, NOW).unwrap();
    let prefix = m.advance_cohort(COHORT, NOW).unwrap().current.unwrap();
    complete(&f, &mut m, &prefix).unwrap();
    ack_all(&f, &mut m, &prefix);
    let current = m.advance_cohort(COHORT, NOW).unwrap().current.unwrap();
    complete(&f, &mut m, &current).unwrap();
    let revoked_frame = f.frame(
        1,
        &MailboxRequest::Retirements {
            member: f.id(1),
            after: None,
            limit: 16,
        },
        NOW,
    );
    f.statements[0] = f.roots[0]
        .statement(
            DEPLOYMENT,
            Some(&f.statements[0]),
            vec![f.devices[0].authorization()],
        )
        .unwrap();
    m.observe(f.statements[0].clone(), NOW, NOW + 300).unwrap();
    assert!(m.advance_cohort(COHORT, NOW).is_err());
    let cancelled = m.cancel_cohort(COHORT, NOW).unwrap();
    assert_eq!(cancelled.completed, 1);
    assert!(m.dispatch(&revoked_frame, NOW).unwrap().is_err());
    // The completed prefix remains a valid idempotent result for current devices.
    if prefix.publisher() != f.id(1) {
        complete(&f, &mut m, &prefix).unwrap();
    }
    for i in [0, 2] {
        for notice in retirements(&f, &mut m, i) {
            a.fail(2, Some(a.load().unwrap().unwrap().revision + 2));
            assert!(retire(&f, &mut m, i, notice.task.id()).is_err());
            drop(m);
            m = open(&f, &a, &q);
            retire(&f, &mut m, i, notice.task.id()).unwrap();
        }
    }
    let replacement = m
        .begin_cohort([83; 32], &[f.id(0), f.id(2)], 3, NOW)
        .unwrap();
    for index in 0..replacement.total {
        let progress = m.advance_cohort([83; 32], NOW).unwrap();
        assert_eq!(progress.completed, index);
        let task = progress.current.unwrap();
        complete(&f, &mut m, &task).unwrap();
        ack_all(&f, &mut m, &task);
    }
    assert_eq!(
        m.advance_cohort([83; 32], NOW).unwrap().completed,
        replacement.total
    );
    assert!(m.cancel_cohort([83; 32], NOW).is_err());
}
