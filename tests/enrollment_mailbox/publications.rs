use super::*;

fn task(f: &Fixture, id: u8) -> PublicationTask {
    let plan = InventoryPlan::new(
        &f.clients
            .iter()
            .map(|c| c.device_id().unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    PublicationTask::new(
        [id; 32],
        f.scope.group,
        &plan,
        plan.members()[0],
        f.id(0),
        3,
    )
    .unwrap()
}
fn publisher(f: &Fixture, t: &PublicationTask) -> usize {
    f.clients
        .iter()
        .position(|c| c.device_id().unwrap() == t.publisher())
        .unwrap()
}
fn tasks(t: &PublicationTask) -> MailboxRequest {
    MailboxRequest::PublicationTasks {
        member: t.publisher(),
        after: None,
        limit: 16,
    }
}
fn offers(t: &PublicationTask, after: Option<Id>, limit: usize) -> MailboxRequest {
    MailboxRequest::PublicationOffers {
        member: t.publisher(),
        id: t.id(),
        after,
        limit,
    }
}
fn completion(t: &PublicationTask) -> MailboxRequest {
    MailboxRequest::CompletePublication {
        member: t.publisher(),
        id: t.id(),
        deliveries: t
            .required_offers()
            .unwrap()
            .into_iter()
            .enumerate()
            .map(|(i, id)| Zeroizing::new(queue_item(id, i as u8 + 1).to_private_bytes()))
            .collect(),
    }
}
fn publish(f: &Fixture, m: &mut EnrollmentMailbox<Shared, Shared>) {
    for i in 0..f.clients.len() {
        f.call(
            m,
            i,
            &MailboxRequest::publish(&f.clients[i].join_request().unwrap()),
            NOW,
        )
        .unwrap();
    }
}
fn reopen(m: EnrollmentMailbox<Shared, Shared>, f: &Fixture) -> EnrollmentMailbox<Shared, Shared> {
    let (a, q) = m.into_stores();
    EnrollmentMailbox::open(a, q, f.scope.clone(), EnrollmentLimits::default()).unwrap()
}

#[test]
fn assignments_are_local_immutable_and_bound_to_current_admitted_members() {
    let f = Fixture::simple();
    let mut m = memory(&f);
    let t = task(&f, 1);
    let p = publisher(&f, &t);
    assert!(m.schedule_publication(t.clone(), NOW).is_err());
    f.init(&mut m);
    m.schedule_publication(t.clone(), NOW).unwrap();
    m = reopen(m, &f);
    m.schedule_publication(t.clone(), NOW).unwrap();
    assert_eq!(
        m.publication_status(t.id()).unwrap(),
        Some((t.clone(), false))
    );
    let plan = t.plan().unwrap();
    for changed in [
        PublicationTask::new(
            [2; 32],
            f.scope.group,
            &plan,
            t.publisher(),
            t.producer(),
            3,
        )
        .unwrap(),
        PublicationTask::new(t.id(), f.scope.group, &plan, t.publisher(), t.producer(), 4).unwrap(),
        task(&f, 3),
    ] {
        assert!(matches!(
            m.schedule_publication(changed, NOW),
            Err(Error::Conflict)
        ));
    }
    let MailboxResponse::PublicationTasks { tasks: got } =
        f.call(&mut m, p, &tasks(&t), NOW).unwrap()
    else {
        panic!("tasks expected")
    };
    assert_eq!(got, vec![t.clone()]);
    for i in 0..3 {
        if i != p {
            assert!(f.call(&mut m, i, &offers(&t, None, 1), NOW).is_err());
            let own = MailboxRequest::PublicationTasks {
                member: f.id(i),
                after: None,
                limit: 16,
            };
            let MailboxResponse::PublicationTasks { tasks } = f.call(&mut m, i, &own, NOW).unwrap()
            else {
                panic!("tasks expected")
            };
            assert!(tasks.is_empty());
            let wrong = MailboxRequest::PublicationOffers {
                member: f.id(i),
                id: t.id(),
                after: None,
                limit: 1,
            };
            assert!(f.call(&mut m, i, &wrong, NOW).is_err());
        }
    }
    assert!(MailboxRequest::from_bytes(br#"{"kind":"schedule_publication"}"#).is_err());
    let encoded = t.to_private_bytes().unwrap();
    assert_eq!(PublicationTask::from_private_bytes(&encoded).unwrap(), t);
    t.verify_endpoint(f.scope.group, t.publisher()).unwrap();
    assert!(t.verify_endpoint([9; 32], t.publisher()).is_err());
    assert!(t.verify_endpoint(f.scope.group, [9; 32]).is_err());
    assert_eq!(format!("{t:?}"), "PublicationTask([redacted])");
    assert!(PublicationTask::from_private_bytes(&vec![b' '; 16 * 1024 + 1]).is_err());
    assert!(PublicationTask::new(
        [0; 32],
        f.scope.group,
        &plan,
        t.publisher(),
        t.producer(),
        3
    )
    .is_err());
    assert!(PublicationTask::new(
        [1; 32],
        f.scope.group,
        &plan,
        t.publisher(),
        t.producer(),
        33
    )
    .is_err());
}

#[test]
fn offer_pages_resume_exact_leases_and_reject_substitution_gaps_and_foreign_groups() {
    let f = Fixture::simple();
    let mut m = memory(&f);
    f.init(&mut m);
    publish(&f, &mut m);
    let t = task(&f, 1);
    let p = publisher(&f, &t);
    m.schedule_publication(t.clone(), NOW).unwrap();
    let mut after = None;
    let mut returned = Vec::new();
    loop {
        let request = offers(&t, after, 1);
        let raw = m
            .dispatch(&f.frame(p, &request, NOW), NOW)
            .unwrap()
            .unwrap();
        let response = MailboxResponse::from_bytes(&request, &raw).unwrap();
        response.verify_group(f.scope.group).unwrap();
        assert!(response.verify_group([9; 32]).is_err());
        let MailboxResponse::PublicationOffers {
            task: got,
            offers: page,
            next,
        } = response
        else {
            panic!("offers expected")
        };
        assert_eq!(got, t);
        assert_eq!(page.len(), 1);
        let encoded = page[0].to_private_bytes();
        returned.push(page[0].device_id());
        m = reopen(m, &f);
        let MailboxResponse::PublicationOffers { offers: retry, .. } =
            f.call(&mut m, p, &request, NOW).unwrap()
        else {
            panic!("offers expected")
        };
        assert_eq!(retry[0].to_private_bytes(), encoded);
        // The lease cannot be reset by publishing the same offer or claimed by another job.
        let holder = f
            .clients
            .iter()
            .position(|c| c.device_id().unwrap() == page[0].device_id())
            .unwrap();
        f.call(&mut m, holder, &MailboxRequest::publish(&page[0]), NOW)
            .unwrap();
        assert!(m.claim_offer(page[0].device_id(), [9; 32], NOW).is_err());
        let valid: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        for variant in 0..6 {
            let mut bad = valid.clone();
            match variant {
                0 => bad["task"]["id"] = hex::encode([8; 32]).into(),
                1 => bad["task"]["publisher"] = hex::encode([8; 32]).into(),
                2 => bad["offers"][0]["member"] = hex::encode([8; 32]).into(),
                3 => bad["offers"] = serde_json::json!([]),
                4 => bad["next"] = hex::encode([8; 32]).into(),
                _ => bad["task"]["group"] = hex::encode([8; 32]).into(),
            }
            assert!(
                MailboxResponse::from_bytes(&request, &serde_json::to_vec(&bad).unwrap()).is_err()
            );
        }
        after = next;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(returned, t.required_offers().unwrap());
    assert!(f
        .call(&mut m, p, &offers(&t, Some([9; 32]), 1), NOW)
        .is_err());
    assert!(offers(&t, None, 9).to_bytes().is_err());
    let tail = offers(&t, returned.last().copied(), 1);
    let MailboxResponse::PublicationOffers { offers, next, .. } =
        f.call(&mut m, p, &tail, NOW).unwrap()
    else {
        panic!("offers expected")
    };
    assert!(offers.is_empty() && next.is_none());
}

#[test]
fn every_assignment_and_offer_commit_boundary_survives_a_lost_result() {
    for mode in [1, 2] {
        let f = Fixture::simple();
        let mut m = memory(&f);
        f.init(&mut m);
        let t = task(&f, 1);
        let (a, q) = m.into_stores();
        let mut m =
            EnrollmentMailbox::open(a.clone(), q, f.scope.clone(), EnrollmentLimits::default())
                .unwrap();
        a.fail(mode, None);
        assert!(m.schedule_publication(t.clone(), NOW).is_err());
        m = reopen(m, &f);
        m.schedule_publication(t.clone(), NOW).unwrap();
        assert_eq!(
            m.publication_status(t.id()).unwrap(),
            Some((t.clone(), false))
        );
        publish(&f, &mut m);
        let p = publisher(&f, &t);
        let required = t.required_offers().unwrap();
        let (a, q) = m.into_stores();
        let mut m =
            EnrollmentMailbox::open(a, q.clone(), f.scope.clone(), EnrollmentLimits::default())
                .unwrap();
        // Sweep a failure at every offer lease write. Earlier leases are reused.
        for (offset, member) in required.iter().enumerate() {
            q.fail(mode, None);
            let after = offset.checked_sub(1).map(|i| required[i]);
            assert!(f.call(&mut m, p, &offers(&t, after, 1), NOW).is_err());
            m = reopen(m, &f);
            let MailboxResponse::PublicationOffers { offers, .. } =
                f.call(&mut m, p, &offers(&t, after, 1), NOW).unwrap()
            else {
                panic!("offers expected")
            };
            assert_eq!(offers[0].device_id(), *member);
            let expected = f
                .clients
                .iter()
                .find(|c| c.device_id().unwrap() == *member)
                .unwrap()
                .join_request()
                .unwrap();
            assert_eq!(offers[0].to_private_bytes(), expected.to_private_bytes());
        }
    }
}

#[test]
fn completion_journals_exact_outputs_before_forwarding_at_every_commit_boundary() {
    for auth_failure in [true, false] {
        for mode in [1, 2] {
            let mut exhausted = false;
            for offset in 1..=5 {
                let f = Fixture::simple();
                let mut m = memory(&f);
                f.init(&mut m);
                let t = task(&f, 1);
                let p = publisher(&f, &t);
                m.schedule_publication(t.clone(), NOW).unwrap();
                let (a, q) = m.into_stores();
                let fault = if auth_failure { a.clone() } else { q.clone() };
                let base = fault.load().unwrap().unwrap().revision;
                fault.fail(mode, Some(base + offset));
                let mut m =
                    EnrollmentMailbox::open(a, q, f.scope.clone(), EnrollmentLimits::default())
                        .unwrap();
                let complete = completion(&t);
                let response = f.call(&mut m, p, &complete, NOW);
                if fault.fault.lock().unwrap().0 != 0 {
                    assert!(response.is_ok());
                    exhausted = true;
                    break;
                }
                assert!(response.is_err());
                m = reopen(m, &f);
                // Recipients can acknowledge a prefix even while forwarding is incomplete.
                let mut acknowledged = Vec::new();
                for i in 0..3 {
                    for item in items(f.call(&mut m, i, &f.pending(i), NOW).unwrap()).0 {
                        let ack = MailboxRequest::Acknowledge {
                            member: f.id(i),
                            id: item.id(),
                        };
                        f.call(&mut m, i, &ack, NOW).unwrap();
                        acknowledged.push(item.id());
                    }
                }
                assert!(
                    matches!(f.call(&mut m,p,&complete,NOW).unwrap(),MailboxResponse::PublicationCompleted {id} if id==t.id())
                );
                m = reopen(m, &f);
                f.call(&mut m, p, &complete, NOW).unwrap();
                assert_eq!(
                    m.publication_status(t.id()).unwrap(),
                    Some((t.clone(), true))
                );
                assert!(m.publication_tasks(None, None, 16).unwrap().is_empty());
                let mut seen = Vec::new();
                for i in 0..3 {
                    for item in items(f.call(&mut m, i, &f.pending(i), NOW).unwrap()).0 {
                        assert!(!acknowledged.contains(&item.id()));
                        seen.push(item.id());
                    }
                }
                assert_eq!(
                    seen.len() + acknowledged.len(),
                    t.required_offers().unwrap().len()
                );
                let mut changed = completion(&t);
                if let MailboxRequest::CompletePublication { deliveries, .. } = &mut changed {
                    deliveries[0] = Zeroizing::new(
                        queue_item(t.required_offers().unwrap()[0], 99).to_private_bytes(),
                    );
                }
                assert!(matches!(
                    f.call(&mut m, p, &changed, NOW),
                    Err(Error::Conflict)
                ));
                let other = task(&f, 2);
                m.schedule_publication(other, NOW).unwrap(); // A complete tombstone releases the coordinator.
            }
            assert!(exhausted, "the sweep must reach beyond the final commit");
        }
    }
}

#[test]
fn revoked_cohorts_cannot_lease_or_forward_but_exact_finished_receipts_remain_retryable() {
    for finished in [false, true] {
        let mut f = Fixture::simple();
        let mut m = memory(&f);
        f.init(&mut m);
        publish(&f, &mut m);
        let plan = InventoryPlan::new(&[f.id(0), f.id(1), f.id(2)]).unwrap();
        let t = PublicationTask::new([1; 32], f.scope.group, &plan, f.id(0), f.id(1), 3).unwrap();
        m.schedule_publication(t.clone(), NOW).unwrap();
        let complete = completion(&t);
        let (a, q) = m.into_stores();
        if !finished {
            q.fail(1, None);
        }
        let mut m =
            EnrollmentMailbox::open(a, q, f.scope.clone(), EnrollmentLimits::default()).unwrap();
        assert_eq!(f.call(&mut m, 0, &complete, NOW).is_ok(), finished);
        let revoked = MailboxRequest::PublicationTasks {
            member: f.id(1),
            after: None,
            limit: 16,
        };
        let revoked_frame = f.frame(1, &revoked, NOW);
        let next = f.roots[0]
            .statement(
                DEPLOYMENT,
                Some(&f.statements[0]),
                vec![f.devices[0].authorization()],
            )
            .unwrap();
        m.observe(next.clone(), NOW, NOW + 300).unwrap();
        f.statements[0] = next;
        m = reopen(m, &f);
        assert!(f.call(&mut m, 0, &offers(&t, None, 8), NOW).is_err());
        assert_eq!(f.call(&mut m, 0, &complete, NOW).is_ok(), finished);
        let invalid = MailboxRequest::CompletePublication {
            member: t.publisher(),
            id: t.id(),
            deliveries: vec![Zeroizing::new(queue_item(f.id(2), 1).to_private_bytes())],
        };
        assert!(f.call(&mut m, 0, &invalid, NOW).is_err());
        assert!(m.schedule_publication(task(&f, 2), NOW).is_err());
        assert!(m.dispatch(&revoked_frame, NOW).unwrap().is_err());
    }
}

pub(super) fn replace_state(auth: &mut Shared, value: &serde_json::Value) {
    let snapshot = auth.load().unwrap().unwrap();
    auth.commit(
        Some(snapshot.revision),
        Snapshot {
            revision: snapshot.revision + 1,
            bytes: Zeroizing::new(serde_json::to_vec(value).unwrap()),
        },
        &[],
    )
    .unwrap();
}

#[test]
fn old_mailboxes_gain_no_assignments_and_bounded_job_tombstones_are_never_evicted() {
    let f = Fixture::simple();
    let mut m = memory(&f);
    f.init(&mut m);
    let (mut auth, queue) = m.into_stores();
    let mut old: serde_json::Value =
        serde_json::from_slice(&auth.load().unwrap().unwrap().bytes).unwrap();
    old["version"] = 1.into();
    old.as_object_mut().unwrap().remove("publications");
    replace_state(&mut auth, &old);
    let mut m = EnrollmentMailbox::open(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert!(m.publication_tasks(None, None, 16).unwrap().is_empty());
    f.call(&mut m, 0, &f.pending(0), NOW).unwrap();
    let upgraded: serde_json::Value =
        serde_json::from_slice(&auth.load().unwrap().unwrap().bytes).unwrap();
    assert_eq!(upgraded["version"], 4);
    assert_eq!(upgraded["publications"], serde_json::json!([]));
    let t = task(&f, 1);
    m.schedule_publication(t.clone(), NOW).unwrap();
    f.call(&mut m, publisher(&f, &t), &completion(&t), NOW)
        .unwrap();
    drop(m);
    let valid: serde_json::Value =
        serde_json::from_slice(&auth.load().unwrap().unwrap().bytes).unwrap();
    let mut v2 = valid.clone();
    v2["version"] = 2.into();
    v2.as_object_mut().unwrap().remove("cohorts");
    replace_state(&mut auth, &v2);
    let upgraded = EnrollmentMailbox::open(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert!(upgraded.pending_cohorts(None, 16).unwrap().is_empty());
    assert_eq!(
        upgraded.publication_status(t.id()).unwrap(),
        Some((t.clone(), true))
    );
    drop(upgraded);
    for variant in 0..5 {
        let mut bad = valid.clone();
        match variant {
            0 => bad["version"] = 1.into(), // Old schema cannot smuggle new authority.
            1 => bad["publications"][0]["result"] = serde_json::json!([]),
            2 => {
                let mut duplicate = bad["publications"][0].clone();
                duplicate["task"]["id"] = hex::encode([2; 32]).into();
                bad["publications"].as_array_mut().unwrap().push(duplicate);
            }
            3 => {
                bad["publications"][0]["forwarded"] = false.into();
            } // Captured output requires its exact pending bytes.
            _ => bad["publications"][0]["pending"] = serde_json::json!([[1, 2, 3]]),
        }
        replace_state(&mut auth, &bad);
        assert!(EnrollmentMailbox::open(
            auth.clone(),
            queue.clone(),
            f.scope.clone(),
            EnrollmentLimits::default()
        )
        .is_err());
    }
    // Construct a full, valid retained journal to exercise its bounded retirement
    // policy without performing thousands of cryptographic enrollment ceremonies.
    let mut full = valid.clone();
    let mut rows = Vec::new();
    for n in 1u32..=1024 {
        let plan = InventoryPlan::new(&[f.id(0), f.id(1), f.id(2)]).unwrap();
        let mut id = [0; 32];
        id[28..].copy_from_slice(&n.to_be_bytes());
        let task =
            PublicationTask::new(id, f.scope.group, &plan, t.publisher(), t.producer(), 3).unwrap();
        let mut row = valid["publications"][0].clone();
        row["task"] = serde_json::to_value(task).unwrap();
        rows.push(row);
    }
    full["publications"] = rows.into();
    replace_state(&mut auth, &full);
    let mut m = EnrollmentMailbox::open(
        auth.clone(),
        queue.clone(),
        f.scope.clone(),
        EnrollmentLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        m.schedule_publication(task(&f, 9), NOW),
        Err(Error::Limit)
    ));
    assert!(matches!(
        m.begin_cohort([95; 32], &[f.id(0), f.id(1), f.id(2)], 3, NOW),
        Err(Error::Limit)
    ));
    let first = PublicationTask::from_private_bytes(
        &serde_json::to_vec(&full["publications"][0]["task"]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        m.publication_status(first.id()).unwrap(),
        Some((first, true))
    );
    drop(m);
    let extra = full["publications"][0].clone();
    full["publications"].as_array_mut().unwrap().push(extra);
    replace_state(&mut auth, &full);
    assert!(
        EnrollmentMailbox::open(auth, queue, f.scope.clone(), EnrollmentLimits::default()).is_err()
    );
}
