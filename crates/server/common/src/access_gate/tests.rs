use super::*;

const BE1: Access = Access::BestEffort {
    free_concurrency: 1,
    free_gas_per_hour: None,
};

fn gate(policy: AccessPolicy, can_pay: bool) -> AccessGateV1 {
    AccessGateV1::new(policy, can_pay, 1, Duration::from_millis(50)).unwrap()
}

fn onion() -> Option<(MeteredOp, u8)> {
    Some((MeteredOp::OnionIndexQuery, 0))
}

fn policy(entries: &[(Backend, Access)], default: Access) -> AccessPolicy {
    let mut p = AccessPolicy::uniform(default);
    for (b, a) in entries {
        p.set(*b, *a);
    }
    p
}

#[tokio::test]
async fn free_and_unmetered_frames_are_never_charged() {
    let g = gate(AccessPolicy::uniform(Access::Free), false);
    let mut balance = GasBalanceV1::new();
    assert!(matches!(
        g.admit(onion(), Some(1_400), &mut balance).await,
        Admission::Free
    ));
    assert!(matches!(
        g.admit(None, None, &mut balance).await,
        Admission::Free
    ));
    // A backend this database does not serve prices at None: let it through.
    let g = gate(AccessPolicy::uniform(Access::Paid), true);
    assert!(matches!(
        g.admit(onion(), None, &mut balance).await,
        Admission::Free
    ));
    assert_eq!(balance.gas(), 0);
}

#[tokio::test]
async fn api_key_connections_are_unmetered_on_paid_and_best_effort_backends() {
    for p in [
        AccessPolicy::uniform(Access::Paid),
        policy(&[(Backend::Onion, BE1)], Access::Paid),
    ] {
        let g = gate(p, true);
        let mut balance = GasBalanceV1::new();
        balance.accept_api_key("owner");
        assert!(matches!(
            g.admit(onion(), Some(1_400), &mut balance).await,
            Admission::Free
        ));
        assert_eq!(balance.gas(), 0);
    }
}

#[tokio::test]
async fn paid_frames_are_charged_or_refused_with_the_gas_numbers() {
    let g = gate(AccessPolicy::uniform(Access::Paid), true);
    let mut balance = GasBalanceV1::new();
    match g.admit(onion(), Some(1_400), &mut balance).await {
        Admission::Refused(message) => assert!(
            message.starts_with("insufficient gas: this frame needs 1400"),
            "{message}"
        ),
        _ => panic!("expected a refusal"),
    }
    balance.top_up(2_000);
    assert!(matches!(
        g.admit(onion(), Some(1_400), &mut balance).await,
        Admission::Charged
    ));
    assert_eq!(balance.gas(), 600);
}

#[tokio::test]
async fn best_effort_charges_a_covered_frame_and_lanes_an_uncovered_one() {
    let g = gate(policy(&[(Backend::Onion, BE1)], Access::Paid), true);
    let mut paying = GasBalanceV1::new();
    paying.top_up(10_000);
    assert!(matches!(
        g.admit(onion(), Some(1_400), &mut paying).await,
        Admission::Charged
    ));
    assert_eq!(paying.gas(), 8_600);

    let mut broke = GasBalanceV1::new();
    broke.top_up(100);
    let ticket = match g.admit(onion(), Some(1_400), &mut broke).await {
        Admission::FreeLane(ticket) => ticket,
        _ => panic!("expected the free lane"),
    };
    assert_eq!(broke.gas(), 100, "the free lane leaves the balance alone");

    // The only slot is taken: the next free frame waits, then is refused
    // as busy — while a paying connection still goes straight through.
    let mut other = GasBalanceV1::new();
    match g.admit(onion(), Some(1_400), &mut other).await {
        Admission::Refused(message) => {
            assert!(pir_credit::is_free_lane_busy(&message), "{message}");
            assert!(
                message.contains("serves 1 free frame(s) at a time"),
                "{message}"
            );
            assert!(
                message.ends_with("present credits for priority or retry later"),
                "{message}"
            );
        }
        _ => panic!("expected busy"),
    }
    assert!(matches!(
        g.admit(onion(), Some(1_400), &mut paying).await,
        Admission::Charged
    ));

    // Releasing the slot lets the next free frame in.
    ticket.finish(500);
    assert!(matches!(
        g.admit(onion(), Some(1_400), &mut other).await,
        Admission::FreeLane(_)
    ));
}

#[tokio::test]
async fn a_waiting_free_frame_gets_the_slot_when_it_frees_up() {
    let g = Arc::new(
        AccessGateV1::new(
            policy(&[(Backend::Oram, BE1)], Access::Paid),
            true,
            1,
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    let oram = Some((MeteredOp::OramLookup, 0));
    let mut a = GasBalanceV1::new();
    let first = match g.admit(oram, Some(100), &mut a).await {
        Admission::FreeLane(t) => t,
        _ => panic!("first frame gets the slot"),
    };
    let waiter = {
        let g = Arc::clone(&g);
        tokio::spawn(async move {
            let mut b = GasBalanceV1::new();
            matches!(
                g.admit(oram, Some(100), &mut b).await,
                Admission::FreeLane(_)
            )
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    first.finish(0);
    assert!(
        waiter.await.unwrap(),
        "the queued frame is served once the slot frees"
    );
}

#[tokio::test]
async fn an_hourly_budget_stops_the_lane_once_spent() {
    let be = Access::BestEffort {
        free_concurrency: 4,
        free_gas_per_hour: Some(3_000),
    };
    let g = gate(policy(&[(Backend::Onion, be)], Access::Paid), true);
    let mut b = GasBalanceV1::new();
    let t1 = match g.admit(onion(), Some(1_400), &mut b).await {
        Admission::FreeLane(t) => t,
        _ => panic!(),
    };
    t1.finish(1_000); // egress spends from the budget too
    match g.admit(onion(), Some(1_400), &mut b).await {
        Admission::Refused(message) => {
            assert!(
                message.contains("has used its free budget of 3000 gas per hour"),
                "{message}"
            )
        }
        _ => panic!("expected the budget refusal"),
    }
}

#[tokio::test]
async fn onion_tree_tops_follow_onion_access() {
    let g = gate(
        policy(&[(Backend::Onion, Access::Free)], Access::Paid),
        true,
    );
    let mut b = GasBalanceV1::new();
    assert!(matches!(
        g.admit(Some((MeteredOp::OnionTreeTops, 0)), Some(25), &mut b)
            .await,
        Admission::Free
    ));
    let g_paid = gate(AccessPolicy::uniform(Access::Paid), true);
    assert!(matches!(
        g_paid
            .admit(Some((MeteredOp::OnionTreeTops, 0)), Some(25), &mut b)
            .await,
        Admission::Refused(_)
    ));
}

#[test]
fn paid_access_needs_an_issuer_and_busy_advice_follows_it() {
    assert!(AccessGateV1::new(
        AccessPolicy::uniform(Access::Paid),
        false,
        1,
        DEFAULT_FREE_QUEUE_WAIT
    )
    .is_err());
    assert!(
        AccessGateV1::new(AccessPolicy::uniform(BE1), true, 0, DEFAULT_FREE_QUEUE_WAIT).is_err()
    );
    let g = gate(AccessPolicy::uniform(BE1), false);
    let lane = g.lanes[0].as_ref().unwrap();
    assert!(g.busy_message(lane, "x").ends_with("; retry later"));
    assert_eq!(
        g.startup_lines()[0],
        "Access: onion=best-effort:1 oram=best-effort:1"
    );
}

#[tokio::test]
async fn hourly_lines_report_and_reset_each_lane() {
    let g = gate(policy(&[(Backend::Onion, BE1)], Access::Paid), true);
    let mut b = GasBalanceV1::new();
    if let Admission::FreeLane(t) = g.admit(onion(), Some(1_400), &mut b).await {
        t.finish(600);
    }
    let now = Instant::now() + Duration::from_secs(3_600);
    let lines = g.due_lines(now, Duration::from_secs(3_600)).unwrap();
    assert_eq!(
        lines,
        vec!["[access onion] last 3600s: free_served=1 free_gas=2000 busy=0".to_owned()]
    );
    assert!(g.due_lines(now, Duration::from_secs(3_600)).is_none());
}

#[test]
fn budget_refills_continuously_and_caps_at_one_hour() {
    let t0 = Instant::now();
    let mut budget = GasBudget::new(3_600, t0);
    assert!(budget.try_take(3_600, t0));
    assert!(!budget.try_take(1, t0));
    assert!(budget.try_take(10, t0 + Duration::from_secs(10)));
    budget.spend(10_000, t0 + Duration::from_secs(10));
    assert!(budget.tokens >= -3_600.0);
    budget.refill(t0 + Duration::from_secs(100_000));
    assert_eq!(budget.tokens, 3_600.0);
}
