use super::*;

#[test]
fn frames_are_charged_before_dispatch_and_refused_when_short() {
    let mut b = GasBalanceV1::new();
    assert_eq!(
        b.admit(1_400),
        Err(GasRefusal {
            needed: 1_400,
            balance: 0
        })
    );
    assert_eq!(b.gas(), 0, "a refused frame charges nothing");
    assert_eq!(b.top_up(72_000), 72_000);
    assert_eq!(b.admit(1_400), Ok(70_600));
    assert_eq!(b.admit(4_570), Ok(66_030));
    assert_eq!(
        b.admit(70_000),
        Err(GasRefusal {
            needed: 70_000,
            balance: 66_030
        })
    );
}

#[test]
fn egress_may_leave_a_deficit_that_the_next_top_up_must_cover() {
    let mut b = GasBalanceV1::new();
    b.top_up(1_000);
    assert_eq!(b.admit(1_000), Ok(0));
    assert_eq!(b.charge_egress(4_800), -4_800);
    assert_eq!(
        b.admit(1),
        Err(GasRefusal {
            needed: 1,
            balance: -4_800
        })
    );
    assert_eq!(b.top_up(72_000), 67_200);
    assert_eq!(b.admit(1), Ok(67_199));
}

#[test]
fn arithmetic_saturates_and_failures_are_counted() {
    let mut b = GasBalanceV1::new();
    assert_eq!(b.top_up(u64::MAX), i64::MAX);
    assert_eq!(b.charge_egress(u64::MAX), 0);
    assert_eq!(b.charge_egress(u64::MAX), -i64::MAX);
    assert_eq!(b.presentation_failures(), 0);
    for _ in 0..MAX_PRESENTATION_FAILURES_PER_CONNECTION {
        b.note_presentation_failure();
    }
    assert_eq!(
        b.presentation_failures(),
        MAX_PRESENTATION_FAILURES_PER_CONNECTION
    );
    let refusal = GasRefusal {
        needed: 1_400,
        balance: -7,
    };
    assert_eq!(
            refusal.to_string(),
            "insufficient gas: this frame needs 1400 and the connection has -7; present credits with REQ_CREDIT_PRESENT"
        );
}
