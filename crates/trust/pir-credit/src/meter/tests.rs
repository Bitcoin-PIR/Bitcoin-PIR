use super::*;

fn sample(variant: u8, gas: u64, cpu_ms: u64, egress: u64, in_flight: usize) -> MeterSample {
    MeterSample {
        variant,
        db_id: 0,
        gas,
        cpu: Duration::from_millis(cpu_ms),
        wall: Duration::from_millis(cpu_ms / 10),
        egress_bytes: egress,
        in_flight,
    }
}

#[test]
fn reports_means_per_opcode_once_per_interval_then_resets() {
    let t0 = Instant::now();
    let mut w = MeterWindow::new(Duration::from_secs(3600), t0);
    assert!(w.due(t0 + Duration::from_secs(3599)).is_none());
    w.record(sample(0x11, 1_400, 1_350, 8_192, 1));
    w.record(sample(0x11, 1_400, 1_410, 8_192, 2));
    w.record(sample(0x21, 4_570, 4_600, 40_960, 2));
    let lines = w.due(t0 + Duration::from_secs(3600)).unwrap();
    assert_eq!(
            lines,
            vec![
                "[meter op=0x11 db=0] last 3600s: n=2 gas_mean=1400 cpu_mean_ms=1380 wall_mean_ms=138 egress_mean_kib=8 inflight_max=2".to_owned(),
                "[meter op=0x21 db=0] last 3600s: n=1 gas_mean=4570 cpu_mean_ms=4600 wall_mean_ms=460 egress_mean_kib=40 inflight_max=2".to_owned(),
                "[meter] last 3600s: frames=3 gas_total=7370 cpu_total_s=7.4".to_owned(),
            ]
        );
    // The window restarted: nothing is due for another hour, and an
    // empty window still prints its total line so the heartbeat exists.
    assert!(w.due(t0 + Duration::from_secs(7199)).is_none());
    assert_eq!(
        w.due(t0 + Duration::from_secs(7200)).unwrap(),
        vec!["[meter] last 3600s: frames=0 gas_total=0 cpu_total_s=0.0".to_owned()]
    );
}

#[test]
fn samples_never_carry_per_request_identity() {
    // The sample type is the whole interface: opcode, database, and
    // four numbers. No peer, connection id, or query field exists.
    let s = sample(0x60, 22, 3, 100, 1);
    let rendered = format!("{s:?}");
    assert!(!rendered.contains("peer"));
    assert!(!rendered.contains("client"));
}
