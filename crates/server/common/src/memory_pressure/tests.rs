use super::*;

#[test]
fn tracker_enters_immediately_escalates_and_waits_for_cooldown() {
    let start = Instant::now();
    let mut tracker = PressureTracker::new(Duration::from_secs(45));

    assert_eq!(tracker.update(MemoryLevel::Normal, start), Transition::None);
    assert_eq!(
        tracker.update(MemoryLevel::Warn, start + Duration::from_secs(1)),
        Transition::EnteredYielding
    );
    assert_eq!(
        tracker.update(MemoryLevel::Warn, start + Duration::from_secs(2)),
        Transition::None
    );
    assert_eq!(
        tracker.update(MemoryLevel::Critical, start + Duration::from_secs(3)),
        Transition::ReRelease
    );
    assert_eq!(
        tracker.update(MemoryLevel::Critical, start + Duration::from_secs(4)),
        Transition::None
    );
    // Normal for 30s, then another spike resets the cooldown window.
    assert_eq!(
        tracker.update(MemoryLevel::Normal, start + Duration::from_secs(10)),
        Transition::None
    );
    assert_eq!(
        tracker.update(MemoryLevel::Normal, start + Duration::from_secs(40)),
        Transition::None
    );
    assert_eq!(
        tracker.update(MemoryLevel::Warn, start + Duration::from_secs(45)),
        Transition::None
    );
    assert_eq!(
        tracker.update(MemoryLevel::Normal, start + Duration::from_secs(50)),
        Transition::None
    );
    assert_eq!(
        tracker.update(MemoryLevel::Normal, start + Duration::from_secs(94)),
        Transition::None
    );
    assert_eq!(
        tracker.update(MemoryLevel::Normal, start + Duration::from_secs(95)),
        Transition::ExitedYielding
    );
    assert_eq!(
        tracker.update(MemoryLevel::Normal, start + Duration::from_secs(100)),
        Transition::None
    );
}

#[test]
fn macos_pressure_bitmask_classification() {
    assert_eq!(classify_macos_pressure_level(1), MemoryLevel::Normal);
    assert_eq!(classify_macos_pressure_level(2), MemoryLevel::Warn);
    assert_eq!(classify_macos_pressure_level(4), MemoryLevel::Critical);
    assert_eq!(classify_macos_pressure_level(6), MemoryLevel::Critical);
}

#[test]
fn windows_memory_classification() {
    let total = 16 * 1024 * MIB;
    assert_eq!(
        classify_windows_memory(false, 60, 6 * 1024 * MIB, total),
        MemoryLevel::Normal
    );
    assert_eq!(
        classify_windows_memory(false, 85, 6 * 1024 * MIB, total),
        MemoryLevel::Warn
    );
    assert_eq!(
        classify_windows_memory(false, 70, 1024 * MIB, total),
        MemoryLevel::Warn
    );
    assert_eq!(
        classify_windows_memory(false, 92, 6 * 1024 * MIB, total),
        MemoryLevel::Critical
    );
    assert_eq!(
        classify_windows_memory(true, 40, 8 * 1024 * MIB, total),
        MemoryLevel::Critical
    );
    assert_eq!(
        classify_windows_memory(false, 70, 400 * MIB, total),
        MemoryLevel::Critical
    );
}

#[test]
fn linux_psi_and_meminfo_parsing_and_classification() {
    let psi = parse_linux_psi(
        "some avg10=12.50 avg60=4.00 avg300=1.00 total=123\n\
         full avg10=1.25 avg60=0.50 avg300=0.10 total=45\n",
    )
    .unwrap();
    assert_eq!(psi, (12.5, 1.25));

    let meminfo = parse_linux_meminfo(
        "MemTotal:       16384000 kB\n\
         MemFree:          500000 kB\n\
         MemAvailable:    4096000 kB\n",
    )
    .unwrap();
    assert_eq!(meminfo, (16_384_000 * 1024, 4_096_000 * 1024));

    assert_eq!(
        classify_linux_memory(Some((1.0, 0.2)), Some(meminfo)),
        MemoryLevel::Normal
    );
    assert_eq!(
        classify_linux_memory(Some(psi), Some(meminfo)),
        MemoryLevel::Warn
    );
    assert_eq!(
        classify_linux_memory(Some((3.0, 10.0)), Some(meminfo)),
        MemoryLevel::Critical
    );
    assert_eq!(
        classify_linux_memory(Some((0.0, 0.0)), Some((16 * 1024 * MIB, 300 * MIB))),
        MemoryLevel::Critical
    );
}
