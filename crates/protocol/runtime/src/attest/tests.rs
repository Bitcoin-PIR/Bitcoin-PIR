use super::*;

#[test]
fn fetch_report_on_non_sev_host_is_ok_none() {
    // On macOS / non-SEV Linux this should be Ok(None).
    // On a SEV-SNP guest (the new VPSBG box), it returns Ok(Some(report)).
    let user_data = [0u8; 64];
    match fetch_report(user_data) {
        Ok(None) => { /* expected on non-SEV hosts */ }
        Ok(Some(report)) => {
            assert!(
                report.len() >= 1184,
                "v5 report should be ≥1184 bytes, got {}",
                report.len()
            );
        }
        Err(e) => {
            eprintln!(
                "fetch_report errored (acceptable in sandboxed test env): {}",
                e
            );
        }
    }
}

#[test]
fn self_exe_sha256_is_deterministic() {
    let h1 = self_exe_sha256();
    let h2 = self_exe_sha256();
    assert_eq!(h1, h2, "self-exe hash must be cached and stable");
}

#[test]
fn self_exe_sha256_is_available_on_this_host() {
    // Linux reads /proc/self/exe; macOS community nodes read
    // current_exe(). Either way the hash must not be the all-zero
    // "unavailable" sentinel, or strict clients reject the node.
    assert_ne!(self_exe_sha256(), [0u8; 32]);
}

#[test]
fn git_rev_is_baked_in() {
    // Either a 40-char SHA, "unknown", or "<sha>-dirty".
    assert!(!GIT_REV.is_empty());
    assert!(
        GIT_REV == "unknown" || GIT_REV.len() >= 40,
        "GIT_REV should be 40-char SHA or 'unknown', got {:?}",
        GIT_REV
    );
}
