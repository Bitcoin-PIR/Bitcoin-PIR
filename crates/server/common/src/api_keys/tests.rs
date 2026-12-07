use super::*;

fn line(key: &str, label: &str) -> String {
    let hash: String = sha256(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{hash} {label}\n")
}

#[test]
fn listed_keys_resolve_to_their_labels() {
    let text = format!(
        "# owner keys\n\n{}{}",
        line("bpk_one", "ci-canary"),
        line("bpk_two", "wallet.dev")
    );
    let keys = ApiKeysV1::parse(&text).unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys.label(b"bpk_one"), Some("ci-canary"));
    assert_eq!(keys.label(b"bpk_two"), Some("wallet.dev"));
    assert_eq!(keys.label(b"bpk_three"), None);
    // The file holds hashes: presenting a listed hash is not the key.
    let hash_hex = line("bpk_one", "x")[..64].to_owned();
    assert_eq!(keys.label(hash_hex.as_bytes()), None);
}

#[test]
fn malformed_files_are_refused_with_the_line_number() {
    for (text, expected) in [
        (String::new(), "lists no keys"),
        ("# only a comment\n".into(), "lists no keys"),
        (
            "abcd label\n".into(),
            "line 1: the hash must be 64 hex characters",
        ),
        (
            "zz".repeat(32) + " label\n",
            "line 1: the hash must be 64 hex characters",
        ),
        (line("k", "bad!"), "line 1: the label"),
        (
            line("k", "a").trim_end().to_owned() + " extra\n",
            "line 1: expected",
        ),
        (
            format!("{}{}", line("k", "a"), line("k", "b")),
            "line 2: this hash is already listed",
        ),
    ] {
        let error = ApiKeysV1::parse(&text).unwrap_err();
        assert!(error.starts_with(expected), "{text:?}: {error}");
    }
}
