use super::*;

#[test]
fn keeps_an_existing_key_unless_forced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/key");
    let run_once = |force| {
        run(KeygenArgs {
            out: Some(path.clone()),
            force,
            hybrid: false,
        })
    };
    run_once(false).unwrap();
    let first = read_secret_bytes::<32>(&path).unwrap();
    assert!(run_once(false).unwrap_err().contains("already exists"));
    run_once(true).unwrap();
    assert_ne!(read_secret_bytes::<32>(&path).unwrap(), first);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let hybrid_path = dir.path().join("nested/hybrid.key");
    run(KeygenArgs {
        out: Some(hybrid_path.clone()),
        force: false,
        hybrid: true,
    })
    .unwrap();
    let hseed = read_secret_bytes::<64>(&hybrid_path).unwrap();
    assert_eq!(hseed.len(), 64);
    let hmode = std::fs::metadata(&hybrid_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(hmode, 0o600);
}
