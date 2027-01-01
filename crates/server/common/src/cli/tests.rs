use super::*;

fn args(extra: &[&str]) -> CliArgs {
    let mut argv = vec!["unified_server".to_owned()];
    argv.extend(extra.iter().map(|s| (*s).to_owned()));
    parse_args_from(argv)
}

#[test]
fn onion_derived_options_default_to_the_directory_next_to_the_database() {
    let parsed = args(&["--data-dir", "/data/db"]);
    assert_eq!(parsed.onion_derived_dir, None);
    assert!(!parsed.onion_skip_table_hashes);
}

#[test]
fn onion_derived_options_are_read() {
    let parsed = args(&[
        "--data-dir",
        "/data/db",
        "--onion-derived-dir",
        "/fast/derived",
        "--onion-skip-table-hashes",
    ]);
    assert_eq!(
        parsed.onion_derived_dir,
        Some(PathBuf::from("/fast/derived"))
    );
    assert!(parsed.onion_skip_table_hashes);
}

#[test]
fn yield_on_memory_pressure_defaults_false_and_is_parsed() {
    assert!(!args(&[]).yield_on_memory_pressure);
    assert!(args(&["--yield-on-memory-pressure"]).yield_on_memory_pressure);
}
