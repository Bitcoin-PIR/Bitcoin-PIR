/// `bpir-node` finds `node.toml` through the same identifier.
#[test]
fn the_bundle_identifier_is_the_shared_one() {
    let conf = include_str!("../tauri.conf.json");
    let line = format!(
        "\"identifier\": \"{}\"",
        pir_node_manager::config::APP_IDENTIFIER
    );
    assert!(conf.contains(&line));
}
