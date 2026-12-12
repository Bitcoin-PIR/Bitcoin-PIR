use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> Option<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent()?.parent()?.parent()?.to_path_buf();
    let root_toml = root.join("Cargo.toml");
    let contents = fs::read_to_string(&root_toml).ok()?;
    contents.contains("[workspace]").then_some(root)
}

fn collect_files(dir: &Path, skip_dirs: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if skip_dirs.contains(&name.as_ref()) {
                continue;
            }
            collect_files(&path, skip_dirs, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn count_type_decls(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let mut s = line.trim_start();
            if let Some(after_pub) = s.strip_prefix("pub") {
                if let Some(in_parens) = after_pub.strip_prefix('(') {
                    if let Some(close) = in_parens.find(')') {
                        s = in_parens[close + 1..].trim_start();
                    }
                } else if after_pub.chars().next().is_some_and(char::is_whitespace) {
                    s = after_pub.trim_start();
                }
            }
            s.starts_with("struct ") || s.starts_with("enum ") || s.starts_with("trait ")
        })
        .count()
}

fn is_test_rs_path(rel: &str) -> bool {
    rel.contains("/tests/") || rel.ends_with("/tests.rs") || rel.ends_with("_tests.rs")
}

fn has_inline_mod_tests(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with("mod tests {") || t.starts_with("mod tests{")
    })
}

#[test]
fn oversized_rs_files_and_type_decls_are_ratcheted() {
    let Some(root) = workspace_root() else {
        return;
    };

    let mut files = Vec::new();
    for dir in ["crates", "apps", "tools"] {
        collect_files(
            &root.join(dir),
            &["target", "vendor", ".git", "node_modules"],
            &mut files,
        );
    }
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = rel_slash(&root, &path);
        let text = fs::read_to_string(&path).expect("read .rs");
        let lines = text.lines().count();
        let decls = count_type_decls(&text);
        assert!(
            lines <= 1500 && decls <= 25,
            "{rel} exceeds module ceiling (lines={lines}/1500, decls={decls}/25): extract a module"
        );
    }
}

#[test]
fn new_tests_go_in_tests_rs_or_crate_tests_dir() {
    let Some(root) = workspace_root() else {
        return;
    };

    let mut files = Vec::new();
    for dir in ["crates", "apps", "tools"] {
        collect_files(
            &root.join(dir),
            &["target", "vendor", ".git", "node_modules"],
            &mut files,
        );
    }
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = rel_slash(&root, &path);
        if is_test_rs_path(&rel) {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read .rs");
        assert!(
            !has_inline_mod_tests(&text),
            "{rel} adds an inline `mod tests {{ ... }}` block; put new tests in src/foo/tests.rs or crate tests/"
        );
    }
}

fn assert_no_legacy_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(name.as_ref(), "target" | "vendor" | ".git" | "node_modules") {
                continue;
            }
            assert_ne!(
                name.as_ref(),
                "legacy",
                "forbidden Payment V1 legacy/ directory resurrected at {}",
                path.display()
            );
            assert_no_legacy_dir(&path);
        }
    }
}

#[test]
fn payment_v1_legacy_tree_and_types_stay_deleted() {
    let Some(root) = workspace_root() else {
        return;
    };
    for dir in ["crates", "apps", "tools", "web/src"] {
        assert_no_legacy_dir(&root.join(dir));
    }
    const FORBIDDEN_TYPES: &[&str] = &[
        "ServicePolicyV1",
        "PowChallengeV1",
        "ClearingReceipt",
        "SessionGrantV1",
        "CashuBatPresent",
    ];
    let mut files = Vec::new();
    for dir in ["crates", "apps", "tools", "web/src"] {
        collect_files(
            &root.join(dir),
            &["target", "vendor", ".git", "node_modules"],
            &mut files,
        );
    }
    for path in files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "rs" && ext != "ts" {
            continue;
        }
        let rel = rel_slash(&root, &path);
        if rel == "crates/protocol/core/tests/repo_invariants.rs" {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read source");
        for sym in FORBIDDEN_TYPES {
            assert!(
                !text.contains(sym),
                "forbidden Payment V1 symbol `{sym}` appeared in {rel}"
            );
        }
    }
}

fn check_no_raw_logging_calls(rel: &str, slice: &str) {
    const FORBIDDEN_LOG_CALLS: &[&str] = &[
        "println!(",
        "eprintln!(",
        "print!(",
        "eprint!(",
        "dbg!(",
        "log::",
        "tracing::",
    ];
    for (offset, line) in slice.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        for pat in FORBIDDEN_LOG_CALLS {
            assert!(
                !line.contains(pat),
                "per-query server path {rel} (offset line {}): raw logging `{pat}` forbidden outside `test-only-unsafe-query-logging`",
                offset + 1
            );
        }
    }
}

#[test]
fn production_server_request_paths_have_no_per_query_logs() {
    let Some(root) = workspace_root() else {
        return;
    };
    for rel in [
        "apps/server/src/bin/unified_server/dispatch.rs",
        "crates/server/common/src/io.rs",
        "crates/server/common/src/credit_meter.rs",
        "crates/server/common/src/credit_gate.rs",
        "crates/server/common/src/access_gate.rs",
    ] {
        let text = fs::read_to_string(root.join(rel)).expect("read server path");
        check_no_raw_logging_calls(rel, &text);
    }

    let serve_rs = fs::read_to_string(root.join("crates/server/common/src/serve.rs")).unwrap();
    let (_, conn_loop) = serve_rs
        .split_once("tokio::spawn(async move")
        .expect("serve.rs connection spawn");
    check_no_raw_logging_calls("crates/server/common/src/serve.rs", conn_loop);

    let front_rs = fs::read_to_string(root.join("crates/server/common/src/front.rs")).unwrap();
    let (_, handle_shared) = front_rs
        .split_once("pub async fn handle_shared")
        .expect("front.rs handle_shared");
    check_no_raw_logging_calls("crates/server/common/src/front.rs", handle_shared);

    let oram_main = fs::read_to_string(root.join("apps/oram-server/src/main.rs")).unwrap();
    let (_, rest) = oram_main
        .split_once("fn handle_oram_lookup")
        .expect("oram-server handle_oram_lookup");
    let fn_body = rest
        .split_once("fn load_oram_only_database_v1")
        .map(|(b, _)| b)
        .unwrap_or(rest);
    check_no_raw_logging_calls("apps/oram-server/src/main.rs", fn_body);
}

#[test]
fn shell_scripts_do_not_pipe_echo_to_grep_q_under_pipefail() {
    let Some(root) = workspace_root() else {
        return;
    };
    let mut files = Vec::new();
    collect_files(&root.join("scripts"), &[".git"], &mut files);
    collect_files(&root.join(".github/workflows"), &[".git"], &mut files);
    for path in files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "sh" && ext != "yml" && ext != "yaml" {
            continue;
        }
        let rel = rel_slash(&root, &path);
        let text = fs::read_to_string(&path).expect("read script/workflow");
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            if let Some((_, rhs)) = line.split_once('|') {
                let lhs = line.split_once('|').unwrap().0;
                let uses_echo = lhs.contains("echo ") || lhs.contains("printf ");
                let rhs_trim = rhs.trim_start();
                let is_grep_q = rhs_trim.starts_with("grep ")
                    && (rhs_trim.contains(" -q") || rhs_trim.contains("--quiet"));
                assert!(
                    !(uses_echo && is_grep_q),
                    "{rel}:{}: `echo/printf | grep -q` trips SIGPIPE 141 under pipefail; use `grep -q ... <<< \"$var\"`",
                    idx + 1
                );
            }
        }
    }
}

fn extract_pin_hex_literals(ts: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = ts.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let s = &ts[start..i];
            if s.len() >= 40 && !s.bytes().all(|b| b == b'0') {
                let lower = s.to_ascii_lowercase();
                if !out.contains(&lower) {
                    out.push(lower);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

#[test]
fn active_markdown_does_not_copy_attest_pin_hex_values() {
    let Some(root) = workspace_root() else {
        return;
    };
    let pins_ts =
        fs::read_to_string(root.join("web/src/attest-pin.ts")).expect("read attest-pin.ts");
    let pins = extract_pin_hex_literals(&pins_ts);
    assert!(
        !pins.is_empty(),
        "expected hex pins in web/src/attest-pin.ts"
    );

    let mut md_files = Vec::new();
    // `.claude` is a checkout's own agent state (git ignores it), not the
    // repository's prose.
    collect_files(
        &root,
        &["target", "vendor", ".git", "node_modules", ".claude"],
        &mut md_files,
    );
    for path in md_files {
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let rel = rel_slash(&root, &path);
        if rel.starts_with("docs/history/")
            || rel.starts_with("docs/data-retention/")
            || rel == "web/public/wasm/BUILD_PROVENANCE.md"
        {
            continue;
        }
        let text = fs::read_to_string(&path)
            .expect("read .md")
            .to_ascii_lowercase();
        for hex in &pins {
            assert!(
                !text.contains(hex.as_str()),
                "{rel} copies pinned hex identity `{hex}` from web/src/attest-pin.ts; link attest-pin.ts instead"
            );
        }
    }
}

fn extract_markdown_link_targets(markdown: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut active_fence: Option<&str> = None;

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if let Some(fence) = active_fence {
            if trimmed.starts_with(fence) {
                active_fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") {
            active_fence = Some("```");
            continue;
        }
        if trimmed.starts_with("~~~") {
            active_fence = Some("~~~");
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'`' {
                    i += 1;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                let mut j = i + 2;
                let mut depth = 1usize;
                while j < bytes.len() && depth > 0 {
                    match bytes[j] {
                        b'\\' => j += 2,
                        b'(' => {
                            depth += 1;
                            j += 1;
                        }
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            j += 1;
                        }
                        _ => j += 1,
                    }
                }
                if depth == 0 {
                    let raw = line[i + 2..j].trim();
                    let target = if let Some(inner) = raw.strip_prefix('<') {
                        inner.split('>').next().unwrap_or("").trim()
                    } else {
                        raw.split_whitespace().next().unwrap_or("")
                    };
                    if !target.is_empty() {
                        targets.push(target.to_string());
                    }
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    targets
}

#[test]
fn retained_markdown_relative_links_resolve() {
    let Some(root) = workspace_root() else {
        return;
    };
    let mut files = Vec::new();
    collect_files(
        &root,
        &["target", "vendor", ".git", "node_modules", ".claude"],
        &mut files,
    );

    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let rel = rel_slash(&root, &path);
        if rel.starts_with("docs/history/") && rel != "docs/history/README.md" {
            continue;
        }
        let parent = path.parent().expect("markdown parent dir");
        let text = fs::read_to_string(&path).expect("read .md");
        for target in extract_markdown_link_targets(&text) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let clean = target.split('#').next().unwrap_or("").trim();
            if clean.is_empty() {
                continue;
            }
            let resolved = parent.join(clean);
            assert!(
                resolved.exists(),
                "{rel} has broken relative markdown link `{target}` (resolved `{}`)",
                resolved.display()
            );
        }
    }
}

#[test]
fn pure_rust_crates_forbid_unsafe_code() {
    let Some(root) = workspace_root() else {
        return;
    };
    const PURE_RUST_ENTRYPOINTS: &[&str] = &[
        "crates/protocol/core/src/lib.rs",
        "crates/protocol/channel/src/lib.rs",
        "crates/trust/identity/src/lib.rs",
        "crates/trust/attest-verify/src/lib.rs",
        "crates/trust/db-attest/src/lib.rs",
        "crates/trust/pir-credit/src/lib.rs",
        "crates/directory/nostr/src/lib.rs",
        "crates/sdk/core/src/lib.rs",
        "crates/sdk/wasm/src/lib.rs",
        "apps/directory-relay/src/lib.rs",
        "apps/admin/src/main.rs",
    ];
    for rel in PURE_RUST_ENTRYPOINTS {
        let text = fs::read_to_string(root.join(rel)).expect("read crate entrypoint");
        assert!(
            text.contains("#![forbid(unsafe_code)]"),
            "{rel} must retain `#![forbid(unsafe_code)]`"
        );
    }
}

#[test]
fn web_html_github_repo_links_resolve() {
    let Some(root) = workspace_root() else {
        return;
    };
    const PREFIXES: &[&str] = &[
        "https://github.com/Bitcoin-PIR/Bitcoin-PIR/blob/main/",
        "https://github.com/Bitcoin-PIR/Bitcoin-PIR/tree/main/",
    ];
    let mut files = Vec::new();
    // `dist` and `dist-web` are build output: a stale one links what the
    // sources no longer do.
    collect_files(
        &root.join("web"),
        &["node_modules", "dist", "dist-web"],
        &mut files,
    );
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("html") {
            continue;
        }
        let rel = rel_slash(&root, &path);
        let text = fs::read_to_string(&path).expect("read .html");
        for prefix in PREFIXES {
            let mut rest = text.as_str();
            while let Some(pos) = rest.find(prefix) {
                rest = &rest[pos + prefix.len()..];
                let end = rest
                    .find(|c: char| matches!(c, '"' | '\'' | '>' | '#') || c.is_whitespace())
                    .unwrap_or(rest.len());
                let target_rel = &rest[..end];
                assert!(
                    !target_rel.is_empty(),
                    "{rel} has empty GitHub main link under {prefix}"
                );
                assert!(
                    root.join(target_rel).exists(),
                    "{rel} links missing repo path `{target_rel}` via {prefix}"
                );
            }
        }
    }
}
