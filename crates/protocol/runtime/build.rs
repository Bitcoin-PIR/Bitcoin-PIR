//! Captures the git commit hash at build time so the running binary
//! can report it via /attest. Falls back to "unknown" if `git` isn't
//! available or the source tree isn't a git checkout (e.g. published
//! crate from crates.io).

fn main() {
    let git_rev = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // Append "-dirty" if the working tree has uncommitted changes when this
    // script runs. That is the first build and each build after HEAD or a
    // branch moved (see the end of this function), not each build: an edit
    // that is not committed does not bring the flag up to date. Watching
    // every tracked file would, at the cost of rebuilding this crate and the
    // crates that depend on it after any edit.
    let dirty = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false);

    let rev_with_flag = if dirty && git_rev != "unknown" {
        format!("{}-dirty", git_rev)
    } else {
        git_rev
    };

    println!("cargo:rustc-env=BPIR_GIT_REV={}", rev_with_flag);
    // Re-run the build script when HEAD or a branch moves. git names the
    // two paths: the repository is not a fixed number of directories above
    // this crate, and a worktree keeps them outside its own directory. A
    // path that does not exist is left out, because cargo takes a missing
    // one as changed and would rebuild this crate on every invocation.
    for name in ["HEAD", "refs/heads"] {
        let path = std::process::Command::new("git")
            .args(["rev-parse", "--git-path", name])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| std::path::PathBuf::from(s.trim()));
        if let Some(path) = path.filter(|path| path.exists()) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}
