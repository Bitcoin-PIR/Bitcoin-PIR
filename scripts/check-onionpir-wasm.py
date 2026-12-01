#!/usr/bin/env python3
"""Rebuild the pinned OnionPIR C++ client and compare its browser artifacts."""

import hashlib
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / "web" / "public" / "wasm"
PROVENANCE = ARTIFACTS / "BUILD_PROVENANCE.md"
FORK = "https://github.com/Bitcoin-PIR/OnionPIRv2-fork.git"
FILES = ("onionpir_client.mjs", "onionpir_client.wasm")


def run(*args: str, cwd: Path | None = None) -> None:
    subprocess.run(args, cwd=cwd, check=True)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fail(message: str) -> None:
    raise SystemExit(f"check-onionpir-wasm: {message}")


def pinned_revision() -> str:
    with (ROOT / "Cargo.lock").open("rb") as lock_file:
        lock = tomllib.load(lock_file)
    packages = [p for p in lock["package"] if p["name"] == "onionpir"]
    if len(packages) != 1:
        fail(f"expected one onionpir package in Cargo.lock, found {len(packages)}")
    source = packages[0].get("source", "")
    match = re.fullmatch(
        r"git\+https://github\.com/Bitcoin-PIR/OnionPIRv2-fork\.git"
        r"\?rev=([0-9a-f]{40})#\1",
        source,
    )
    if not match:
        fail(f"unexpected onionpir lock source: {source}")
    revision = match.group(1)

    manifest_revisions = []
    for directory in ("apps", "crates", "tools"):
        for manifest in (ROOT / directory).rglob("Cargo.toml"):
            text = manifest.read_text(encoding="utf-8")
            manifest_revisions.extend(re.findall(
                r'onionpir\s*=\s*\{[^}]*\brev\s*=\s*"([0-9a-f]{40})"',
                text,
                re.S,
            ))
    if not manifest_revisions or set(manifest_revisions) != {revision}:
        fail(
            f"manifest revisions {sorted(set(manifest_revisions))} do not all match "
            f"Cargo.lock's {revision}"
        )
    return revision


def main() -> None:
    revision = pinned_revision()
    provenance = PROVENANCE.read_text(encoding="utf-8")
    if revision not in provenance:
        fail(f"BUILD_PROVENANCE.md does not name pinned revision {revision}")

    expected = {name: digest for digest, name in re.findall(
        r"^([0-9a-f]{64})  (onionpir_client\.(?:mjs|wasm))$",
        provenance,
        re.M,
    )}
    if set(expected) != set(FILES):
        fail("BUILD_PROVENANCE.md must list exactly the .mjs and .wasm SHA-256 hashes")

    version_match = re.search(r"Emscripten (\d+\.\d+\.\d+)", provenance)
    if not version_match:
        fail("BUILD_PROVENANCE.md does not name the Emscripten version")
    emcc = subprocess.check_output(["emcc", "--version"], text=True)
    actual_version = re.search(r"\b\d+\.\d+\.\d+\b", emcc.splitlines()[0])
    if not actual_version or actual_version.group(0) != version_match.group(1):
        fail(
            f"Emscripten version mismatch: provenance requires "
            f"{version_match.group(1)}, emcc reports {emcc.splitlines()[0]}"
        )

    for name in FILES:
        actual = sha256(ARTIFACTS / name)
        if actual != expected[name]:
            fail(
                f"checked-in {name} hash {actual} does not match provenance "
                f"{expected[name]}"
            )

    loader = (ARTIFACTS / FILES[0]).read_bytes()
    if b"eval(" in loader or b"new Function" in loader:
        fail("checked-in loader contains dynamic JavaScript execution")

    with tempfile.TemporaryDirectory(prefix="onionpir-wasm-repro-") as temporary:
        work = Path(temporary)
        source = work / "source"
        build = work / "build"
        run("git", "init", "--quiet", str(source))
        run("git", "-C", str(source), "remote", "add", "origin", FORK)
        run("git", "-C", str(source), "fetch", "--depth", "1", "origin", revision)
        run("git", "-C", str(source), "checkout", "--quiet", "--detach", "FETCH_HEAD")
        checked_out = subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True
        ).strip()
        if checked_out != revision:
            fail(f"fetched {checked_out}, expected {revision}")

        run(
            "emcmake", "cmake", "-S", str(source / "wasm"), "-B", str(build),
            "-DCMAKE_BUILD_TYPE=Release",
        )
        run("cmake", "--build", str(build), "--parallel")

        for name in FILES:
            rebuilt = build / name
            actual = sha256(rebuilt)
            if actual != expected[name]:
                fail(
                    f"rebuilt {name} hash {actual} does not match checked-in/provenance "
                    f"hash {expected[name]}; rebuild it from {revision} with the "
                    "documented Emscripten version"
                )

    print(f"OnionPIR WASM reproducible from {revision}")
    for name in FILES:
        print(f"  {expected[name]}  {name}")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
