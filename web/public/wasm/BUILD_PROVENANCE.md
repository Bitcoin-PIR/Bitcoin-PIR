# OnionPIR browser WASM provenance

The checked-in OnionPIR browser artifacts are generated from
`Bitcoin-PIR/OnionPIRv2-fork` commit
`3709a172e72c1e8dbcb9729c27e2dbacce6f7a6a`
([PR #7](https://github.com/Bitcoin-PIR/OnionPIRv2-fork/pull/7)). This includes
OS-seeded ChaCha20 for client keys, masks, and noise.

Build environment and commands, run from that fork revision's repository root:

```text
Emscripten 5.0.7
emsdk commit 41190c21c662e9cc1962aea94e71cbae9fd2fc87
Emscripten release commit 6cd98e86d7749ff98b82b7f2ae78eb4f01942788

source /path/to/emsdk/emsdk_env.sh
emcmake cmake -S wasm -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The source build pins `DYNAMIC_EXECUTION=0` and `EMBIND_AOT=1`; the shipped
loader contains neither `eval(...)` nor `new Function`. The reproducibility
check below rejects both constructs, and the production build separately
verifies the three pages' CSP declarations.

From a BitcoinPIR checkout, `python3 scripts/check-onionpir-wasm.py` verifies
that Cargo.lock, the three dependent manifests, and this file name the same
revision, then rebuilds from that revision and compares both artifacts
byte-for-byte. The web-build CI job runs this check with the emsdk commit above.

SHA-256:

```text
2d07058b6a169dd6953ebf5d3f20bd5c971c385efaffc17fb7e12c8e2ba1e0d5  onionpir_client.mjs
6ed35ea2a91d854aa0286f8f849ce93ce3f53500f32dc0da346ee2b1699a1485  onionpir_client.wasm
```
