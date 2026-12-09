# OnionPIR browser WASM provenance

The checked-in OnionPIR browser artifacts are generated from
`Bitcoin-PIR/OnionPIRv2-fork` commit
`f2b8481be527b85c225ecef27e2fb4e1d4b75879`
([PR #8](https://github.com/Bitcoin-PIR/OnionPIRv2-fork/pull/8)). This selects
`CONFIG_N4096_K2_PQ80` (`N = 4096`, `K = 2`, `entry_size = 7680`) and includes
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
aadf8f0915a863a6821bf0eddb56aa085da9288f43080d2cd0df4c96b49d5283  onionpir_client.mjs
0d6c826bff235ec9b5761fea97f5073173140ec667107f9cf1e135a4c24e58cb  onionpir_client.wasm
```
