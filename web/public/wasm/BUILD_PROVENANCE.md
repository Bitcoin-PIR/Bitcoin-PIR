# OnionPIR browser WASM provenance

The checked-in OnionPIR browser artifacts are generated from
`Bitcoin-PIR/OnionPIRv2-fork` commit
`a4de5ba7173ac1f849dada00f2e127f4c1313e63` (branch
`feat/d2-params-seeded-wire`). This is the `CONFIG_N4096_K1_COMP` parameter
set (N = 4096, 7680-byte bins) with the seeded wire format (`wire=2`):
queries and keys carry one 32-byte seed for their uniform halves. Client
keys, masks, and noise use OS-seeded ChaCha20.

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
669bbde3c66340908f0e8b764b93ee1fad24359c9de7d2835a55ee3b07ce3e97  onionpir_client.mjs
3dfbd1f8c3358a73a44c922c04be2cbe1023265ec500ee725b48d4102c56b0e7  onionpir_client.wasm
```
