# OnionPIR browser WASM provenance

The checked-in OnionPIR browser artifacts are generated from
`Bitcoin-PIR/OnionPIRv2-fork` commit
`3a77e285aba77055ec0c3f5a02a9e6abfc166872` (PR #11 `feat/shape-min-cost`).
This is the `CONFIG_N4096_K1_COMP` parameter set (N = 4096, 7680-byte bins)
with the seeded wire format (`wire=2`) and 4-term cost-minimizing first-
dimension shape policy: queries and keys carry one 32-byte seed for their
uniform halves. Client keys, masks, and noise use OS-seeded ChaCha20.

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
f895fe55ddc1622caf9eef7713617b10ef7e480bfb95240c2447325d7bf471b0  onionpir_client.mjs
67fd23077c71e6f42b64265fbc20906cdb243999d98db8a7011910a9f619cdcd  onionpir_client.wasm
```
