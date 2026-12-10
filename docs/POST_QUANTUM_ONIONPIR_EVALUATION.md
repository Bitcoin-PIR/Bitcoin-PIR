# Post-Quantum Evaluation of OnionPIRv2 RLWE Parameters

This report evaluates the post-quantum lattice security, decryption noise budget, wire sizes, and compute latency of `Bitcoin-PIR/OnionPIRv2-fork` (currently pinned at `f2b8481be527b85c225ecef27e2fb4e1d4b75879`) and documents the parameter sets exported in [`patches/onionpirv2-pq-params.patch`](../patches/onionpirv2-pq-params.patch).

The recommended `CONFIG_N4096_K2_PQ80` profile is now the upstream default, merged in [OnionPIRv2-fork PR #8](https://github.com/Bitcoin-PIR/OnionPIRv2-fork/pull/8). The workspace pins that revision, and the browser artifacts are rebuilt reproducibly as documented in [`web/public/wasm/BUILD_PROVENANCE.md`](../web/public/wasm/BUILD_PROVENANCE.md).

---

## 1. Findings on the Baseline (`CONFIG_N2048_K1` @ `3709a17`)

Two security issues affect the shipped baseline in `rust/onionpir/cpp/includes/database_constants.h`:

1. **Below-standard discrete Gaussian noise width (`NoiseStdDev = 2.55`)**:
   - OnionPIRv2 uses a uniform ternary secret `s in {-1, 0, 1}^N` (coefficient variance `2/3`) and samples BFV/RLWE errors from `N(0, sigma^2)` with `NoiseStdDev = 2.55` rather than the Homomorphic Encryption Security Standard v1.1 baseline `sigma = 3.19` (`8 / sqrt(2*pi)`).
2. **Oversized ciphertext modulus for `N = 2048` (`log2(Q) = 60`, `K = 1`)**:
   - Under Homomorphic Encryption Standard v1.1 (uniform ternary secret, `sigma = 3.19`), `N = 2048` supports at most `log2(Q) = 54` bits for 128-bit classical security. At `log2(Q) = 60` and `sigma = 2.55`, our primal uSVP + dual Core-SVP estimator gives `beta = 274.9` (`80.3` bits classical Core-SVP `0.292*beta`, `70.7–72.9` bits quantum Core-SVP, `111.7` bits BDGL gate count `0.292*beta + 16.4 + log2(8d)`).
3. **Near-zero noise margin in Baseline**:
   - Empirically, `CONFIG_N2048_K1` (`PlainMod = 14`, `entry_size = 3328` bytes) passes `5/5` queries at both `64 MiB` and `512 MiB` DB sizes, but finishes with only `0–1` bits of remaining decryption noise budget (`1` bit at `64 MiB`; `0` bits on `4/5` queries and `1` bit on `1/5` at `512 MiB`). Tightening `Q` or raising `sigma` at `N = 2048` without changing `PlainMod` immediately causes decryption failures.

---

## 2. RLWE Lattice Security Estimates

Estimator model: primal Kannan-embedding uSVP (Bai–Galbraith scaling `zeta = sigma / sqrt(2/3)`) and dual attack (Albrecht 2017, scaled determinant `(q / zeta)^n`), optimizing over sample counts `m in [n/4, 2n]`. Core-SVP cost factors follow standard conservative bounds: `0.292 * beta` classical, `0.265 * beta` quantum sieve, `0.257 * beta` Chailloux–Loyer, and BDGL gate count `0.292 * beta + 16.4 + log2(8d)`.

| Profile | `N` | `K` | `RnsMods` | `log2(Q)` | `sigma` | Min `beta` | Classical Core-SVP (`0.292b`) | Quantum Core-SVP (`0.265b` / `0.257b`) | BDGL Gate (`+16.4+log2(8d)`) |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `CONFIG_N2048_K1` (Baseline) | 2048 | 1 | `{60}` | 60 | 2.55 | 274.9 | 80.3 | 72.9 / 70.7 | 111.7 |
| Baseline w/ `sigma = 3.19` | 2048 | 1 | `{60}` | 60 | 3.19 | 277.1 | 80.9 | 73.4 / 71.2 | 112.3 |
| `CONFIG_N2048_K1_COMP` | 2048 | 1 | `{29*29}` | 58 | 2.55 | 288.8 | 84.3 | 76.5 / 74.2 | 115.7 |
| **Candidate A (`CONFIG_N2048_K1_PQ`)** | 2048 | 1 | `{54}` | 54 | 3.19 | 322.6 | 94.2 | 85.5 / 82.9 | 125.6 |
| **Candidate B (`CONFIG_N4096_K1_PQ`)** | 4096 | 1 | `{60}` | 60 | 3.19 | 721.7 | **210.7** | **191.3 / 185.5** | **243.1** |
| **Candidate C (`CONFIG_N4096_K2_PQ`)** | 4096 | 2 | `{54, 55}` | 109 | 3.19 | 320.0 | 93.5 | 84.8 / 82.3 | 125.9 |
| **Candidate D1 (`CONFIG_N4096_K2_PQ84`)** | 4096 | 2 | `{42, 42}` | 84 | 3.19 | 462.4 | 135.0 | 122.5 / 118.8 | ~167 |
| **Candidate D2 (`CONFIG_N4096_K2_PQ80`)** | 4096 | 2 | `{40, 40}` | 80 | 3.19 | 494.2 | **144.3** | **131.0 / 127.0** | ~176 |
| `CONFIG_N4096_K2_MP` (Upstream) | 4096 | 2 | `{60, 60}` | 120 | 2.55 | 276.6 | 80.8 | 73.3 / 71.1 | 113.2 |

**Interpretation**:
- **HE Standard 128-bit Classical Boundary vs. PQ Core-SVP**: `N = 2048, log2(Q) = 54` and `N = 4096, log2(Q) = 109` hit the 128-bit classical HE Standard v1.1 line (`~125.6–129.6` bits under gate/uSVP models), which falls to `82–85` bits under conservative quantum Core-SVP (`0.257b–0.265b`).
- **True >= 128-bit PQ Core-SVP**: Achieving >= 128 bits even under `0.265*beta` / `0.257*beta` requires either single-limb `N = 4096, K = 1, log2(Q) = 60` (`185.5–191.3` PQ bits) or two-limb `N = 4096, K = 2, log2(Q) <= 80` (`127.0–131.0` PQ bits).

---

## 3. Empirical C++ FFI Benchmarks (`bench_pq` against `libonionpir.a`)

Built cleanly via CMake `-DCMAKE_BUILD_TYPE=Benchmark -DONIONPIR_BUILD_FFI=ON -DUSE_HEXL=OFF` and evaluated across `5` query indices per configuration on macOS (Apple Silicon / AppleClang 21).

### 3.1 `64 MiB` Database Sweep

| Config | `PlainMod` | `entry_size` | `num_pt` | Pass | Noise Budget (bits) | Galois (B) | GSW (B) | Query (B) | Resp (B) | Keygen (ms) | Answer (ms) | Decrypt (ms) |
| --- | ---: | ---: | ---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `CONFIG_N2048_K1` | 14 | 3328 | 20480 | 5/5 | 1 | 2,621,564 | 524,296 | 32,776 | 11,264 | 15.44 | 416.56 | 0.27 |
| `CONFIG_N2048_K1_PQ` | 14 | 3328 | 20480 | **0/5** | **0 (FAIL)** | 2,621,564 | 524,296 | 32,776 | 10,240 | 15.39 | 405.63 | 0.25 |
| `CONFIG_N2048_K1_PQ` | 12 | 2816 | 24064 | **0/5** | **0 (FAIL)** | 2,621,564 | 524,296 | 32,776 | 10,240 | 15.41 | 418.86 | 0.25 |
| `CONFIG_N2048_K1_PQ` | 10 | 2304 | 29184 | 5/5 | 0–1 (fragile) | 2,621,564 | 524,296 | 32,776 | 10,240 | 15.40 | 430.69 | 0.29 |
| `CONFIG_N2048_K1_PQ` | **8** | 1792 | 37888 | 5/5 | 3 | 2,621,564 | 524,296 | 32,776 | 10,240 | 15.35 | 450.02 | 0.27 |
| `CONFIG_N4096_K1_PQ` | 16 | 7680 | 9216 | **0/5** | **0 (FAIL)** | 5,243,004 | 1,048,584 | 65,544 | 22,528 | 31.46 | 779.97 | 0.55 |
| `CONFIG_N4096_K1_PQ` | 14 | 6656 | 10240 | **0/5** | **0 (FAIL)** | 5,243,004 | 1,048,584 | 65,544 | 22,528 | 31.03 | 776.11 | 0.52 |
| `CONFIG_N4096_K1_PQ` | 12 | 5632 | 12288 | 5/5 | 1 | 5,243,004 | 1,048,584 | 65,544 | 22,528 | 30.74 | 781.01 | 0.50 |
| `CONFIG_N4096_K1_PQ` | **10** | 4608 | 14848 | 5/5 | **3** | 5,243,004 | 1,048,584 | 65,544 | 22,528 | 31.26 | 794.55 | 0.50 |
| `CONFIG_N4096_K1_PQ` | 8 | 3584 | 18944 | 5/5 | 5 | 5,243,004 | 1,048,584 | 65,544 | 22,528 | 31.16 | 826.98 | 0.51 |
| `CONFIG_N4096_K2_PQ` | 16 | 7680 | 9216 | 5/5 | 27–28 | 10,485,884 | 2,097,160 | 131,080 | 51,200 | 52.95 | 1577.62 | 0.87 |
| `CONFIG_N4096_K2_PQ84` | 16 | 7680 | 9216 | 5/5 | 13 | 10,485,884 | 2,097,160 | 131,080 | 40,960 | 44.55 | 940.06 | 0.67 |
| **`CONFIG_N4096_K2_PQ80`** | **16** | **7680** | **9216** | **5/5** | **9–10** | **10,485,884** | **2,097,160** | **131,080** | **38,912** | **43.16** | **915.55** | **0.67** |
| `CONFIG_N4096_K2_PQ80` | 14 | 6656 | 10240 | 5/5 | 11–12 | 10,485,884 | 2,097,160 | 131,080 | 38,912 | 42.28 | 912.25 | 0.62 |
| `CONFIG_N4096_K2_MP` | 40 | 19968 | 3584 | 5/5 | 1–2 | 10,485,884 | 2,097,160 | 131,080 | 51,200 | 54.93 | 1515.95 | 0.91 |

### 3.2 `512 MiB` Database Validation (Multi-Dimensional GSW Folds)

| Config | `PlainMod` | `entry_size` | `num_pt` | Pass | Noise Budget (bits) | Query (B) | Resp (B) | Keygen (ms) | Answer (ms) | Decrypt (ms) |
| --- | ---: | ---: | ---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `CONFIG_N2048_K1` | 14 | 3328 | 161792 | 5/5 | **0–1** | 32,776 | 11,264 | 15.74 | 811.00 | 0.25 |
| `CONFIG_N2048_K1_PQ` | 8 | 1792 | 300032 | 5/5 | 2 | 32,776 | 10,240 | 15.58 | 1078.86 | 0.26 |
| `CONFIG_N4096_K1_PQ` | 12 | 5632 | 95744 | 5/5 | 1 | 65,544 | 22,528 | 30.44 | 1249.25 | 0.50 |
| `CONFIG_N4096_K1_PQ` | **10** | 4608 | 116736 | 5/5 | **3** | 65,544 | 22,528 | 31.35 | 1371.88 | 0.53 |
| `CONFIG_N4096_K2_PQ` | 16 | 7680 | 70144 | 5/5 | 27–28 | 131,080 | 51,200 | 53.76 | 2200.58 | 0.86 |
| `CONFIG_N4096_K2_PQ84` | 16 | 7680 | 70144 | 5/5 | 12–13 | 131,080 | 40,960 | 43.03 | 1452.75 | 0.65 |
| **`CONFIG_N4096_K2_PQ80`** | **16** | **7680** | **70144** | **5/5** | **9–10** | **131,080** | **38,912** | **42.09** | **1433.55** | **0.64** |
| `CONFIG_N4096_K2_PQ80` | 14 | 6656 | 80896 | 5/5 | 11–12 | 131,080 | 38,912 | 42.61 | 1515.47 | 0.64 |

**Why `N4096_K2_PQ80` beats `N4096_K2_PQ` (109b) in both speed and security**: Smaller RNS primes (`{40, 40}` vs `{54, 55}`) reduce gadget decomposition noise (`B = 2^(80/5)` vs `2^(109/5)`) and keep `SmallQWidth = 38`, cutting answer latency by ~35% (`1433 ms` vs `2200 ms` at `512 MiB`) and response size by `24%` (`38,912 B` vs `51,200 B`), while raising lattice security from `85` to `131` bits PQ Core-SVP (`144` classical).

---

## 4. Recommended Profiles

1. **Primary PQ recommendation (strict `>= 128-bit PQ Core-SVP` + clean geometry)**: **`CONFIG_N4096_K2_PQ80`** (`N = 4096`, `K = 2`, `RnsMods = {40, 40}`, `sigma = 3.19`, `PlainMod = 16`):
   - `144.3` classical / `131.0` PQ (`0.265b`) / `127.0` PQ (`0.257b`) Core-SVP bits.
   - `entry_size = 7680 B` (`index_slots_per_bin = 512`, exact `merkle_arity = 240`, zero byte waste).
   - `9–10` bits of noise margin across `64 MiB` and `512 MiB` DBs (`answer ~1.77x` baseline).
   - Trade-off: `~12 MiB` key registration (`10 MiB` Galois + `2 MiB` GSW) and `128 KiB` query size.
2. **Low-bandwidth `K = 1` PQ alternative**: **`CONFIG_N4096_K1_PQ`** (`N = 4096`, `K = 1`, `RnsMods = {60}`, `sigma = 3.19`, `PlainMod = 10` -> `4608 B`, or `PlainMod = 8` -> `3584 B`):
   - Highest lattice security (`> 185` PQ Core-SVP bits) and `2x` smaller keys/queries/replies than `K = 2` (`6 MiB` key registration, `64 KiB` query, `22 KiB` response).
   - `PlainMod = 10` gives `3` bits noise budget (`4608 B`: `307` index slots/bin, exact `merkle_arity = 144`); `PlainMod = 8` gives `5` bits (`3584 B`: `238` slots/bin, exact `112` Merkle children).
   - **Must not** use `PlainMod >= 14` at `K = 1, N = 4096, sigma = 3.19` — both `14` (`6656 B`) and `16` (`7680 B`) exhaust the noise budget.

---

## 5. Downstream Migration Checklist

Switching the active OnionPIRv2 config changes `PolyDegree` and `entry_size` (`3328` -> `4608` or `7680`):

- **Upstream fork & WASM rebuild**:
  - The PQ profile merged upstream in PR #8. `Cargo.lock` and the workspace manifests pin `f2b8481be527b85c225ecef27e2fb4e1d4b75879`; the Emscripten `5.0.7` artifacts in [`web/public/wasm/BUILD_PROVENANCE.md`](../web/public/wasm/BUILD_PROVENANCE.md) are verified via `scripts/check-onionpir-wasm.py`.
- **Database builder (`tools/db-builder`)**:
  - [`gen_1_onion.rs`](../tools/db-builder/src/gen_1_onion.rs), [`gen_2_onion.rs`](../tools/db-builder/src/gen_2_onion.rs), [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs), and [`delta_gen_1_onion.rs`](../tools/db-builder/src/delta_gen_1_onion.rs) read `entry_size` dynamically via `onionpir::params_info(0).entry_size` — full/delta OnionPIR sub-tables must be rebuilt under the new `entry_size`.
- **Attested builder (`Bitcoin-PIR/attested-builder`)**:
  - The production tables come from the attested builder, not from `tools/db-builder`. It links the same OnionPIRv2 revision and packs `7680`-byte entries from [attested-builder PR #12](https://github.com/Bitcoin-PIR/attested-builder/pull/12) on. On the mainnet `976083` snapshot its OnionPIR files are byte-identical to the `tools/db-builder` ones measured in §6.
  - `ATTESTED_BUILDER_REQUIRED_GIT_COMMIT` in [`scripts/build_uki_attested_builder_tier3.sh`](../scripts/build_uki_attested_builder_tier3.sh) still names builder `5e9fade`, whose OnionPIR preprocessing refuses `7680`-byte entries. It has to move to the merged builder commit before a builder UKI is built from this parameter set.
  - The two preprocessed tables are about `20 GB` larger at height `976083` (`onion_shared_ntt.bin` `15.8 GB` -> `26.7 GB`, `onion_index_all.bin` `13.2 GB` -> `22.6 GB`), on the builder host during the build and on the host that serves OnionPIR.
- **Core packing & attestation (`pir-core`, `pir-db-attest`)**:
  - [`crates/protocol/core/src/onion_unpack.rs`](../crates/protocol/core/src/onion_unpack.rs) and [`crates/trust/db-attest/src/lib.rs`](../crates/trust/db-attest/src/lib.rs) parameterize `OnionQueryLayoutV2::current(..., entry_size)` by `entry_size`. `pir-db-attest` now includes unit tests covering `entry_size in {4608, 6656, 7680}`. Note that `BuildParamsV2` changes `params_hash` automatically whenever `entry_size` changes, preventing silent layout mismatches between builder, server, and verifier.
- **Credit & egress sizing**:
  - Update client gas pre-funding estimates in [`crates/sdk/client/src/credit_frames.rs`](../crates/sdk/client/src/credit_frames.rs) (`expected_response_bytes`) and server calibration for `K = 2` register-key (`~12 MiB`) and reply (`~38–50 KiB`) payloads.

---

## 6. Measurement on the Mainnet `976083` Database

Both parameter sets were run end to end on the same data: `unified_server` and the Rust `OnionClient` over a local WebSocket (the `onion_noise_probe` example of `pir-sdk-client`), for 300 script hashes that are in the database and 120 that are not, in batches of 60. The baseline ran against the attested production tables (`entry_size = 3328`). The `CONFIG_N4096_K2_PQ80` tables were rebuilt from the same `976083` snapshot with `tools/db-builder` (`gen_1_onion` to `gen_4_build_merkle_onion`, about 10 minutes, 51 GB). Under both, all 300 addresses were found and passed Merkle verification.

A query is answered from one PBC group's table, not from the whole database, so these are the table sizes that set the noise:

| Per-group table | Baseline (`3328 B`) | `CONFIG_N4096_K2_PQ80` (`7680 B`) |
| --- | ---: | ---: |
| CHUNK bins | 38,572 (122 MiB) | 16,348 (120 MiB) |
| INDEX bins | 10,452 (33 MiB) | 4,512 (33 MiB) |
| INDEX slots per bin | 221 | 512 |
| Merkle sibling plaintexts, INDEX / DATA | 101 / 371 | 19 / 69 |

Decryption noise as the client library reports it for each decryption, `budget = floor(log2(q / (2t * max_noise)))`, with `max_noise` the largest noise over the plaintext's coefficients:

| | Baseline | `CONFIG_N4096_K2_PQ80` |
| --- | ---: | ---: |
| Decryptions | 2,280 | 2,279 |
| Failure threshold `q / 2t` | about 253 | about 4.19 million (`2^22`) |
| INDEX and CHUNK tables, budget | 0 bits in 104 of 1,140, 1 bit in the rest | 9 bits in 67, 10 bits in 1,067, 11 bits in 6 |
| INDEX and CHUNK tables, largest `max_noise` | 159, 63% of the threshold | 6,326, 0.15% of the threshold |
| INDEX and CHUNK tables, median `max_noise` | 106 | 3,026 |
| Merkle sibling tables, budget | 1 bit in 10 of 1,140, 2 bits in the rest | 14 to 16 bits |

The baseline decrypts correctly today, with no bit of budget to spare on its main tables. If the per-coefficient noise is Gaussian, the medians put its threshold at about 8.5 standard deviations; the same reading puts `CONFIG_N4096_K2_PQ80` beyond 5,000.

---

## 7. Limits of this Evaluation

- **Security estimates**: the figures in §2 come from an in-house primal-uSVP / dual Core-SVP estimator that is not part of this repository. They have not been cross-checked against the lattice-estimator, so they are estimates, not an independent security analysis.
- **Noise margin**: §3 has 5 query indices per configuration from a `bench_pq` harness that is not part of this repository. §6 is one snapshot, one machine and 420 addresses; the delta databases and a DB V3 layout (`index_slot_size = 23`, 333 slots per bin) were not measured.
- **Deployment**: the production database, its attested proofs and the web pins still describe `3328`-byte bins. This parameter set is live only once those are rebuilt, re-attested and re-pinned.
