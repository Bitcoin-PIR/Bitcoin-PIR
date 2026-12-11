# OnionPIR parameter set and table pipeline

OnionPIR in this repository runs `CONFIG_N4096_K1_COMP` of
[`OnionPIRv2-fork`](https://github.com/Bitcoin-PIR/OnionPIRv2-fork) at
`3a77e28` (crate `onionpir` 0.3.0). This document states the parameters,
where each choice comes from, how the tables reach a server, what was
measured, and what a production rollout still needs.

Every claim carries its source:

- **[paper]** stated in OnionPIRv2 (Chen, Ren, ePrint 2025/1142), with the section
- **[code]** read from the fork or from this repository, with the file
- **[measured]** measured for this change on one Apple M2 Ultra; logs are not in the repository
- **[tool]** output of `lattice-estimator` at commit `67e4e7d`
- **[derived]** our own derivation; not found in the paper

## 1. Parameters

| | Before: `CONFIG_N2048_K1` | Now: `CONFIG_N4096_K1_COMP` |
| --- | ---: | ---: |
| Ring dimension `N` | 2048 | 4096 |
| Ciphertext modulus `q` | one 60-bit prime | `1073692673 · 1073668097 = 1152789568982753281` (two 30-bit primes) |
| Error standard deviation `σ` | 2.55 | 3.19 |
| Plaintext modulus `t` | 8209 | 32771 |
| Data per coefficient, per bin | 13 bits, 3328 bytes | 15 bits, 7680 bytes |
| Expansion tree height, first dimension | 10, 512 | 8, per-table min-cost (`16 * k` or exact 1-D; e.g. 80 for INDEX, 128 for CHUNK) |
| Gadget digits: key switch / external product / RGSW conversion | 8 / 5 / 8 | 13 / 7 / 7 |
| Response modulus | 22 bits | `16760833` (24 bits) |
| Plaintexts in the tables | `[0, t)` | centred, `(-t/2, t/2]` |
| Query | 32,776 bytes | 30,752 bytes |
| Response | 11,264 bytes | 24,576 bytes |
| Key material, registered once per connection and database | 3,145,860 bytes | 3,625,024 bytes |

The parameter set is identified by `onionpir::params_id()` **[code]**
(`cpp/pir.cpp`). Two builds interoperate, and can share derived tables,
exactly when the strings are equal:

```text
onionpir;wire=2;N=4096;q=1152789568982753281;first_dim=1073692673*1073668097;t=32771;small_q=16760833;sigma_x100=319;tree_height=8;shape=min_cost_16_1175_750_1410_4;l_ep=7;l_key=7;l_ks=13;center=1
```

## 2. Why these values

1. **Composite 60-bit modulus.** The first dimension multiplies with
   32 × 32 → 64-bit products and the other dimensions treat `q1 · q2` as one
   modulus, so there is no CRT in the gadget decompositions **[paper §3.4]**.
   A table coefficient is stored as two 30-bit limbs in two `u32` (60 of 64
   bits used) **[code]** (`cpp/server.cpp`).
2. **`N = 4096` with a 60-bit modulus.** The security estimate rises from
   112.4 to 239.1 bits (§3) **[tool]**, and one plaintext carries 7680 bytes
   in 32,768 bytes of table, an expansion of 4.27 against 4.92 before
   **[derived]**.
3. **Tree height 8.** Query expansion cost is proportional to the number of
   leaves, and the per-group tables are small (33 to 120 MiB). Height 8 with
   a first dimension of 128 expands in 0.26 to 0.28 s against 0.34 s before,
   in a ring twice the size **[measured]**.
4. **Gadget digits.** The expansion noise is set by `L_KS` and the noise of
   the later dimensions by `L_EP` **[derived]**; 13 and 7 put the decryption
   threshold at 13.6 standard deviations for CHUNK tables and 14.3 for INDEX
   tables after modulus switching **[measured]**.
5. **Carry room.** A signed decomposition into `ℓ` digits of `b` bits needs
   `ℓ · b > log2 q`. With a 60-bit composite modulus and `L_EP = 6`
   (6 × 10 = 60), 19 of 20 queries decrypted wrongly **[measured]**. The fork
   now refuses such a configuration at compile time for every single-modulus
   (`K = 1`) configuration **[code]** (`cpp/includes/database_constants.h`).
6. **Centred plaintexts.** First-dimension noise is proportional to the size
   of the plaintext coefficients; centring them lowers it by 0.61 bits
   **[measured]**. Only table construction changes: a decryption returns the
   same values.
7. **24-bit responses.** `log2 t + 9` bits survive modulus switching. With
   one bit fewer the rounding term dominates and the threshold falls to 8
   standard deviations **[measured]**.

## 3. Security estimate

`lattice-estimator` `67e4e7d`, ternary uniform secret, discrete Gaussian
error, unlimited samples. "All attacks" is the minimum of `LWE.estimate`
under its default cost model (MATZOV), without BKW and Arora-GB **[tool]**.

| Parameters | uSVP block size β | Core-SVP classical (0.292 β) | All attacks |
| --- | ---: | ---: | ---: |
| Before: `N = 2048`, `q = 2^60`, `σ = 2.55` | 286 | 83.5 | 112.4 |
| OnionPIRv2 paper §4.1: `N = 2048`, `q = 2^58`, `σ = 2.55` | 301 | 87.9 | 116.4 |
| Now: `N = 4096`, `q = 2^60`, `σ = 3.19` | 748 | 218.4 | 239.1 |
| ML-KEM-768, same tool and model | 624 | 182.2 | 204.9 (uSVP) |

The paper reports 117 bits for its own parameters **[paper §4.1]**; the
116.4 above is our run of the estimator on them. The server sees every
query ciphertext, so this estimate, and not the transport encryption, is
what protects the content of a query from the server.

## 4. Correctness

A decryption fails when the noise of one of the 4096 coefficients exceeds
`q' / (2t)`. Measured on real tables of mainnet height 976083 (group 0 of
INDEX and of CHUNK, 20 queries each, all correct) **[measured]**:

| | INDEX | CHUNK |
| --- | ---: | ---: |
| Threshold over noise standard deviation, after modulus switching | 14.3 | 13.6 |
| Before, same measurement | 9.2 | 7.9 |

Treating the noise as Gaussian gives a failure probability near `2^-126`
per decryption now and `2^-37.7` before **[derived]**. The measurements
reach about 5 standard deviations; the tail beyond that is extrapolated. A
wrong decryption fails the Merkle check of the client; it is not a silent
error.

## 5. Wire format

Queries and keys are seeded and bit-packed (`wire=2`) **[code]**
(`cpp/wire.cpp`, `cpp/includes/mask_seed.h`). The second polynomial of every
ciphertext a client uploads is a uniform mask; the client derives all masks
of a message from one public 32-byte seed and sends the seed
**[paper §3.3, §3.4]**. Masks are ChaCha20 output (key = seed, nonce =
stream, row and limb) reduced by rejection sampling. Each remaining
coefficient takes the bit length of its modulus.

| Message | Bytes | Composition |
| --- | ---: | --- |
| Query | 30,752 | seed + one polynomial of 4096 × 60 bits |
| Galois keys | 3,194,912 | seed + 8 keys × 13 digits × one polynomial |
| RGSW key | 430,112 | seed + 14 rows × one polynomial |
| Response | 24,576 | two polynomials of 4096 × 24 bits |

Sizes are fixed by the parameter set. A server rejects a message of another
length, a coefficient that is not below its modulus, and non-zero padding;
a rejected key registration is answered with an error and registers nothing
**[code]** (`apps/server/src/bin/unified_server/dispatch.rs`). Clients of
the earlier format are rejected by length.

One 60-address batch is 150 INDEX queries, 80 CHUNK queries and at least
230 Merkle sibling queries: 14.1 MB up and 11.3 MB down, against 15.1 MB and
5.2 MB before **[derived]** from the sizes above; §7 has the measured bytes.

## 6. Tables

OnionPIR tables come in two forms.

**Raw tables** are part of the database. The attested builder produces and
binds them, and `tools/db-builder` produces the same bytes for development
databases **[measured]** (§7):

| File | Content |
| --- | --- |
| `onion_packed_entries.bin` | CHUNK table: `E` bins of 7680 bytes |
| `onion_chunk_cuckoo.bin` | per group, the entry of every CHUNK bin |
| `onion_index_bins.bin` | INDEX table: 75 groups of bins of 7680 bytes |
| `onion_index_meta.bin` | INDEX geometry and seeds, chain anchor |
| `onion_{index,data}_bin_hashes.bin` | SHA-256 of every bin: the Merkle leaves |
| `merkle_onion_sib_rows_{index,data}.bin` | per group, the rows of sibling hashes |
| `merkle_onion_tree_tops.bin`, `merkle_onion_roots.bin`, `merkle_onion_root.bin` | tree-tops, per-group roots, super-root |

A DB V3 database (`--schema-v3`) has neither bin hashes nor sibling rows:
the last 256 bytes of every INDEX bin and packed entry hold its Merkle path,
and `onion_prepare` derives the first two tables below only
([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §3).

**Derived tables** are the NTT form a server reads. They are a deterministic
function of the raw tables and of the FHE parameters, clients verify every
answer against the attested Merkle root, and an OnionPIR server is not a
TEE: the tables are not attested. A serving host derives them once per
database:

```bash
cargo build --release -p build --bin onion_prepare
./target/release/onion_prepare <db-dir> [<derived-dir>]   # default: <db-dir>.onion-derived
```

| File | Content |
| --- | --- |
| `onion_shared_ntt.bin` | shared CHUNK store of `E + 1` entries; entry `E` is zero and empty bins point to it |
| `onion_index_all.bin` | one table per INDEX group |
| `merkle_onion_sib_{index,data}.bin` | one table per group of sibling rows |
| `DERIVED.toml` | `params_id` and the SHA-256 of the five raw inputs and four tables |

`onion_prepare` answers real queries from the tables it wrote and compares
them with the raw bytes before it writes `DERIVED.toml`, so a directory with
that file is complete and checked. `unified_server` loads the tables from
`<db-dir>.onion-derived`, from `--onion-derived-dir`, or from
`onion_derived_dir` of a database in `databases.toml`. It refuses to start
with a directory derived from other raw files or for other parameters, and
serves the database without OnionPIR when there is none
**[code]** (`crates/protocol/runtime/src/onion_derived.rs`).
`--onion-skip-table-hashes` skips hashing the tables at start-up.

Changing an FHE parameter that keeps 7680-byte bins is therefore a server
and client release plus one `onion_prepare` run. It needs no new database
and no new attestation.

## 7. Measurements

All **[measured]** on one Apple M2 Ultra (16 performance and 8 efficiency
cores, 64 GB) with macOS, release builds, 2026-12-10. Production runs on
x86 with HEXL; nothing below was measured there.

### Library, one thread

Group 0 of the INDEX and CHUNK tables of mainnet height 976083, 20 queries
each. Measured before the first-dimension kernel of `a4de5ba` was blocked;
that change raised first-dimension throughput on a 3 GB table from 609 to
713 MB/s.

| | Before | Now |
| --- | ---: | ---: |
| One INDEX query | 0.395 s | 0.353 s |
| One CHUNK query | 0.478 s | 0.500 s |
| One 60-address batch (460 queries), summed | 127.7 core-seconds | 108.2 core-seconds |

### Server and clients

Mainnet height 976083, built by the attested builder's snapshot pipeline
with 7680-byte bins; tables derived by `onion_prepare`; `unified_server` on
127.0.0.1; 300 script hashes that are in the database and 120 that are not,
in batches of 60. "Before" is the production generation of the same height
with the earlier parameter set, same machine, same script hashes.

| | Before | Now |
| --- | ---: | ---: |
| Wall time of a batch, Rust client | 15.0 to 16.4 s | 7.4 to 8.3 s |
| Bytes sent per batch | 15,078,850 | 14,147,810 |
| Bytes received per batch | 7,563,338 | 11,766,218 |
| Key registration, once per connection and database | 3,145,873 bytes | 3,625,037 bytes |
| Server CPU time per batch | not measured | 141 core-seconds |
| Largest decryption noise over the failure threshold | 63% (2,280 decryptions) | 35.6% (2,279 decryptions) |
| NTT-form tables | 29,634,980,756 bytes | 24,803,093,396 bytes (`3a77e28` min-cost shape; `24,892,222,356` at `fst_dim=128`) |

All 420 lookups returned what the database holds (300 found, 120 absent)
with every Merkle proof verified. The first batch of a connection takes
about 3.5 s longer: key generation and registration. The "before" time is
that of the last three of that run's seven batches; its first four took
20.6 to 39.9 s, for a reason that was not investigated. The "before"
bytes are the wire profile recorded against the production server in
`web/test/fixtures/onion_corpus.json`; both byte counts include the Merkle
tree-tops, which the clients of these runs fetched twice with every batch
(2,380,018 bytes before, 459,378 now). The clients have since kept the
tree-tops for the connection: the first batch of a connection fetches them
once (229,689 bytes) and later batches do not, which takes 459,378 bytes off
the received bytes of every later batch.

The browser client was run in headless Chrome 158: the page's TypeScript
client and the WASM artifact of this change, under the page's
Content-Security-Policy, over the hybrid X25519 + ML-KEM-768 channel. Two
batches of 60 script hashes returned the same UTXOs as the Rust client
(equal digests over txid, output index and amount), with the same number of
bytes sent and received in every round, in 9.2 to 9.8 s per batch including
key generation.

### Tables

| | |
| --- | --- |
| `onion_prepare` on the whole database | 74–82 s on Apple M2 Ultra; 90.9 s on `pir1` (Intel Core i7-8700 + HEXL 1.2.6, 49.8 s of it hashing `DERIVED.toml`) |
| Its peak memory footprint | 4.6 GB |
| Shared CHUNK store / INDEX tables / sibling tables | 13,340,016,640 / 11,206,659,668 / 256,417,088 bytes (`3a77e28` min-cost shape) |
| Three runs, with two implementations of the store writer | the same `DERIVED.toml`, so the same tables |
| Server start | 67.9 s with table hashes checked, 29.1 s with `--onion-skip-table-hashes` (38.2 s on `pir1`) |
| `tools/db-builder` against the attested builder | the 11 raw OnionPIR files are byte-identical (and `onion_super_root` matches across macOS arm64 and Linux x86_64) |
| A derived directory of another database | the server refuses to start and names the differing raw file |

The attested builder itself took 2,110 s with an output peak of 41.84 GB.
With 3328-byte bins and the NTT step inside the builder (2026-11) the same
snapshot took 2,717 s and peaked at 60.34 GB.

### Production reference machine (`pir1`: Intel Core i7-8700, 6 cores / 12 threads, Intel HEXL 1.2.6)

Measured against an isolated `unified_server` serving mainnet 976083 at 7680
bytes (`3a77e28` min-cost shapes: INDEX `80 × 57, dims=7`, CHUNK `128 × 128,
dims=8`, INDEX sibling `19 × 1, dims=1`, DATA sibling `16 × 5, dims=4`), three
repetitions per metered opcode (`/proc/<pid>/stat` total CPU across all threads)
**[measured]**:

| Metered request | 2026-09 (`N=2048`, 3328 B) | Now (`N=4096`, 7680 B + HEXL) | Wall time on `pir1` |
| --- | ---: | ---: | ---: |
| Key registration (`0x50`) | 200 CPU-ms | 33.3 CPU-ms | 25.2–68.9 ms |
| INDEX round (`0x51`, 150 queries) | 197,000 CPU-ms | 83,863 CPU-ms | 7.47 s |
| CHUNK round (`0x52`, 80 shared-store queries) | 403,000 CPU-ms | 214,923 CPU-ms | 18.36 s |
| INDEX sibling round (`0x53`, 75 queries) | 21,000 CPU-ms | 3,993 CPU-ms | 0.37 s |
| DATA sibling round (`0x55`, 80 queries) | 21,000 CPU-ms | 11,120 CPU-ms | 0.99 s |
| Full 60-address batch (460 queries: `0x51 + 0x52 + 2×0x53 + 0x55`) | 664,000 CPU-ms (~55 s wall) | **317,927 CPU-ms** | **27.6 s** |

`Calibration::PIR1_2026_12` in `crates/trust/pir-credit/src/gas.rs` is fitted
to these measurements (`onion_index_ms_per_gb = 7,500`,
`onion_chunk_ms_per_gb = 16,100`, `onion_sibling_query_ms = 6,400`). Linking
Intel HEXL 1.2.6 on `pir1` is 3.1× to 4.3× faster per query than the scalar
portable shim on the same i7-8700 (`scripts/install_hexl.sh`).

## 8. Verified in CI vs remaining limits

- **x86_64 and AVX-512:** Fork CI (`OnionPIRv2-fork#10`, `#11`) runs C++
  self-tests and Rust crate tests with both the portable shim and Intel HEXL
  1.2.6 (`-march=x86-64-v3`), plus `-DONIONPIR_MARCH=x86-64-v4` `mat_mat_32`
  self-tests on AVX-512 runners; reference timings and gas calibration were
  measured directly on `pir1` (§7).
- **`flake.nix`:** `.github/workflows/nix-flake.yml` evaluates and builds
  `nix build .#unified-server` (including `cargoLock.outputHashes` and the
  Intel HEXL 1.2.6 derivation) on Linux x86_64 in CI.
- **Not verified empirically:** the Gaussian noise tail beyond ~5 standard
  deviations (§4), and multi-GB delta / DB V3 generations at 7680 bytes beyond
  the builder's unit and regtest suites.

## 9. Rollout

This change is not deployable on its own: the production database, its
attested proofs and `web/src/attest-pin.ts` describe 3328-byte bins.

1. Merge `OnionPIRv2-fork#11` (`3a77e28`) with a merge commit (`--merge`) so
   the pinned revision stays reachable on `OnionPIRv2-fork/main` (`#10` is
   already merged at `ee41620`).
2. Merge `attested-builder#13` (`da75f16`) and build the builder UKI from the
   commit pinned in `scripts/build_uki_attested_builder_tier3.sh`. The
   builder scripts are measured, so the image measurement changes.
3. Rebuild the snapshot (and any delta) generation in the TEE. The builder
   writes 7680-byte bins and raw OnionPIR tables only.
4. Publish the new proofs and re-pin `web/src/attest-pin.ts`
   (`onionEntrySize: 7_680`, roots, measurement, `PIR1_PIN`).
5. On every OnionPIR host: install Intel HEXL 1.2.6 (`scripts/install_hexl.sh`),
   run `onion_prepare` on each `server-db`, then deploy `unified_server`.
   Merge this PR and deploy the web client immediately afterwards: clients and
   servers of the two wire formats do not interoperate, and scheduled live
   tests on `main` expect the upgraded server.
6. Refresh round 0 (`GET_INFO_JSON` `response_bytes`) of
   `web/test/fixtures/onion_corpus.json` against `wss://weikeng1.bitcoinpir.org`
   once the production proof bundle is live (all FHE/Merkle rounds in
   `onion_corpus.json` already reflect the D2 7680 mainnet 976083 wire sizes).
