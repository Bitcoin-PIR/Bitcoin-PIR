# OnionPIR parameter set and table pipeline

OnionPIR in this repository runs `CONFIG_N4096_K1_COMP` of
[`OnionPIRv2-fork`](https://github.com/Bitcoin-PIR/OnionPIRv2-fork) at
`3a77e28` (crate `onionpir` 0.3.0). This document states the parameters,
where each choice comes from, how the tables reach a server, what was
measured, and how the parameter set reached production.

The tables are those of a DB V3 database
([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §3): a 7680-byte bin is 7424 bytes
of payload followed by the 256 bytes of its Merkle path, and a 60-address
batch is 230 FHE queries in two rounds, 150 INDEX and 80 CHUNK. Most
measurements of §7 were taken on 2026-12-10 on a database of the previous
format, DB V2, which is no longer served or built. A DB V2 bin was all
payload, and a batch fetched its Merkle siblings with 230 more FHE queries
against sibling tables of their own. Those measurements are marked "DB V2".
They stay where a current figure rests on them (the gas calibration) or
where the measurement was not repeated on DB V3. The FHE parameters are the
same in both formats.

Every claim carries its source:

- **[paper]** stated in OnionPIRv2 (Chen, Ren, ePrint 2025/1142), with the section
- **[code]** read from the fork or from this repository, with the file
- **[measured]** measured on one Apple M2 Ultra, or on `pir1` where the text says so; logs are not in the repository
- **[tool]** output of `lattice-estimator` at commit `67e4e7d`
- **[derived]** our own derivation; not found in the paper

## 1. Parameters

| | Before: `CONFIG_N2048_K1` | Now: `CONFIG_N4096_K1_COMP` |
| --- | ---: | ---: |
| Ring dimension `N` | 2048 | 4096 |
| Ciphertext modulus `q` | one 60-bit prime | `1073692673 · 1073668097 = 1152789568982753281` (two 30-bit primes) |
| Error standard deviation `σ` | 2.55 | 3.19 |
| Plaintext modulus `t` | 8209 | 32771 |
| Data per coefficient, per bin | 13 bits, 3328 bytes | 15 bits, 7680 bytes (7424 of payload and 256 of Merkle path) |
| Expansion tree height, first dimension | 10, 512 | 8, per-table min-cost (`16 * k` or exact 1-D; at mainnet 976083: 80 for INDEX, 144 for CHUNK, §7) |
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
   **[derived]**. Against the 7424 payload bytes of a DB V3 bin it is 4.41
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
`q' / (2t)`. Measured on the tables of the DB V2 database of mainnet height
976083 (group 0 of INDEX and of CHUNK, 20 queries each, all correct)
**[measured]**:

| | INDEX | CHUNK |
| --- | ---: | ---: |
| Threshold over noise standard deviation, after modulus switching | 14.3 | 13.6 |
| Before, same measurement | 9.2 | 7.9 |

Treating the noise as Gaussian gives a failure probability near `2^-126`
per decryption now and `2^-37.7` before **[derived]**. The measurements
reach about 5 standard deviations; the tail beyond that is extrapolated. A
wrong decryption fails the Merkle check of the client; it is not a silent
error.

The measurement was not repeated on the DB V3 tables. Their shapes differ
little from those measured (§7): an INDEX group has the same first dimension
and number of dimensions, a CHUNK group a first dimension of 144 instead of
128 with the same number of dimensions.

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

One 60-address batch is 150 INDEX queries and 80 CHUNK queries: 7.07 MB up
and 5.65 MB down **[derived]** from the sizes above; §7 has the measured
bytes. A DB V2 batch had 230 Merkle sibling queries as well and was twice
that, 14.1 MB up and 11.3 MB down, against 15.1 MB and 5.2 MB with the
earlier parameter set **[derived]**.

## 6. Tables

OnionPIR tables come in two forms.

**Raw tables** are part of the database. The attested builder produces and
binds them, and `tools/db-builder` produces the same bytes for development
databases **[measured]** (§7):

| File | Content |
| --- | --- |
| `onion_packed_entries.bin` | CHUNK table: `E` entries of 7680 bytes, each 7424 bytes of packed UTXO data and its Merkle path |
| `onion_chunk_cuckoo.bin` | per group, the entry of every CHUNK bin |
| `onion_index_bins.bin` | INDEX table: 75 groups of bins of 7680 bytes, each 494 slots of 15 bytes, 14 bytes of padding and its Merkle path |
| `onion_index_meta.bin` | INDEX geometry and seeds, chain anchor |
| `merkle_onion_tree_tops.bin`, `merkle_onion_roots.bin`, `merkle_onion_root.bin` | the level-8 nodes of the 76 Merkle trees, the 75 INDEX roots and the CHUNK root, the super-root |

The last 256 bytes of every INDEX bin and packed entry hold its Merkle
path: the sibling hashes of the bottom 8 levels of a binary tree, one tree
per INDEX group and one over all packed entries. `gen_4_build_merkle_onion`
writes the paths into the two tables in place. There are no files of bin
hashes or sibling rows, and no sibling tables to derive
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
| `DERIVED.toml` | `params_id` and the SHA-256 of the three raw inputs (`onion_index_bins.bin`, `onion_index_meta.bin`, `onion_packed_entries.bin`) and the two tables |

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
cores, 64 GB) with macOS, release builds, 2026-12-10, unless a row or a
subsection names another machine or date. Production runs on x86 with HEXL;
the figures of `pir1` are from that machine.

The database of 2026-12-10 was the DB V2 generation of mainnet height
976083. Its batch was 460 queries: 150 INDEX, 80 CHUNK and 230 Merkle
sibling queries. Figures of the DB V3 database of the same height are from
the runs recorded in [`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §3.4 and §5.

### Library, one thread

Group 0 of the INDEX and CHUNK tables of the DB V2 database of mainnet
height 976083, 20 queries each. Measured before the first-dimension kernel of `a4de5ba` was blocked;
that change raised first-dimension throughput on a 3 GB table from 609 to
713 MB/s.

| | Before | Now |
| --- | ---: | ---: |
| One INDEX query | 0.395 s | 0.353 s |
| One CHUNK query | 0.478 s | 0.500 s |
| One 60-address DB V2 batch (460 queries), summed | 127.7 core-seconds | 108.2 core-seconds |

The 150 INDEX and 80 CHUNK queries of that batch are 93.0 of the 108.2
core-seconds **[derived]** (150 × 0.353 + 80 × 0.500). A DB V3 batch is
those 230 queries alone, on tables 3.5% larger.

### Server and clients

The first two columns are the runs of 2026-12-10 on DB V2: mainnet height
976083, built by the attested builder's snapshot pipeline with 7680-byte
bins; tables derived by `onion_prepare`; `unified_server` on 127.0.0.1; 300
script hashes that are in the database and 120 that are not, in batches of
60. "Before" is the production generation of the same height with the
earlier parameter set, same machine, same script hashes. The third column
is the DB V3 database of the same height.

| | Before (`N=2048`, 3328 B, DB V2) | `N=4096`, 7680 B, DB V2 | `N=4096`, 7680 B, DB V3 |
| --- | ---: | ---: | ---: |
| FHE queries per batch | 460 | 460 | 230 |
| Wall time of a batch, Rust client | 15.0 to 16.4 s | 7.4 to 8.3 s | not measured on this machine (26.9 s on `pir1`, below) |
| Bytes sent per batch | 15,078,850 | 14,147,810 | 7,073,896 |
| Bytes received per batch | 7,563,338 | 11,766,218 | 5,653,416 |
| Merkle tree-tops in those bytes | 2,380,018 (fetched twice) | 459,378 (fetched twice) | none; 99,225 once per connection and database |
| Key registration, once per connection and database | 3,145,873 bytes | 3,625,037 bytes | 3,625,037 bytes |
| Server CPU time per batch | not measured | 141 core-seconds | not measured on this machine (310.7 CPU-s on `pir1`, below) |
| Largest decryption noise over the failure threshold | 63% (2,280 decryptions) | 35.6% (2,279 decryptions) | not measured |
| NTT-form tables | 29,634,980,756 bytes | 24,803,093,396 bytes (`3a77e28` min-cost shape; `24,892,222,356` at `fst_dim=128`) | 25,408,507,476 bytes |

In the DB V2 runs all 420 lookups returned what the database holds (300
found, 120 absent) with every Merkle proof verified. The first batch of a
connection takes about 3.5 s longer: key generation and registration. The
"before" time is that of the last three of that run's seven batches; its
first four took 20.6 to 39.9 s, for a reason that was not investigated. The
"before" bytes are a wire profile recorded against the production server of
that time; the recording is no longer in the repository. Both DB V2 byte
counts include the Merkle tree-tops, which the clients of these runs fetched
twice with every batch. Later DB V2 clients kept the tree-tops for the
connection and fetched them once (229,689 bytes).

The DB V3 bytes are the wire profile in
`web/test/fixtures/onion_corpus.json`, recorded by the Rust client against
the production server: a query that finds nothing is six rounds, the server
info (5 bytes sent, 24,214 received), the database catalog (5 and 100), the
key registration (3,625,037 and 5), one INDEX round of 150 queries
(4,613,408 and 3,687,008), one CHUNK round of 80 queries (2,460,488 and
1,966,408), and the tree-top fetch (5 and 99,225). No sibling round follows:
the client checks each bin against the path it carries. A batch is the INDEX
and the CHUNK round. A local server on the M2 Ultra gave the same bytes in
both rounds, with every result verified
([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §3.4).

The browser client was run on the DB V2 database in headless Chrome 158:
the page's TypeScript client and the WASM artifact of this change, under the
page's Content-Security-Policy, over the hybrid X25519 + ML-KEM-768 channel.
Two batches of 60 script hashes (460 queries each) returned the same UTXOs
as the Rust client (equal digests over txid, output index and amount), with
the same number of bytes sent and received in every round, in 9.2 to 9.8 s
per batch including key generation.

### Tables

A row that names no format was measured on the DB V2 tables of 2026-12-10.

| | |
| --- | --- |
| `onion_prepare` on the whole database | DB V3: 75 s on Apple M2 Ultra, 91.6 s on `pir1` (Intel Core i7-8700 + HEXL 1.2.6). DB V2: 74–82 s on Apple M2 Ultra, 90.9 s on `pir1` (49.8 s of it hashing for `DERIVED.toml`) |
| Its peak memory footprint | 4.6 GB |
| Shared CHUNK store / INDEX tables | DB V3: 13,808,631,808 / 11,599,875,668 bytes. DB V2: 13,340,016,640 / 11,206,659,668 bytes, and 256,417,088 bytes of sibling tables (`3a77e28` min-cost shape) |
| Three runs, with two implementations of the store writer | the same `DERIVED.toml`, so the same tables |
| Server start | 67.9 s with table hashes checked, 29.1 s with `--onion-skip-table-hashes` (38.2 s on `pir1`) |
| `tools/db-builder` against the attested builder, DB V3 | the seven raw OnionPIR files are byte-identical; the attested builder's build on `pir1` (Linux x86_64) has the 20 `server-db` files and the derived tables of the `tools/db-builder` build on macOS arm64, hash for hash |
| A derived directory of another database | the server refuses to start and names the differing raw file |

The attested builder's DB V2 build took 2,110 s with an output peak of
41.84 GB. With 3328-byte bins and the NTT step inside the builder (2026-11)
the same snapshot took 2,717 s and peaked at 60.34 GB. Its DB V3 build of
the same snapshot was run on other machines: 2,718 s on `pir1` at `nice 19`,
and 3,607 s in the SEV-SNP producer VM (4 vCPUs)
([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §3.4, §5.2).

### Production reference machine (`pir1`: Intel Core i7-8700, 6 cores / 12 threads, Intel HEXL 1.2.6)

**DB V2, 2026-12-10.** Measured against an isolated `unified_server` serving
the DB V2 database of mainnet 976083 at 7680 bytes (`3a77e28` min-cost
shapes: INDEX `80 × 57, dims=7`, CHUNK `128 × 128, dims=8`, INDEX sibling
`19 × 1, dims=1`, DATA sibling `16 × 5, dims=4`), three repetitions per
metered opcode (`/proc/<pid>/stat` total CPU across all threads)
**[measured]**. The two sibling requests, `0x53` and `0x55`, are those of
DB V2; they are removed from the protocol:

| Metered request | 2026-09 (`N=2048`, 3328 B) | 2026-12-10 (`N=4096`, 7680 B + HEXL) | Wall time on `pir1` |
| --- | ---: | ---: | ---: |
| Key registration (`0x50`) | 200 CPU-ms | 33.3 CPU-ms | 25.2–68.9 ms |
| INDEX round (`0x51`, 150 queries) | 197,000 CPU-ms | 83,863 CPU-ms | 7.47 s |
| CHUNK round (`0x52`, 80 shared-store queries) | 403,000 CPU-ms | 214,923 CPU-ms | 18.36 s |
| INDEX sibling round (`0x53`, 75 queries; DB V2 only) | 21,000 CPU-ms | 3,993 CPU-ms | 0.37 s |
| DATA sibling round (`0x55`, 80 queries; DB V2 only) | 21,000 CPU-ms | 11,120 CPU-ms | 0.99 s |
| Full 60-address DB V2 batch (460 queries: `0x51 + 0x52 + 2×0x53 + 0x55`) | 664,000 CPU-ms (~55 s wall) | **317,927 CPU-ms** | **27.6 s** |

`Calibration::PIR1_2026_12` in `crates/trust/pir-credit/src/gas.rs` is fitted
to the INDEX and CHUNK rows (`onion_index_ms_per_gb = 7,500`,
`onion_chunk_ms_per_gb = 16,100`). The sibling rounds had a gas operation of
their own, fitted to the two sibling rows (6,400 CPU-ms per round); it is
removed with the requests. Linking Intel HEXL 1.2.6 on `pir1` is 3.1× to
4.3× faster per query than the scalar portable shim on the same i7-8700
(`scripts/install_hexl.sh`).

**DB V3, 2026-12-12.** The DB V3 tables of the same height are 3.5% larger:
an INDEX group is `80 × 59, dims=7` (4,720 plaintexts for 4,676 bins, which
is what the size of `onion_index_all.bin` gives), and a CHUNK group of
16,909 bins is `144 × 118, dims=8` **[derived]** from
`utils::calculate_db_shape` of the fork. The calibration gives 86,999 CPU-ms
for the INDEX round and 222,319 for the CHUNK round, 309,318 per batch
**[derived]**. Measured on `pir1` with one server process and four
constant-shape batches on a connection against each database
([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §3.4) **[measured]**:

| Full 60-address batch, mean of batches 2 to 4 | DB V2 (460 queries) | DB V3 (230 queries) |
| --- | ---: | ---: |
| Server CPU | 320,127 CPU-ms | 310,677 CPU-ms (-3.0%) |
| Wall time | 28.0 s | 26.9 s |

Dropping the sibling rounds saves more CPU than the larger tables cost. The
gas model is within 0.7% of both measurements.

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
  deviations (§4); the noise margin on DB V3 table shapes, where every
  result verified but the margin was not measured (§4); and a multi-GB DB V3
  delta generation at 7680 bytes, since no mainnet DB V3 delta has been
  built ([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §5.5).

## 9. Rollout

The parameter set is in production: every production host serves the DB V3
snapshot of mainnet 976083, whose bins are 7680 bytes, and
`web/src/attest-pin.ts` pins `onionEntrySize: 7_680`
([`DB_V3_DESIGN.md`](./DB_V3_DESIGN.md) §5).

The change could not be deployed on its own, because the database, its
attested proofs and the pins described 3328-byte bins. A change of the bin
size takes the same steps again:

1. A fork revision that stays reachable from `OnionPIRv2-fork/main`. The
   pinned `3a77e28` came from `OnionPIRv2-fork#11`; merging such a pull
   request with a merge commit (`--merge`) keeps the pinned revision
   reachable.
2. An attested-builder commit that writes the new bins, pinned in
   `scripts/build_uki_attested_builder_tier3.sh` (now `8611f3fd`), and a
   builder UKI built from it. The builder scripts are measured, so the image
   measurement changes.
3. The snapshot generation rebuilt in the TEE. The builder writes raw
   OnionPIR tables only.
4. The new proofs published and `web/src/attest-pin.ts` re-pinned
   (`onionEntrySize`, roots, measurement, server pins).
5. On every OnionPIR host: Intel HEXL 1.2.6 (`scripts/install_hexl.sh`),
   `onion_prepare` on each `server-db`, then the new `unified_server`. The
   web client is deployed immediately afterwards: clients and servers of two
   wire formats do not interoperate.
6. `web/test/fixtures/onion_corpus.json` recorded again against the
   production server (the `onion_leakage_dump` example of `pir-sdk-client`).
