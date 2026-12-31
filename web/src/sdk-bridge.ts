/**
 * Loads `pir-sdk-wasm` and types the parts of its surface the web client
 * calls.
 */

// ─── WASM module type ───────────────────────────────────────────────────────

interface PirSdkWasm {
  WasmDatabaseCatalog: {
    fromJson(json: any): WasmDatabaseCatalog;
  };
  // Native-WASM ORAM client — single-server TEE backend. Constructed
  // with one attested query server URL. Returns decoded direct-entry
  // ORAM query results from `queryBatch`.
  WasmOramClient: {
    new(serverUrl: string): WasmOramClient;
  };
  /** Same-socket attestation and encrypted framing for the standalone
   * C++/SEAL OnionPIR browser client. */
  WasmStandaloneSecureChannelV1: {
    new(): WasmStandaloneSecureChannelV1;
  };
  /** The same bridge for the hybrid X25519 + ML-KEM-768 channel. */
  WasmStandaloneSecureChannelV2: {
    new(): WasmStandaloneSecureChannelV2;
  };
  /**
   * Constructor for [`WasmPolicyRequirements`] used by
   * `WasmAttestVerification.verifyFull`. `new sdk.WasmPolicyRequirements()`
   * returns the strict production defaults; mutate via setters.
   */
  WasmPolicyRequirements: {
    new(): WasmPolicyRequirements;
  };
  /**
   * Verify a standalone SEV-SNP report plus PEM ARK/ASK/VCEK chain using
   * the same Rust verifier as live runtime attestation. Used for static
   * database-authenticity proof artifacts.
   */
  verifyRawSnpReport(
    reportBytes: Uint8Array,
    arkPem: string,
    askPem: string,
    vcekPem: string,
    expectedArkFingerprint: Uint8Array | null,
    policy: WasmPolicyRequirements,
  ): void;
  /**
   * Parse + verify a raw RESP_ANNOUNCE wire payload (the response frame
   * starting at the variant byte) into a `WasmAnnounceVerification`,
   * running the in-bundle chain check. Throws on a wire-format violation
   * or a server `RESP_ERROR` envelope (e.g. "announce not configured").
   *
   * For transports that don't go through `WasmOramClient` — the
   * standalone `OnionPirWebClient` does its own REQ_ANNOUNCE round-trip
   * and hands the response bytes here, reusing the exact Rust parsing +
   * chain verification. Mirrors
   * `pir_sdk_client::announce::parse_announce_response`.
   */
  verifyAnnounceResponse(respPayload: Uint8Array): WasmAnnounceVerification;
  /** V2 proof verifier used by the standalone OnionPIR client. */
  verifyDatabaseProofV2Response(
    responseFrame: Uint8Array,
    catalog: WasmDatabaseCatalog,
    expectedDbId: number,
    expectedParamsHashHex?: string | null,
    allowedBuilderBinarySha256Hex?: string | null,
    allowedBuilderGitCommit?: string | null,
  ): WasmDatabaseProof;
  /** The 16 exact NIP-01 `REQ` messages of a full directory catalog read. */
  directoryCatalogRequestsV1(directoryPubkey: Uint8Array): string[];
  /**
   * Verify complete relay views of the directory catalog (`relaysJson`: one
   * array of raw `EVENT` messages per relay) against the pinned key,
   * `nowUnix` and the stored rollback floors (`stateJson`). Returns the
   * catalog JSON with the advanced floors; see `nostr-directory.ts`.
   */
  verifyDirectoryCatalogV1(
    relaysJson: string,
    stateJson: string | undefined,
    directoryPubkey: Uint8Array,
    nowUnix: bigint,
  ): string;
}

interface WasmDatabaseCatalog {
  free(): void;
  toJson(): any;
}

/**
 * JS-visible result of a `WasmOramClient.attest()` call. Mirrors the Rust struct
 * `pir_sdk_wasm::WasmAttestVerification`.
 *
 * Use the `serverStaticPub` getter (raw 32 bytes) as input to
 * `upgradeToSecureChannel`.
 */
export interface WasmAttestVerification {
  free(): void;
  /** 32-byte client nonce sent in REQ_ATTEST, hex-encoded. */
  readonly nonceHex: string;
  /** SEV-SNP REPORT_DATA binding status. One of:
   * `'noSevHost'` | `'reportDataMatch'` | `'reportDataMismatch'` | `'malformedReport'`. */
  readonly sevStatus: string;
  /** SHA-256 of the running `unified_server` binary, hex-encoded.
   *  Only trustworthy if `sevStatus === 'reportDataMatch'`. */
  readonly binarySha256Hex: string;
  /** Raw 32-byte X25519 channel pubkey. Pass directly to
   *  `upgradeToSecureChannel`. All-zero if the server hasn't enabled
   *  the encrypted channel yet. */
  readonly serverStaticPub: Uint8Array;
  /** Hex-encoded form of `serverStaticPub` for display / cross-check. */
  readonly serverStaticPubHex: string;
  /** The server's ML-KEM-768 encapsulation key (1184 bytes) when this is a
   *  hybrid attestation (`attestV3`), whose REPORT_DATA binds it too;
   *  `undefined` on a classical one. Pass it to `upgradeToSecureChannelV2`
   *  next to `serverStaticPub`. */
  readonly serverStaticKemEk: Uint8Array | undefined;
  /** Git rev baked into the running server binary. */
  readonly gitRev: string;
  /** Per-DB manifest roots in db_id order, each as 64-char hex. */
  readonly manifestRootsHex: string[];
  /** Raw signed SEV-SNP attestation report bytes (~1184 for v5).
   *  Empty if not on a SEV-SNP host. */
  readonly sevSnpReport: Uint8Array;
  /** Hex-encoded launch MEASUREMENT — the 48-byte hash AMD's PSP
   *  signs into every SEV-SNP report, covering OVMF + the loaded
   *  UKI bytes (kernel + initramfs + cmdline). Empty string when
   *  the server isn't on a SEV-SNP host. Compare against an
   *  operator-published value to detect substitution of the
   *  running stack. */
  readonly launchMeasurementHex: string;

  /** Raw PEM bytes of the AMD ARK (Root Key) cert, as bundled by
   *  the server. Empty if `--vcek-dir` wasn't configured server-
   *  side. */
  readonly arkPem: Uint8Array;
  /** Raw PEM bytes of the AMD ASK (per-family Signing Key) cert.
   *  Empty if not bundled. */
  readonly askPem: Uint8Array;
  /** Raw PEM bytes of the per-chip VCEK cert. Empty if not bundled. */
  readonly vcekPem: Uint8Array;
  /** True when all three cert PEMs are non-empty. */
  readonly hasVcekChain: boolean;

  /**
   * Verify the AMD chain (ARK fingerprint against the pin when one is
   * passed; ARK→ASK→VCEK) and the report signature, plus the policy
   * assertions captured in `policy` — VMPL ceiling,
   * `debug_allowed` / `migrate_ma_allowed` / `single_socket_required`
   * bits, TCB monotonicity (`reported_tcb ≤ committed_tcb`) + optional
   * minimum TCB, optional MEASUREMENT / family_id / image_id pins.
   *
   * Throws on the FIRST failing step. Caller can detect which step
   * failed by inspecting the error message ("chain: …", "report-sig: …",
   * "policy: …").
   */
  verifyFull(
    expectedArkFingerprint: Uint8Array | null,
    policy: WasmPolicyRequirements,
  ): void;
}

/** Opaque one-shot attestation-bound X25519/AEAD state. Secrets and sequence
 * counters remain in Rust/WASM; JS only transports canonical frames. */
export interface WasmStandaloneSecureChannelV1 {
  free(): void;
  attestRequest(): Uint8Array;
  verifyAttestation(responseFrame: Uint8Array): WasmAttestVerification;
  handshakeRequest(): Uint8Array;
  completeHandshake(responseFrame: Uint8Array, serverStaticPub: Uint8Array): void;
  sealFrame(frame: Uint8Array): Uint8Array;
  openFrame(frame: Uint8Array): Uint8Array;
}

/** The hybrid X25519 + ML-KEM-768 counterpart of
 * `WasmStandaloneSecureChannelV1`: `REQ_ATTEST_V3`, then `REQ_HANDSHAKE_V2`. */
export interface WasmStandaloneSecureChannelV2 {
  free(): void;
  attestRequest(): Uint8Array;
  /** `undefined` when the server answered with an error frame: it has no
   *  hybrid channel, and a `WasmStandaloneSecureChannelV1` can run on the
   *  same socket instead. */
  verifyAttestation(responseFrame: Uint8Array): WasmAttestVerification | undefined;
  /** Takes the attestation's `serverStaticPub` and `serverStaticKemEk`. */
  handshakeRequest(serverStaticPub: Uint8Array, serverStaticKemEk: Uint8Array): Uint8Array;
  completeHandshake(responseFrame: Uint8Array): void;
  sealFrame(frame: Uint8Array): Uint8Array;
  openFrame(frame: Uint8Array): Uint8Array;
}

/**
 * Policy requirements for [`WasmAttestVerification.verifyFull`].
 *
 * Constructed via `new sdk.WasmPolicyRequirements()` for strict
 * production defaults: VMPL 0, no debug, no MA migration, TCB-
 * monotonic, no pinned MEASUREMENT/family_id/image_id. Mutate via the
 * setters to relax (e.g. enabling debug for a local test rig) or to
 * pin MEASUREMENT.
 */
export interface WasmPolicyRequirements {
  free(): void;
  /** Raise the VMPL ceiling. Production wants 0. */
  setMaxVmpl(v: number): void;
  /** Permit guests with `policy.debug_allowed` set. Production: false. */
  setAllowDebug(v: boolean): void;
  /** Permit guests with `policy.migrate_ma_allowed` set. Production: false. */
  setAllowMigrateMa(v: boolean): void;
  /** Require `policy.single_socket_required`. Off by default. */
  setRequireSingleSocket(v: boolean): void;
  /** Require every SVN of `reported_tcb` to reach these values; `fmc`
   * only for generations that report one (Turin). */
  setMinTcb(bootloader: number, tee: number, snp: number, microcode: number, fmc?: number): void;
  /** Require `platform_info.alias_check_complete` (bit 5). Off by default. */
  setRequireAliasCheckComplete(v: boolean): void;
  /** Bits required in both the launch and current mitigation vector. 0 = off. */
  setRequiredMitVectorBits(bits: number): void;
  /** Pin the expected MEASUREMENT (must be exactly 48 bytes). */
  setExpectedMeasurement(bytes: Uint8Array): void;
  /** Pin the expected family_id (16 bytes). */
  setExpectedFamilyId(bytes: Uint8Array): void;
  /** Pin the expected image_id (16 bytes). */
  setExpectedImageId(bytes: Uint8Array): void;
}

/**
 * JS-visible result of a `WasmOramClient.announce()` call. Mirrors
 * `pir_sdk_wasm::WasmAnnounceVerification`. Carries the parsed
 * operator-signed bundle; the caller layers verification:
 *   - `checkPinnedOperator(pin, now)` — operator pubkey match + cert
 *     signature + validity + in-bundle chain check (do NOT settle for a
 *     bare `operatorPubkeyHex` string-compare — it misses the signature),
 *   - `checkChannelBinding(expected)` — `channelPub` equals the attested
 *     `serverStaticPub` the channel handshook against.
 * Both throw on failure. `i64` fields surface as `bigint` (wasm-bindgen).
 */
export interface WasmAnnounceVerification {
  readonly serverId: string;
  readonly operatorPubkeyHex: string;
  readonly identityPubkeyHex: string;
  readonly channelPub: Uint8Array;
  readonly channelPubHex: string;
  readonly binarySha256Hex: string;
  readonly gitRev: string;
  readonly validFrom: bigint;
  readonly validUntil: bigint;
  readonly issuedAt: bigint;
  readonly chainVerified: boolean;
  readonly chainError: string;
  /** Operator pubkey match + `cert.verify()` signature + validity
   *  (skipped when `nowUnixSeconds === 0n`) + chain check. Throws on
   *  failure. */
  checkPinnedOperator(pinnedOperatorPubkey: Uint8Array, nowUnixSeconds: bigint): void;
  /** `channelPub === expectedChannelPub` (32 bytes). Throws on mismatch. */
  checkChannelBinding(expectedChannelPub: Uint8Array): void;
  /** Replay/staleness guard on `issuedAt`: throws if older than
   *  `maxAgeSeconds` before `now` (stale) or >300s after it (future).
   *  `issuedAt` is the server's boot time, so keep `maxAgeSeconds`
   *  generous; `0n` skips the staleness arm, `nowUnixSeconds === 0n`
   *  skips entirely. */
  checkFreshness(nowUnixSeconds: bigint, maxAgeSeconds: bigint): void;
  free(): void;
}

export interface WasmDatabaseProof {
  free(): void;
  readonly dbId: number;
  /** SHA-256 of the verified server database MANIFEST.toml bytes. */
  readonly manifestRootHex?: string;
  readonly buildKind: 'snapshot' | 'delta' | string;
  readonly fromHeight: number;
  readonly fromBlockHashHex: string;
  readonly height: number;
  readonly blockHashHex: string;
  readonly muhashHex: string;
  readonly onionSuperRootHex: string;
  readonly paramsHashHex: string;
  readonly networkMagicHex: string;
  readonly builderBinarySha256Hex: string;
  readonly builderGitCommit: string;
  readonly onionEntrySize: number;
  readonly proofVersion?: number;
  readonly onionTotalPackedEntries?: number;
  readonly onionIndexBinsPerTable?: number;
  readonly onionChunkBinsPerTable?: number;
  readonly onionIndexSlotsPerBin?: number;
  readonly onionIndexSlotSize?: number;
  toJson(): any;
}

/**
 * Native-WASM ORAM client. See `crates/sdk/wasm/src/client/oram.rs::WasmOramClient`.
 *
 * This is the direct TEE backend surface: one server connection, one
 * attestation/channel upgrade, then fixed-budget server-side ORAM lookup.
 * `queryBatch` returns plain `QueryResult` JSON objects or `null`.
 * `queryBatchPadded` sends the same real script hashes padded with explicit
 * empty slots inside the TEE ORAM request, and returns only real results.
 */
export interface WasmOramClient {
  free(): void;
  readonly isConnected: boolean;
  connect(): Promise<void>;
  /** Connect to the ORAM server through an Iroh public relay ticket. */
  connectIroh(ticket: string): Promise<void>;
  disconnect(): Promise<void>;
  attest(): Promise<WasmAttestVerification>;
  /** Hybrid counterpart of `attest` (`REQ_ATTEST_V3`). */
  attestV3(): Promise<WasmAttestVerification | undefined>;
  announce(): Promise<WasmAnnounceVerification>;
  /** Pay the server's metered frames from `provider` when it requires credits. */
  enableCredits(provider: (credits: number) => unknown): Promise<string>;
  /** Present an operator-issued API key. */
  presentApiKey(key: string): Promise<void>;
  upgradeToSecureChannel(serverStaticPub: Uint8Array): Promise<void>;
  /** Hybrid upgrade with the two keys of the `attestV3` result. */
  upgradeToSecureChannelV2(serverStaticPub: Uint8Array, serverStaticKemEk: Uint8Array): Promise<void>;
  fetchCatalog(): Promise<WasmDatabaseCatalog>;
  verifyDatabaseProof(
    dbId: number,
    expectedParamsHashHex?: string | null,
    allowedBuilderBinarySha256Hex?: string | null,
    allowedBuilderGitCommit?: string | null,
  ): Promise<WasmDatabaseProof>;
  installVerifiedDatabaseProof(proof: WasmDatabaseProof): void;
  queryBatch(scriptHashes: Uint8Array, dbId: number): Promise<any[]>;
  queryBatchPadded(scriptHashes: Uint8Array, dbId: number, paddedSlots: number): Promise<any[]>;
}

export interface WasmQueryResult {
  free(): void;
  readonly entryCount: number;
  readonly totalBalance: bigint;
  readonly isWhale: boolean;
  /** Native per-result Merkle verdict. */
  readonly merkleVerified: boolean;
  /** Returns `{txid: hexString, vout, amountSats}` or `null`. */
  getEntry(index: number): any;
  /** The CHUNK bins fetched for this result. */
  chunkBins(): any;
  /** Raw chunk bytes for delta-database queries, else `undefined`. */
  rawChunkData(): Uint8Array | undefined;
}

// ─── State ──────────────────────────────────────────────────────────────────

let sdkWasm: PirSdkWasm | null = null;
let sdkInitPromise: Promise<boolean> | null = null;

// ─── Initialization ─────────────────────────────────────────────────────────

/**
 * Initialize the PIR SDK WASM module.
 * Returns true if successful, false if WASM is not available.
 */
export async function initSdkWasm(): Promise<boolean> {
  if (sdkWasm) return true;
  if (sdkInitPromise) return sdkInitPromise;

  sdkInitPromise = (async () => {
    try {
      // Dynamic import - the bundler resolves the WASM package
      // @ts-ignore - pir-sdk-wasm may not be installed
      const mod = await import('pir-sdk-wasm');
      // wasm-pack generates a default export that initializes the module
      if (typeof (mod as any).default === 'function') {
        await (mod as any).default();
      }
      sdkWasm = mod as unknown as PirSdkWasm;
      console.log('[PIR-SDK] WASM module loaded successfully');
      return true;
    } catch (e) {
      console.warn('[PIR-SDK] Failed to load WASM module:', e);
      return false;
    }
  })();

  return sdkInitPromise;
}

/**
 * Check if SDK WASM is loaded and ready.
 */
export function isSdkWasmReady(): boolean {
  return sdkWasm !== null;
}

/**
 * Return the loaded `PirSdkWasm` module, throwing if `initSdkWasm()` has
 * not resolved yet.
 */
export function requireSdkWasm(): PirSdkWasm {
  if (!sdkWasm) {
    throw new Error(
      '[PIR-SDK] WASM module required. Call initSdkWasm() at app startup.',
    );
  }
  return sdkWasm;
}

// Re-export the adapter-facing interface types.
export type { WasmDatabaseCatalog };
