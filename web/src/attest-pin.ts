import { bytesToHex } from './hash.js';
import type { WasmPolicyRequirements } from './sdk-bridge.js';
import type { DatabaseProofPin } from './db-proof.js';

/**
 * Operator-pinned 32-byte SHA-256 fingerprint of the AMD Turin-family ARK
 * (Root Key) certificate, as hex. Same value as the Rust constant
 * `pir-attest-verify::TURIN_ARK_FINGERPRINT_SHA256`.
 *
 * Pinned 2026-05-03 by the operator from the Turin family ARK at
 * https://kdsintf.amd.com/vcek/v1/Turin/cert_chain (second PEM block).
 *
 * To rotate (very rare — AMD ARKs have ~25-year validity):
 *   1. Re-fetch cert_chain.pem from AMD KDS.
 *   2. Run on the operator's laptop:
 *        # Split, then SHA-256 the ARK DER:
 *        csplit -z -f cert_ -b "%d.pem" cert_chain.pem '/-----BEGIN CERT/' '{*}'
 *        openssl x509 -in cert_1.pem -outform DER | sha256sum
 *   3. Replace the hex below and the Rust constant.
 *
 * Same fingerprint applies to all Turin-family chips. Other generations
 * have their own ARK and pin (Milan: [`AMD_MILAN_ARK_FINGERPRINT_HEX`]).
 */
export const AMD_TURIN_ARK_FINGERPRINT_HEX =
  '1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a';

/**
 * The AMD Milan-family ARK fingerprint, for SEV hosts on Milan (EPYC 7003).
 * Pinned 2026-10-02 from https://kdsintf.amd.com/vcek/v1/Milan/cert_chain
 * (second PEM block, CN=ARK-Milan) for the VPSBG Direct ORAM host (EPYC
 * 7713P). Same role and rotation steps as the Turin pin above (Rust:
 * `pir-attest-verify::MILAN_ARK_FINGERPRINT_SHA256`). Reports chained to it
 * must also meet [`AMD_MILAN_SEV_SNP_FLOOR`].
 */
export const AMD_MILAN_ARK_FINGERPRINT_HEX =
  '69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd';

function arkHexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Bytes of [`AMD_TURIN_ARK_FINGERPRINT_HEX`]. */
export const AMD_TURIN_ARK_FINGERPRINT: Uint8Array = arkHexToBytes(AMD_TURIN_ARK_FINGERPRINT_HEX);

/** Bytes of [`AMD_MILAN_ARK_FINGERPRINT_HEX`]. */
export const AMD_MILAN_ARK_FINGERPRINT: Uint8Array = arkHexToBytes(AMD_MILAN_ARK_FINGERPRINT_HEX);

/**
 * The TCB floor and platform checks every report chained to the Milan ARK
 * must pass ([`applySevSnpPlatformFloor`]). Zen 3 has more public SEV-SNP
 * attacks than Turin, each fixed by microcode or firmware.
 *
 * - `minTcb`: VPSBG server 26939's reported TCB, checked 2026-10-02. On
 *   2026-10-12 no Milan bulletin asks for more: it meets the TCB of every
 *   Milan fix in AMD-SB-3005, 3015, 3016, 3019, 3020, 3023, 3027, 3029 and
 *   3033. The microcode value is a Milan (B1) one; a Milan-X host reports a
 *   lower microcode SVN and would fail.
 * - `requireAliasCheckComplete`: platform_info bit 5, for AMD-SB-3015/3033.
 * - `requiredMitVectorBits`: mitigation-vector bit 1, for AMD-SB-3020, and
 *   bit 2, for AMD-SB-3016 (IOMMU write buffer), whose other half is a host
 *   kernel fix. Server 26939 did not set bit 2 on 2026-10-12 (vectors 0xb);
 *   VPSBG's host kernel update of 2026-10-23 set it (launch and current
 *   vectors 0xf on 2026-10-24), so the floor requires it since then.
 *
 * A report cannot show fixes that ship only in platform firmware
 * (AMD-SB-3030) or protect against physical attacks (AMD-SB-3028/3032).
 * Raise the floor after AMD publishes a new Milan fix.
 */
export const AMD_MILAN_SEV_SNP_FLOOR = {
  minTcb: { bootloader: 4, tee: 0, snp: 29, microcode: 222 },
  requireAliasCheckComplete: true,
  requiredMitVectorBits: 0b110,
} as const;

/**
 * Apply the TCB floor for the generation `arkFingerprint` pins: Milan gets
 * [`AMD_MILAN_SEV_SNP_FLOOR`]; Turin keeps the default policy. Call it on
 * the policy passed to every `verifyFull` with that fingerprint.
 */
export function applySevSnpPlatformFloor(
  policy: Pick<
    WasmPolicyRequirements,
    'setMinTcb' | 'setRequireAliasCheckComplete' | 'setRequiredMitVectorBits'
  >,
  arkFingerprint: Uint8Array | null | undefined,
): void {
  if (!arkFingerprint || bytesToHex(arkFingerprint) !== AMD_MILAN_ARK_FINGERPRINT_HEX) return;
  const { bootloader, tee, snp, microcode } = AMD_MILAN_SEV_SNP_FLOOR.minTcb;
  policy.setMinTcb(bootloader, tee, snp, microcode);
  policy.setRequireAliasCheckComplete(AMD_MILAN_SEV_SNP_FLOOR.requireAliasCheckComplete);
  policy.setRequiredMitVectorBits(AMD_MILAN_SEV_SNP_FLOOR.requiredMitVectorBits);
}

/**
 * Per-server build-time pins for values the SEV-SNP report surfaces.
 * Defense in depth on top of the ARK chain validation: even with a
 * verified chain, mismatches on these self-reported (but in Tier 3
 * MEASUREMENT-covered) values set the state to `'mismatch'`, which the
 * adapter reports.
 *
 * - `measurementHex`: 96-char hex (48 bytes) — the launch
 *   MEASUREMENT AMD's PSP signs into every report. For Tier 3 this
 *   covers OVMF + UKI bytes (kernel + initramfs + cmdline) and
 *   therefore the unified_server binary itself, since it lives
 *   inside the initramfs. Any binary substitution flips this value.
 * - `binarySha256Hex`: 64-char hex — SHA-256 of the running
 *   unified_server binary, server-self-reported. Cross-checkable
 *   against MEASUREMENT (transitively, for Tier 3) and against
 *   the cmdline pin (for Slice 2 with bpir-verify hook).
 *
 * This file is the pin catalog. `docs/history/PHASE3_ROADMAP.md` is
 * frozen rationale, not an identity source. Update these fields when
 * a reviewed pir2 UKI republish is accepted (every binary change).
 */
export interface ServerAttestPin {
  measurementHex?: string;
  binarySha256Hex?: string;
  /**
   * A second accepted binary while a host without a TEE switches builds
   * (docs/PRODUCTION_OPERATIONS.md Flow I): the build it runs now, next to
   * the new `binarySha256Hex`. Deploy the pin with both, switch the node
   * whenever, then deploy it again without this field. Leave it unset
   * otherwise; a TEE host's MEASUREMENT pin changes with every build anyway.
   */
  transitionBinarySha256Hex?: string;
  /**
   * Set once the pinned build offers the hybrid X25519 + ML-KEM-768 channel
   * (`REQ_ATTEST_V3`). The client then refuses the connection unless that
   * channel is established, and reports a classical-only answer as a pin
   * mismatch. Without the flag it takes the classical channel from a server
   * that offers no hybrid one, which is also what an intermediary hiding the
   * hybrid channel looks like.
   *
   * DPF and HarmonyPIR upgrade both of their servers together: set the flag
   * on both pins, once both servers run such a build.
   */
  requireHybridChannel?: boolean;
  /** Human-readable description shown in the badge tooltip. */
  description?: string;
}

/**
 * Whether a server reporting `binarySha256Hex` satisfies the binary pin:
 * the pinned build, or the transition build while one is set.
 */
export function pinAcceptsBinary(
  pin: { binarySha256Hex?: string; transitionBinarySha256Hex?: string },
  binarySha256Hex: string,
): boolean {
  const reported = binarySha256Hex.toLowerCase();
  return [pin.binarySha256Hex, pin.transitionBinarySha256Hex].some(
    (accepted) => accepted !== undefined && accepted.trim() !== '' && accepted.toLowerCase() === reported,
  );
}

/**
 * weikeng2.bitcoinpir.org — the Direct ORAM host since 2026-10-02: VPSBG
 * server 26939, an AMD EPYC 7713P (Milan), so its reports chain to the
 * Milan ARK and must meet AMD_MILAN_SEV_SNP_FLOOR. The snapshot-only Tier 3
 * runtime uses kernel 7.0.0-44, with no server identity: a fresh channel key
 * every boot, bound by the report. It runs `oram_server` (Direct ORAM only:
 * the binary links no DPF, HarmonyPIR or OnionPIR engine; the attested root
 * is the tagged ORAM-only root), which builds Direct ORAM from hash-checked
 * in-memory inputs at boot (`oram_server build-direct`) and serves it free
 * on a best-effort lane. It answers the hybrid X25519 + ML-KEM-768 channel
 * (`REQ_ATTEST_V3`).
 */
export const PIR2_TIER3_PIN: ServerAttestPin = {
  // MEASUREMENT is the offline sev-snp-measure prediction for this UKI +
  // pinned OVMF on 4 Milan vCPUs. The runtime binary is `oram_server` of r16,
  // built on pir1 from main a963fbb5 (`--locked --release`, strip
  // --strip-debug, rustc 1.94.1); the measured startup reconstructs db0 from
  // the native 976083 inputs. UKI tier3-20261212T030057Z-7557551ded2c.efi.
  measurementHex:
    'de4feecdde66787ede469ce242f1eb5da1874c81e42d7fd5e81e9f0fa4cc63e2250ed04b6144aeda255c9e19a3b252a5',
  binarySha256Hex:
    'd6e7be3341ba2441c6e662f4074803a12d3cafe88b2aa7b0a6c4f8ddd25a8c33',
  requireHybridChannel: true,
  description: 'weikeng2.bitcoinpir.org (VPSBG server 26939, AMD Milan SEV-SNP, base 976083: Direct ORAM only, best-effort free)',
};

/**
 * bitcoin-pir-weikeng-laptop.chenweikeng.com — the pir2 replacement after VPSBG pir2
 * (PIR2_TIER3_PIN above) was retired on 2026-10-02: a MacBook (macOS arm64),
 * NO TEE. It serves DPF server 1 and the HarmonyPIR query role (Direct ORAM
 * runs on the VPSBG host). As with PIR1_PIN there is no MEASUREMENT; the binary pin is not
 * hardware-backed but detects drift from the operator-published build. The
 * operator-signed identity (server id pir2-macbook-v1, pir2 operator key)
 * is checked too.
 */
export const PIR2_MACBOOK_PIN: ServerAttestPin = {
  // No measurementHex — no SEV on this host.
  // unified_server of r16, built on the MacBook from main a963fbb5 (DB V3
  // with the 8-byte keyed tag) in a clean clone, `--locked --release`, macOS
  // arm64, rustc 1.94.1, without strip. Switched on 2026-12-12; public
  // attest matches this build. Access policy --require-credits --access
  // dpf=best-effort:2 --access harmony=best-effort:2 (unchanged).
  binarySha256Hex:
    '808ff895c982260d29c8975d1898571f7ab236c69b7eb2a8fff7679a42a58bfe',
  requireHybridChannel: true,
  description: 'bitcoin-pir-weikeng-laptop.chenweikeng.com (MacBook, no TEE: DPF server 1 + HarmonyPIR query, DPF and HarmonyPIR best-effort free; operator API keys)',
};

/**
 * weikeng1.bitcoinpir.org — Hetzner Intel host, NO SEV-SNP. The public
 * endpoint is independently keyed and pinned below. No MEASUREMENT to
 * pin (no SEV report). binary_sha256 IS pinnable — the value isn't
 * hardware-backed without SEV, but pinning still detects accidental
 * drift between what the operator claims is deployed and what's
 * actually running.
 */
export const PIR1_PIN: ServerAttestPin = {
  // No measurementHex — Hetzner has no SEV.
  // unified_server of r16 from the pir1 Flow D build of a963fbb5 (OnionPIR D2
  // N=4096 7680-byte bins, Intel HEXL 1.2.6 statically linked, host-derived NTT
  // tables, DB V3 with the 8-byte keyed tag, PIR1_2026_12 gas calibration),
  // `--locked --release` + strip --strip-debug, rustc 1.94.1.
  binarySha256Hex:
    'd628ac6bf00e38c2b8a4bbc45dc938ecffcdb8cf513fc19f29c993410e12c123',
  requireHybridChannel: true,
  description: 'weikeng1.bitcoinpir.org (Hetzner, no SEV, unified_server a963fbb5 + Intel HEXL 1.2.6: DPF best-effort free, HarmonyPIR hints best-effort free up to 1.5M gas/hour, OnionPIR D2 7680 best-effort free up to 3M gas/hour; operator API keys)',
};

/**
 * Production database proof pins.
 *
 * These are not server-binary pins. They are the public chain/database anchor
 * the browser expects the attested-builder proof to reproduce. The live proof
 * must first verify in WASM, then match these exact values before the frontend
 * marks the DB/MuHash binding as verified.
 */
export const DELTA_940611_948454_DB_PROOF_PIN: DatabaseProofPin = {
  dbId: 1,
  buildKind: 'delta',
  fromHeight: 940611,
  height: 948454,
  fromBlockHashHex:
    '000000000000000000002c41243b3d74d135942031ef15f547bca1ce8f85eb99',
  fromMuhashHex:
    'aebb29df12e045ef5279036263aba3b8f8e9e816e05b04a58f57e63b3b25756b',
  blockHashHex:
    '00000000000000000001ef683c02c383315db7e917c69d20f79e05985560a4e4',
  muhashHex:
    'cf4fc1f1dd400622a5b6f39eca7f764a30570c30cc668e04f00e8a3356c2a2ee',
  bucketSuperRootHex:
    'e2ba2eee6788424309a95f771893d5401cc8e3ceec6188dc2708900e211a910a',
  onionSuperRootHex:
    'f86baa3966a61cdcd70d8c0ad9bed233f591806eb351db2ae35ac0192a3fe997',
  paramsHashHex:
    '2b3e488c04433ed8bd293fd3adab72b49bf52346b81160365486d76f9b4d4e39',
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex:
    '34a677847b9be6580385c73f163279c81561772f8d3ad782d0ca08f1c01fad4a',
  builderGitCommit: '01e8db91d76037cd5562fce85c40e832ad156431',
  description:
    'delta_940611_948454: Bitcoin Core MuHash and PIR Merkle roots from the SEV-SNP attested builder',
};

export const MAINNET_948454_ORAM_SOURCE_DB_PROOF_PIN: DatabaseProofPin = {
  dbId: 0,
  buildKind: 'snapshot',
  fromHeight: 0,
  height: 948454,
  fromBlockHashHex:
    '0000000000000000000000000000000000000000000000000000000000000000',
  blockHashHex:
    '00000000000000000001ef683c02c383315db7e917c69d20f79e05985560a4e4',
  muhashHex:
    'cf4fc1f1dd400622a5b6f39eca7f764a30570c30cc668e04f00e8a3356c2a2ee',
  bucketSuperRootHex:
    '45def9b3c191cd28e630dae51f32d3e2f85f4d8ccf38c0712a23136967f2ec0b',
  onionSuperRootHex:
    'e83efa5730c47b94e8e6af09b1cb76a9e006634645fd39c939bd7b8ea554f8b4',
  paramsHashHex:
    'ac364eb24e24ba025e2dcfdd50b9ccf65ffd556488afc076b70b557084c5318e',
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex:
    'd4da29807e806c8a16eec94b86119bd16df7805a66fa4ff1c187a26832a36427',
  builderGitCommit: 'b692aec18b9c20ac92cb9fe22588e96ff96ad27d',
  description:
    'historical mainnet_948454 v1 database roots; retained for DB-proof compatibility, never sufficient for paid ORAM source verification',
};

/** The same verified snapshot database bundle, named for the DPF/Harmony
 * query-root flow rather than its additional use as the direct-ORAM source. */
export const MAINNET_948454_DB_PROOF_PIN: DatabaseProofPin = {
  ...MAINNET_948454_ORAM_SOURCE_DB_PROOF_PIN,
  description:
    'mainnet_948454 full snapshot: Bitcoin Core MuHash and PIR Merkle roots from the SEV-SNP attested builder',
};

export const PRODUCTION_DB_PROOF_PINS: DatabaseProofPin[] = [
  MAINNET_948454_DB_PROOF_PIN,
  DELTA_940611_948454_DB_PROOF_PIN,
];

/** Native snapshot shared by all production backends. */
const MAINNET_976083_DB_PROOF_V2_PIN: DatabaseProofPin = {
  dbId: 0,
  buildKind: 'snapshot',
  fromHeight: 0,
  height: 976083,
  fromBlockHashHex: '0000000000000000000000000000000000000000000000000000000000000000',
  blockHashHex: '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161',
  muhashHex: '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f',
  bucketSuperRootHex: '07ddba5b2d7944232253010ad69ee26860ea80a902dcbae2f10e9748739b7b0e',
  onionSuperRootHex: '84f60536af4904b77fef108c18d465d97532fbbf4f08d20c4c07240bb1937d21',
  paramsHashHex: 'f66729f042bcce7c205056b5dc5fcd766f32191fc95db3f442dd74bcbc228dd4',
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex: '94143bb8c1d06bc3158e8de4f73b6bd134b827a95de60522742299f2a7ffe95b',
  builderGitCommit: '5e9fade73c01b40989204205b494dfc6dfef6efb',
  onionEntrySize: 3_328,
  proofVersion: 2,
  onionTotalPackedEntries: 964_962,
  onionIndexBinsPerTable: 10_452,
  onionChunkBinsPerTable: 38_572,
  onionIndexSlotsPerBin: 221,
  onionIndexSlotSize: 15,
  description: 'mainnet_976083 native full-build v2 snapshot',
};

/** Native 7680-byte OnionPIR D2 snapshot served by pir1 (`mainnet_976083_d2_7680_da75f16_20261211`). */
const MAINNET_976083_7680_DB_PROOF_V2_PIN: DatabaseProofPin = {
  dbId: 0,
  buildKind: 'snapshot',
  fromHeight: 0,
  height: 976083,
  fromBlockHashHex: '0000000000000000000000000000000000000000000000000000000000000000',
  blockHashHex: '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161',
  muhashHex: '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f',
  bucketSuperRootHex: '07ddba5b2d7944232253010ad69ee26860ea80a902dcbae2f10e9748739b7b0e',
  onionSuperRootHex: '55dd99922d035fb9270d14ba04e4b2758e3789b691cd746a3cb07a71a8237287',
  paramsHashHex: 'b364277a0e6651fff69941a3f38fa0ab25cd45764f1310714306adcef3099c3d',
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex: '88be00e3d349d58716be78b64f6715ad88d0a9dbddc7b5454b463082e1f047e6',
  builderGitCommit: 'da75f1612387dc89e155ec723e664989c31a0b6d',
  onionEntrySize: 7_680,
  proofVersion: 2,
  onionTotalPackedEntries: 407_104,
  onionIndexBinsPerTable: 4_512,
  onionChunkBinsPerTable: 16_348,
  onionIndexSlotsPerBin: 512,
  onionIndexSlotSize: 15,
  description: 'mainnet_976083 native full-build v2 snapshot (7680-byte OnionPIR bins)',
};

/** DB V3 snapshot of the same UTXO set, which pir1 serves as db 1 beside the DB V2 one
 * (`mainnet_976083_v3_8611f3f_20261212`): 32-byte script keys, OnionPIR Merkle paths in the bins. */
const MAINNET_976083_V3_DB_PROOF_PIN: DatabaseProofPin = {
  dbId: 1,
  buildKind: 'snapshot',
  fromHeight: 0,
  height: 976083,
  fromBlockHashHex: '0000000000000000000000000000000000000000000000000000000000000000',
  blockHashHex: '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161',
  muhashHex: '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f',
  bucketSuperRootHex: '9235b798d694763f5808a0047089744b314f9f32600123849884e3210eba19de',
  onionSuperRootHex: 'd2bf6b275c969a3e4ee39704f507e1a37088ee8076e4366ad8918bad19cb8102',
  paramsHashHex: '4cd1d27c99946ce2a1fea3e686188b141dde52fd53dc9a47b7f481e1ceeb8723',
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex: 'b1ee513e68a57d5d7c756c4438a4326f3eafccf688c02969a6a361e8f6fa270e',
  builderGitCommit: '8611f3fd774429b6fbe87073b46e365aea1d9152',
  onionEntrySize: 7_680,
  proofVersion: 3,
  onionTotalPackedEntries: 421_405,
  onionIndexBinsPerTable: 4_676,
  onionChunkBinsPerTable: 16_909,
  onionIndexSlotsPerBin: 494,
  onionIndexSlotSize: 15,
  description: 'mainnet_976083 native full-build DB V3 snapshot (7680-byte OnionPIR bins, in-bin Merkle paths)',
};

/** The same DB V3 snapshot where it is a server's only database, db 0. */
const MAINNET_976083_V3_DB0_PROOF_PIN: DatabaseProofPin = { ...MAINNET_976083_V3_DB_PROOF_PIN, dbId: 0 };

// A server lists either the DB V2 snapshot as db 0 with the DB V3 one as db 1,
// or the DB V3 snapshot alone as db 0. `pinsForCatalog` picks, per listed
// database, the pin of its db id and schema, so one list covers both.

/** The database DPF and Harmony query, which both servers of the pair hold: db 0. */
export const PRODUCTION_ONION_DB_PROOF_V2_PINS: DatabaseProofPin[] = [
  MAINNET_976083_7680_DB_PROOF_V2_PIN,
  MAINNET_976083_V3_DB0_PROOF_PIN,
];

/** The databases of pir1 that OnionPIR can query. */
export const PRODUCTION_ONIONPIR_DB_PROOF_PINS: DatabaseProofPin[] = [
  MAINNET_976083_7680_DB_PROOF_V2_PIN,
  MAINNET_976083_V3_DB_PROOF_PIN,
  MAINNET_976083_V3_DB0_PROOF_PIN,
];

/** VPSBG's snapshot-only Direct ORAM catalog retains its serving 976083 generation. */
export const PRODUCTION_ORAM_DB_PROOF_V2_PINS: DatabaseProofPin[] = [MAINNET_976083_DB_PROOF_V2_PIN];
