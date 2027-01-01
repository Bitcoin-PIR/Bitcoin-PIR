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
 * a reviewed ORAM UKI republish is accepted (every binary change).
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
 * the binary links no OnionPIR engine; the attested root
 * is the tagged ORAM-only root), which builds Direct ORAM from hash-checked
 * in-memory inputs at boot (`oram_server build-direct`) and serves it free
 * on a best-effort lane. It answers the hybrid X25519 + ML-KEM-768 channel
 * (`REQ_ATTEST_V3`).
 */
export const PIR2_TIER3_PIN: ServerAttestPin = {
  // MEASUREMENT is the offline sev-snp-measure prediction for this UKI +
  // pinned OVMF on 4 Milan vCPUs. The runtime binary is `oram_server` of r21,
  // built on pir1 from main 502bf949 (`--locked --release`, strip
  // --strip-debug, rustc 1.94.1); the measured startup reconstructs db0 from
  // the DB V4 inputs of the native 976083 build (32-byte script keys).
  // UKI tier3-20270101T003329Z-1bde9ab35868.efi.
  measurementHex:
    '6dee0c558f503f1f59532943871bb6640f3810c2754a148fbf3472b158cd5c8aafeee0b7811e1ba6b102b1e0f5f68ec7',
  binarySha256Hex:
    'fddc6da87e301dd0e35b45541da0138d0ac9771af13f4afba9ce69b14f44c048',
  requireHybridChannel: true,
  description: 'weikeng2.bitcoinpir.org (VPSBG server 26939, AMD Milan SEV-SNP, base 976083 DB V4: Direct ORAM only, best-effort free)',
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
  // unified_server of r21 from the pir1 build of 7d0099b8 (OnionPIR D2
  // N=4096 7680-byte bins, Intel HEXL 1.2.6 statically linked, host-derived NTT
  // tables, DB V4 only, PIR1_2026_12 gas calibration),
  // `--locked --release` + strip --strip-debug, rustc 1.94.1. Switched on
  // 2027-01-01.
  binarySha256Hex:
    '305cb0bb5a540434e2b0b2e8e5360b98f775896c81445bbb2c600908459c81d1',
  requireHybridChannel: true,
  description: 'weikeng1.bitcoinpir.org (Hetzner, no SEV, unified_server 7d0099b8 + Intel HEXL 1.2.6: OnionPIR D2 7680 DB V4 best-effort free up to 3M gas/hour; operator API keys)',
};

/**
 * Production database proof pins: mainnet 976083 DB V4 snapshot built in
 * AMD Milan SEV-SNP on VPSBG server 26939 (image 2171, 2026-12-31).
 */
export const MAINNET_976083_V4_DB_PROOF_PIN: DatabaseProofPin = {
  dbId: 0,
  manifestRootHex:
    'ff03044065fe8e3c6932608dc60b8b5a3d90095b465c42d5e8f4beddc0d253eb',
  buildKind: 'snapshot',
  fromHeight: 0,
  height: 976083,
  fromBlockHashHex:
    '0000000000000000000000000000000000000000000000000000000000000000',
  blockHashHex:
    '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161',
  muhashHex:
    '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f',
  onionSuperRootHex:
    'd2bf6b275c969a3e4ee39704f507e1a37088ee8076e4366ad8918bad19cb8102',
  paramsHashHex:
    'f6670e9835cb140254e2f69a40118ab40cbedd7a544ce861cb2a8f148ce728a4',
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex:
    '7d78ef00b6bf7004c2c01ecc12b2acaca96faa9ff1723422a53486a7bf610b99',
  builderGitCommit: '48eedf5352018c8927ebfd1c1220182341b055cb',
  onionEntrySize: 7680,
  proofVersion: 4,
  onionTotalPackedEntries: 421405,
  onionIndexBinsPerTable: 4676,
  onionChunkBinsPerTable: 16909,
  onionIndexSlotsPerBin: 494,
  onionIndexSlotSize: 15,
  description:
    'mainnet 976083 DB V4 snapshot (attested-builder 48eedf53, OnionPIR-only, in-bin Merkle)',
};

/** The database of pir1 that OnionPIR queries. */
export const PRODUCTION_ONIONPIR_DB_PROOF_PINS: DatabaseProofPin[] = [
  MAINNET_976083_V4_DB_PROOF_PIN,
];

/** The Direct ORAM host's database, whose inputs its measured startup rebuilds from. */
export const PRODUCTION_ORAM_DB_PROOF_V2_PINS: DatabaseProofPin[] = [
  MAINNET_976083_V4_DB_PROOF_PIN,
];
