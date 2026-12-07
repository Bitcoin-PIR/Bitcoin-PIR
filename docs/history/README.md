# Historical records

Frozen evidence kept only where current code, deploy configs, or HTML pages still cite them. Identity values inside are stale by construction; query live state via [scripts/production-status.sh](../../scripts/production-status.sh).

| Record | Why it is kept |
| --- | --- |
| [CODE_REVIEW_2026-06.md](CODE_REVIEW_2026-06.md) | Security findings C1–C4 cited by client code |
| [BUILD_REPRODUCIBILITY.md](BUILD_REPRODUCIBILITY.md) | Chain-anchored PRG seed rationale cited by `pir-core` and `db-builder` |
| [PHASE3_SLICE3_REPRO_PLAN.md](PHASE3_SLICE3_REPRO_PLAN.md) | Reproducible-build rationale cited by build scripts, `.gitignore`, `flake.nix` |
| [PHASE3_ROADMAP.md](PHASE3_ROADMAP.md) | Attestation design cited by `web/src/attest-pin.ts` and `web/reproduce.html` |
| [DB_BUILD_ATTESTATION_PLAN.md](DB_BUILD_ATTESTATION_PLAN.md) | Database attestation design cited by `web/reproduce.html` |
| [PIR1_REGISTER_KEYS_TRUNCATION.md](PIR1_REGISTER_KEYS_TRUNCATION.md) | Transport-chunking RCA cited by server, client, and web code |
| [PIR1_STARTUP_HINT_POOL_THRASHING.md](PIR1_STARTUP_HINT_POOL_THRASHING.md) | Startup RCA cited by systemd units |
| [PIR2_DEPLOYMENT_PAIN_POINTS_2026-09.md](PIR2_DEPLOYMENT_PAIN_POINTS_2026-09.md) | Operational RCA cited by `apps/server/src/hint_pool.rs` |
| [UPSTREAM_REQUEST_2402b16_REGRESSION.md](UPSTREAM_REQUEST_2402b16_REGRESSION.md) | Upstream regression context cited by systemd units |
