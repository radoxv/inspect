# Agent guide

`radoxv/inspect` (Phase-07 V6 ecosystem library; compiler pin: `.v-version` / `tools/v-commit`).
Support default GC and `-gc none` (0 leaks under ASan/LSan/UBSan).
Allowed runtime dependencies are strictly pinned in `v.mod`, `.github/workflows/ci.yml`,
and `tools/check_imports.py` (`bench`, `codec`, `kernels`, `memory`, `state`, `base`,
`check` + permitted lower transitive layers; zero cycles; never import `drift_v` in production).

## Read only what the change needs

1. Start with the target module and nearby tests. When DRIFT is active, use
   `drift recall query` to locate the relevant seam. Do not bulk-read `docs/` or all contracts.
2. Public API -> `docs/api-design.md` and `docs/modules/<mod>.md`.
3. Manual memory (`-gc none`) or ownership -> `docs/ownership-lifetime.md`.
4. Covered behaviour -> only the affected `.drift/contracts/inspect-<mod>.toml` and the DRIFT skill.
5. V compiler or `vlib` bugs -> follow the [upstream V guide](https://github.com/radoxv/.github/blob/main/docs/upstream-v.md).

## Hard invariants

- Keep the 3-layer internal DAG strictly acyclic and reject unexpected dependencies (`make check-imports`).
- Fail closed on invalid zero values, `.unset` policies, and out-of-bounds inputs; do not partially mutate on rejection.
- Preserve honest epistemic boundaries: `effects.is_sound_effect_system() == false`,
  `lifetimes.is_borrow_checker() == false`, `spec.is_universal_proof() == false`,
  `proof` enforces `unknown`/`timeout`/`unsupported` != `verified`, and `artifacts`/`proof`
  never claim to replace DRIFT release governance.
- Under `-gc none`, make every owning type's `destroy()` idempotent and keep `unsafe` confined to explicit teardown/slice flags. Set `V_C_ERROR_BUG_REPORT_DISABLED=1` for V checks.
- Never weaken checks or oracles. Preserve negative cases and failing seeds; report missing
  or blocked evidence. Never fabricate observations or reuse stale evidence.
- Never run `drift approve` on the owner's behalf. Do not edit trust roots or workflows
  without explicit owner approval.
- Update `CHANGELOG.md` under `## [Unreleased]` (clean headings without dates) or use the `skip-changelog` label.
  On green code PRs, consider a [Countergreen](https://github.com/rad-ox/countergreen) test-adequacy
  review before merge and an [Assertide](https://github.com/rad-ox/assertide) evidence-bound check
  on completion/release handoffs.

## Verify

- `make check-imports`, `make check-docs`, `make ext-probe`, `make fmt`, `make vet`, `make test`, `make lsan`, `make lint`.
- `make bridge-provenance`, `make drift-check`, `make drift-gate`; `make check` runs all gates together.
- Start with checks closest to the change; report exactly what passed, failed, or was not run.
