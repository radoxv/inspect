# Module `inspect.proof`

- **V6 Surface:** `verify.proof` (P2)
- **Import:** `import inspect.proof`
- **Layer:** 2
- **Allowed runtime imports:** `inspect`, `inspect.spec`, `base.errors`, `memory`
- **Error code range:** `91000..91099`

## Responsibility

Models formal proof obligations (`precondition`, `postcondition`,
`loop_invariant`, `assertion`) with explicit `expr_format` and domain
assumptions bound to a subject commit SHA and `model_digest`, exports
deterministic SMT-LIB2, Lean 4, and SPARK Ada verification conditions, and
evaluates `spec_digest`-bound prover observations under fail-closed tri-state
policies where `unknown`, `timeout`, `unsupported`, stale receipts, and
audit-only waivers never count as `verified`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `91001` | `invalid_input` | Invalid `ProofSpec`, `ProofPolicy`, `ExportLimits` (mapped locally), or `.unset` enum |
| `err_uninitialized` | `91002` | `invalid_input` | Uninitialized `ProofSpec` or `ProofReport` |
| `err_duplicate_obligation` | `91003` | `conflict` | Duplicate obligation ID in `ProofSpec` or duplicate prover observation |
| `err_unknown_obligation` | `91004` | `not_found` | Prover observation references an obligation ID absent from `ProofSpec` |
| `err_limit_exceeded` | `91005` | `limit_exceeded` | Obligation, assumption, observation, or export byte limit exceeded |
| `err_out_of_bounds` | `91006` | `invalid_input` | Accessor index out of range |
| `err_digest_mismatch` | `91007` | `conflict` | `ProverObservation.spec_digest` does not equal `ProofSpec.spec_digest()` (stale receipt) |
| `err_format_mismatch` | `91008` | `invalid_input` | `export_obligations` format does not match an obligation's `expr_format` |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `ProverFormat`, `ObligationKind`, `ProofVerdict`, `AssumptionPolicy { unset, require_all_discharged, audit_allow_undischarged }`, `CommitPinPolicy { unset, require_hex40_pin, audit_allow_unpinned }`.
- `Assumption`, `Obligation { id, kind, expr_format, symbol, expr, domain_note, assumptions }`, `ProofLimits`, `ProofPolicy { assumption_policy, commit_pin_policy, max_observations }`, `ProverObservation { obligation_id, spec_digest, prover_name, prover_version, verdict, elapsed_ms, counterexample_note }`.
- `ProofSpec`: created by `new_proof_spec(name string, commit_sha string, model_digest inspect.Digest, obligations []Obligation, limits ProofLimits) !ProofSpec`; query via `is_valid()`, `name()`, `commit_sha()`, `model_digest()`, `obligation_count()`, `spec_digest()`; release via `destroy()`.
- `ProofReport`: produced by `evaluate(spec_in &ProofSpec, observations []ProverObservation, policy ProofPolicy) !ProofReport`; query via `is_valid()`, `overall_verdict()`, `evidence_kind()` (`.proof_ev` ONLY when strictly verified under `.require_all_discharged` + `.require_hex40_pin`, `.audit_ev` otherwise, `.unset` on zero value), `is_verified() bool`, `proved_count()`, `refuted_count()`, `unknown_count()`, `timeout_count()`, `unsupported_count()`, `missing_count()`, `undischarged_assumptions()`, `commit_sha()`, `model_digest()`, `is_drift_release_gate() bool` (always `false`); release via `destroy()`.
- `export_obligations(spec_in &ProofSpec, format ProverFormat, limits spec.ExportLimits) !string` (caller frees string under `-gc none`).

## Invariants & Epistemic Boundaries

- **Fail-closed verdict invariant:** `is_verified()` is `true` **if and only if** every declared obligation has an observed verdict of `.proved`, zero obligations are `.refuted`/`.unknown`/`.timeout`/`.unsupported`/missing, `commit_sha` is a valid 40-char hex pin (when required), `model_digest.is_valid()`, and zero assumptions remain undischarged (when required).
- **DRIFT holds the release receipt:** `ProofReport.is_drift_release_gate()` is always `false`. Prover receipts are evidence inputs, not self-authorizing release approvals.
