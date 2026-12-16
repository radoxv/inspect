# Module `inspect.api`

- **V6 Surface:** `inspect.api` (P1)
- **Import:** `import inspect.api`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `codec.schema`, `memory`, `memory.layout`
- **Error code range:** `90200..90299`

## Responsibility

Extracts canonical public API surfaces from the shared `inspect.Project` IR
(never a second AST infrastructure), enforces versioned API quality rules, and
computes structured `ApiDiff` reports distinguishing orthogonal source
compatibility and ABI layout compatibility (via `memory.layout`), plus
behavioral risk.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90201` | `invalid_input` | Invalid `ApiLimits`, `DiffPolicy`, `DiffCacheConfig`, `RenamePolicy`, empty/disabled `ApiRule` set, or `.unset` enum |
| `err_uninitialized` | `90202` | `invalid_input` | Uninitialized `Project`, `ApiSurface`, `ApiDiff`, `DiffCache`, `RenameReport`, or `ApiCheckReport` |
| `err_limit_exceeded` | `90203` | `limit_exceeded` | Symbol, change, rename, or finding count exceeded configured limit |
| `err_out_of_bounds` | `90204` | `invalid_input` | Accessor index out of bounds |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `CompatLevel`, `ChangeKind`, `AllocContract`, `ConcurrencyContract`, `ApiRuleKind`, `DiffStrictness { unset, source_only, source_and_abi }`, `DiffCacheEvictionPolicy { unset, fifo, lru }`, `RenameMatchPolicy { unset, one_to_one_greedy, strict_unique_best }`.
- Constants: `max_diff_cache_entries` (`262_144`), `max_rename_candidates` (`262_144`), `max_rename_pair_evals` (`4_000_000`), `max_edit_string_units` (`65536`).
- `CostContract { time_complexity, alloc, concurrency, error_atomic }` (parsed from structured `// Cost: ...` doc annotations; defaults to `.undocumented` when absent).
- `Signature`, `ApiLimits`, `DiffPolicy`, `DiffCacheConfig`, `ApiRule`, `RenamePolicy`, `EditDistanceResult`, `RenameSuggestion`.
- `ApiSurface`: created by `extract_surface(proj &inspect.Project, limits ApiLimits) !ApiSurface`; query via `is_valid()`, `toolchain()`, `symbol_count()`, `symbol_at(i)`, `find_symbol(module_name, receiver_type, name)`, `surface_digest() inspect.Digest`; release via `destroy()`.
- `ApiChange`, `ApiDiff`: created by `diff_surfaces(old_s &ApiSurface, new_s &ApiSurface, policy DiffPolicy) !ApiDiff` (unchanged default for one-off diffs) or opt-in memoized `diff_surfaces_cached(old_s &ApiSurface, new_s &ApiSurface, policy DiffPolicy, mut cache DiffCache) !ApiDiff`; query via `is_valid()`, `overall_compat()`, `is_source_compatible() bool`, `abi_checked() bool`, `is_abi_compatible() ?bool` (`none` under `.source_only`), `change_count()`, `change_at(i)`; release via `destroy()`.
- `DiffCache`: opt-in bounded single-owner memoization cache for repeated multi-version / multi-module structural signature comparisons created by `new_diff_cache(cfg DiffCacheConfig) !DiffCache`; query via `is_valid()`, `len()`, `cap()`, `eviction_policy()`, `hits()`, `misses()`, `evictions()`; reset via `clear() !`; release via `destroy()`. Individual signature entries and `(strictness, old_pin, new_pin)` keys are verified byte-for-byte; surface-level symbol-ID reuse keys on `ApiSurface.surface_digest()` (SHA-256) plus `symbol_count()`. Deterministic `.fifo` or `.lru` eviction bounds pair cardinality (`len() <= max_entries`, with auxiliary surface/signature/policy slot counts `O(max_entries)` and input sizes bounded by `SourceLimits`/`ApiLimits`). `diff_surfaces_cached` is transactionally error-atomic: any rejection (including `err_limit_exceeded` on `max_changes`) leaves cache entries, surface index, eviction order, and counters untouched.
- `RenameReport`: opt-in additive rename suggestion post-pass created by `suggest_renames(old_s &ApiSurface, new_s &ApiSurface, policy RenamePolicy) !RenameReport`; query via `is_valid()`, `suggestion_count()`, `suggestion_at(i)`, `removed_count()`, `added_count()`, `ambiguous_count()`, `is_complete_rename_proof() bool` (always `false`); release via `destroy()`. Hard working-memory and work ceilings (`max_rename_candidates`, `max_rename_pair_evals`) fail closed with `err_limit_exceeded` (`90203`) rather than silently truncating; duplicate canonical symbol keys fail closed with `err_invalid_config` (`90201`). Helper `bounded_levenshtein(a string, b string, max_distance int) !EditDistanceResult` computes exact bounded Unicode scalar edit distance (`distance == -1` when `within_bound == false`).
- `ApiCheckReport`: created by `check_api(surface &ApiSurface, rules []ApiRule, max_findings int) !ApiCheckReport`; query via `is_valid()`, `passed()`, `finding_count()`, `finding_at(i)`; release via `destroy()`.

## Invariants & Epistemic Boundaries

- `diff_surfaces(s, s, policy)` always produces `overall_compat() == .identical` and `change_count() == 0`.
- Reordering struct fields or enum variants is explicitly reported as `abi_breaking` (`is_abi_compatible() == false`) under `.source_and_abi` even when source field names still exist.
- `diff_surfaces_cached` produces bit-exact `ApiDiff` parity with `diff_surfaces` across all compatibility axes, diagnostic ordering, `DiffPolicy.strictness`, `ToolchainPin`, `max_changes`, cost-contract weakening, and doc/digest deltas while leaving `diff_surfaces` unchanged.
- `suggest_renames` is strictly opt-in and never modifies `diff_surfaces` / `ApiDiff` compatibility verdicts: removed symbols remain `.source_breaking` and `RenameReport.is_complete_rename_proof()` is always `false`.
- Candidate pairs are pre-filtered by `(module_name, kind, receiver_type, param_arity, return_arity)` and ordered canonically by `(distance, module_name, kind, receiver_type, old_name, new_name)`.
- Unchanged signatures do not prove unchanged runtime semantics (behavioral assurance lives in DRIFT).
