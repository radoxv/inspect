# API Design Guidelines — `radoxv/inspect`

Public API conventions for `radoxv/inspect` following **V Design Standard 0.2**.
Approved behavioural guarantees live in `.drift/contracts/inspect-*.toml`; this
document records the grammar, ownership rules, error semantics, and review
checklist shared across all eleven modules.

## 1. Core Principles

1. **Single shared AST/IR infrastructure.** `inspect` owns the sole V lexer,
   parser, `Project`, `CallGraph`, `Span`, `ToolchainPin`, and FIPS 180-4
   `Digest`. `architecture`, `api`, `effects`, `lifetimes`, and `generate`
   operate over `&inspect.Project` rather than re-parsing source with ad-hoc
   regexes.
2. **Native first and progressive dogfooding.** Reuse V's `[]T`, `?T`, `!T`,
   and `IError` together with `base.errors`, `base.clock`, `memory`,
   `memory.layout`, `kernels.bits`, `kernels.bytes`, `kernels.cpu`, `codec`,
   `codec.json`, `codec.schema`, `state`, `bench`, `bench.analysis`, and
   `check.numerics`.
3. **Concrete types before interfaces.** Prefer concrete owning structs,
   borrowed `*View` structs, and plain function pointers + borrowed `voidptr`
   (such as `spec.PropertyPredicate`) to avoid interface boxing leaks under
   `-gc none`.
4. **Strict mechanism vs policy separation.** Every bound (`SourceLimits`,
   `GraphLimits`, `ApiLimits`, `EffectPolicy`, `LifetimeLimits`,
   `GenerateLimits`, `BuildLimits`, `ManifestLimits`, `ModelLimits`,
   `BoundPolicy`, `ProofPolicy`), search order, compatibility mode, trust
   policy, and optimization mode is an explicit caller input.
5. **Fail-closed zero values and `.unset` enums.** Uninitialized structs
   (`Struct{}`) and `.unset` enum discriminants fail closed on every
   `!`-returning operation. Read-only queries (`is_valid`, `len`, `*_count`)
   safely return `false`/`0`; `destroy()` is an idempotent no-op on zero values.
6. **Error atomicity.** Inputs and limits are validated before mutating live
   state (e.g., `BuildCache.put`, `*_into` buffer writes); rejected calls leave
   existing state and caller buffers unchanged.
7. **Honest epistemic predicates.** Every analysis/verification report exposes
   explicit non-overclaiming methods (`is_complete_safety_proof()`,
   `claims_complete_safety()`, `is_sound_effect_system()`,
   `is_borrow_checker()`, `has_false_negatives()`, `is_universal_proof()`,
   `is_drift_release_gate()`).

## 2. Public Naming Conventions

English `snake_case` functions/fields and `PascalCase` types; no filler names
(`Manager`, `Helper`, `Service`, `Base`, `Impl`).

| Verb / Pattern | Meaning | Avoid using for |
| --- | --- | --- |
| `parse_*` / `new_*` | Validate inputs and construct a local owning value | Host I/O, spawning processes, hidden globals |
| `extract_*` / `build_*` | Derive structured IR/surface/graph/manifest from parsed inputs | Mutating the source object |
| `scan` / `check_*` / `audit_*` | Evaluate explicit rules against an IR/graph/surface | Silently repairing inputs or waiving violations |
| `diff_*` | Compare two surfaces or manifests deterministically | Merging or mutating inputs |
| `generate_*` / `export_*` | Produce deterministic, provenance-stamped bytes/text/schema | Fragile regex templating or mutating disk |
| `plan_*` / `run_*` / `select_*` | Validate build DAG / cache / CPU target policy | Executing hidden shell commands |
| `verify_*` / `evaluate` | Check explicit evidence against a trust or proof policy | Claiming universal proof or DRIFT approval |
| `*_into` | Write into caller-supplied buffer without reallocation | Silent truncation or hidden allocation |
| `destroy` | Idempotent `-gc none` resource release | Partial teardown leaving dangling pointers |

## 3. Absence, Errors, and Codes

- Use `?T` only for ordinary lookup absence (`find_decl`, `find_symbol`,
  `find_function`, `BuildCache.get`, `builds.lookup`,
  `ExploreReport.counterexample_view`, `ApiDiff.is_abi_compatible`,
  `vectorization_ratio`, `growth_ratio`).
- Use disjoint local integer error codes (`90000..91099`, 100 codes per module)
  paired with `base.errors.Code` via `errors.new_literal(...)`. Callers, tests,
  and DRIFT contracts match numeric error codes and categories, never message
  prose. Cross-module validation failures are mapped to the called module's
  local `err_invalid_config`.

## 4. API Review Checklist

- [ ] Reuses `inspect` shared IR and lower-layer `radoxv/*` types without duplication.
- [ ] Zero values, `.unset` policies, and out-of-bounds limits fail closed without partial mutation.
- [ ] Missing/unavailable ratios or unresolved edges are represented explicitly (`none` or `UnknownEdge`/`UnknownSite`, never fabricated `0` or `pure`).
- [ ] Epistemic limits are encoded in the return types and predicates (`unknown != verified`, `bounded != universal proof`, `repro != signature`).
- [ ] Dual GC / `-gc none` ownership verified by `make lsan` (0 leaks) and `make lint` (0 diagnostics).
- [ ] Phase-07 acyclic DAG verified by `make check-imports`.
- [ ] Module specs, mathematical law suites with independent oracles, and DRIFT contracts stay aligned.
