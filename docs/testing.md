# Verification Strategy — `radoxv/inspect`

Verification combines static structural gates, unit/negative/boundary tests,
independent-oracle mathematical law suites, dual-memory sanitizer runs, and
owner-approved DRIFT contract checks.

## Verification Matrix

| Gate | Command | Scope & Claim Boundary |
| --- | --- | --- |
| Acyclic DAG & allow-list | `make check-imports` | Enforces 3-layer Phase-07 DAG, `v.mod` allow-list, and zero `drift_v`/`os`/`vlib.log`/`vlib.build` imports |
| Docs & Quick Start compile | `make check-docs` | Enforces version parity, 12 module specs, link integrity, and Quick Start `-W -gc none -check` |
| External consumer probe | `make ext-probe` | Compiles and runs an out-of-tree consumer importing all 12 modules under GC and `-gc none` ASan/LSan/UBSan |
| Format & Vet | `make fmt`, `make vet` | Verifies canonical `v fmt` and zero `v vet` output across all `.v` files including `*_test.v` |
| Native unit & law suites | `make test` | Runs all 16 `*_test.v` unit suites, 16 `*_laws_test.v` law/oracle suites (32 suites), and `examples/basic` |
| Memory & UB sanitizers | `make lsan` | Runs all 32 `*_test.v` suites and `examples/basic` under `-gc none` + GCC ASan/LSan/UBSan (0 leaks) |
| ThreadSanitizer (CI) | `make tsan`, `make check-ci` | Runs `api/api_test.v`, `generate/generate_test.v`, `effects/effects_test.v`, `effects/scc_worklist_test.v` under `-gc none` + Linux GCC TSan (`setarch -R`, `run_tsan: true` in CI) |
| Static `-gc none` lint | `make lint` | Runs `vlint check-config` and full-tree `vlint --config vlint.toml .` (74/74 rules; 0 errors, 0 warnings) |
| Bridge provenance | `make bridge-provenance` | Verifies SHA-256 digests of `tools/drift/bridges/drift_v` |
| DRIFT validation & gate | `make drift-check`, `make drift-gate` | Validates 12 contracts / 146 cases, executes `tools/drift/tests/` under `-gc none`, and checks contract mutants |
| Cross-OS check | `v -os windows -check` / CI Windows job | Verifies Windows compile compatibility locally and native Windows test execution on GitHub Actions CI |

## Test Design Rules

1. **Native `assert` only:** no mandatory test framework wrapper.
2. **Independent oracles:** law suites (`*_laws_test.v`) verify algebraic,
   graph-theoretic, layout, JSON, digest, and shortest-path properties using
   independent reference logic rather than calling internal production helpers.
3. **Zero-value & negative coverage:** every constructor, policy enum, limit
   struct, and buffer-writing API has explicit tests for zero values, `.unset`
   discriminants, out-of-bounds limits, and error atomicity.
4. **Epistemic boundary assertions:** tests explicitly assert
   `!is_complete_safety_proof()`, `!is_sound_effect_system()`,
   `!is_borrow_checker()`, `has_false_negatives()`, `!is_universal_proof()`,
   `!is_drift_release_gate()`, and that `.unknown`/`.timeout`/`.unsupported`
   proof verdicts never return `is_verified() == true`.
5. **Pre-merge adequacy & release claims:** before merging green code PRs,
   consider a [Countergreen](https://github.com/rad-ox/countergreen) test-adequacy
   review; before tagging releases, verify completion evidence with
   [Assertide](https://github.com/rad-ox/assertide).
