# Architecture — `radoxv/inspect`

`radoxv/inspect` implements the Phase-07 static analysis, code generation,
reproducible build/profile/artifact manifest, bounded model-checking, and
proof-obligation surfaces of the V6 industrial ecosystem DAG. It is a pure-V,
zero-FFI, dev/tooling-oriented library supporting both default GC and `-gc none`
(0 leaks under ASan/LSan/UBSan).

## 1. Repository Layout

Root-level V module layout (`v.mod` with `name: 'inspect'` alongside `inspect.v`
and eleven submodule directories) ensures identical import paths (`import inspect`,
`import inspect.architecture`, `import inspect.api`, `import inspect.bom`, etc.)
inside the repo and from external `VMODULES` consumers (verified by `make ext-probe`).

To prevent collision with V's standard library `vlib/build` (guarded by
`vlint`'s `build-submodule-vlib-conflict` policy and `tools/check_imports.py`),
the V6 `build` surface is hosted at `inspect.builds` (`builds/`). None of the
eleven submodule directory names collide with any top-level `vlib` module.

```text
inspect.v                                                     # Layer 0: root `inspect` (digest, lexer/parser, CallGraph, scan)
architecture/                                                 # Layer 1: `inspect.architecture`
api/                                                          # Layer 1: `inspect.api`
effects/                                                      # Layer 1: `inspect.effects`
lifetimes/                                                    # Layer 1: `inspect.lifetimes`
builds/                                                       # Layer 1: `inspect.builds` (V6 `build`)
bom/                                                          # Layer 1: `inspect.bom` (ecosystem BOM, attestations & smoke coverage)
spec/                                                         # Layer 1: `inspect.spec`
generate/                                                     # Layer 2: `inspect.generate`
profile/                                                      # Layer 2: `inspect.profile` (V6 `build.profile`)
artifacts/                                                    # Layer 2: `inspect.artifacts` (V6 `build.artifacts`)
proof/                                                        # Layer 2: `inspect.proof` (V6 `verify.proof`)
docs/                                                         # Architecture, API, ownership, laws, DRIFT, 12 module specs
.drift/                                                       # DRIFT 0.3 area config, profile, 12 contracts
vlint.toml                                                    # Fail-closed vlint policy v2 (gc_none = true)
examples/basic/                                               # Runnable end-to-end tour across all 12 modules
tools/                                                        # check_imports, check_docs, test, package, drift bridge & tests
```

## 2. Strictly Acyclic Phase-07 DAG

Production runtime imports flow strictly downward across three internal layers
and are enforced by `python3 tools/check_imports.py`:

```text
Layer 2:
  inspect.generate   ──► inspect, inspect.api, base.errors, codec.schema, memory, memory.layout
  inspect.profile    ──► inspect, inspect.builds, base.errors, bench, bench.analysis,
                         kernels.cpu, memory, vlib:{math}
  inspect.artifacts  ──► inspect, inspect.builds, base.clock, base.errors, codec.json, memory
  inspect.proof      ──► inspect, inspect.spec, base.errors, memory

Layer 1:
  inspect.architecture ──► inspect, base.errors, memory
  inspect.api          ──► inspect, base.errors, codec.schema, memory, memory.layout
  inspect.effects      ──► inspect, base.errors, memory
  inspect.lifetimes    ──► inspect, base.errors, memory, memory.layout
  inspect.builds       ──► inspect, base.errors, codec, kernels.bits, memory
  inspect.bom          ──► inspect, base.errors, codec.json, kernels.bytes, memory
  inspect.spec         ──► inspect, base.errors, memory, state

Layer 0:
  inspect              ──► base.errors, kernels.bytes, memory
```

### Allowed External Dependencies (Phase-07 Closure)

Direct dependencies in `v.mod`: `radoxv/base`, `radoxv/memory`,
`radoxv/kernels`, `radoxv/codec`, `radoxv/state`, `radoxv/bench`. Permitted
transitive lower layers resolved in CI (`v_deps`): `radoxv/collections`,
`radoxv/storage`, `radoxv/tasks`, `radoxv/check` (used directly only in tests).
Zero imports of `drift_v`, `vlib/log`, `vlib/build`, `os`, or any upper/lateral
domain repo.

## 3. Progressive Dogfooding

Rather than duplicating lower-layer primitives:
- `base.errors` (`new_literal`, `Code`, `code_of`, `category_of`, `destroy_error`) provides all structured error reporting.
- `base.clock.Timestamp` anchors `inspect.artifacts.Manifest` timestamps.
- `memory` and `memory.layout` (`FieldSpec`, `compute_layout`, `Layout`) drive ABI layout checks in `inspect.api` and C header binding codegen in `inspect.generate`.
- `kernels.bytes` (`equal_bytes`, UTF-8 checks) supports lexical inspection; `kernels.bits.crc32c` and `codec` framing protect `inspect.builds.BuildCache` entries; `kernels.cpu` (`Arch`, `Features`, `KernelCandidate`, `choose_kernel`) drives ISA specialization with mandatory scalar fallback in `inspect.profile`.
- `codec.schema` (`Schema`, `SchemaVersion`, `FieldSpec`, `fingerprint`) powers `inspect.generate` and `inspect.api`; `codec.json` (`parse`, `JsonLimits`) strictly validates every emitted SPDX/CycloneDX/SLSA JSON document in `inspect.artifacts`.
- `state.Revision` anchors monotonic state versions in `inspect.spec.ModelState`.
- `bench.Environment`, `bench.analysis.DistributionSummary`, and `check.numerics` bind `inspect.profile` workload attribution and code-size ratios.

## 4. Honest Epistemic Boundaries

| Module | What it establishes | What it explicitly does NOT claim |
| --- | --- | --- |
| `inspect` | Deterministic lexical/structural V AST IR & pinned rule findings | Full V type-checker, macro/comptime evaluator, or proof of safety |
| `inspect.architecture` | Exact graph acyclicity/SCCs & configured import/unsafe boundary violations | Dynamic linker/FFI safety or complete memory safety |
| `inspect.api` | Source/ABI signature diffs & versioned rule checks on the shared IR | Behavioral equivalence of unchanged signatures |
| `inspect.effects` | Conservative monotone effect propagation with explicit `UnknownEdge` | A compiler-enforced sound static effect system |
| `inspect.lifetimes` | Static `-gc none` & view/lease hazard diagnostics | A sound borrow checker (false negatives on aliasing/callbacks declared) |
| `inspect.generate` | Provenance-stamped, byte-reproducible bindings/tests/docs/schemas | Complete test coverage or semantic verification of generated code |
| `inspect.builds` | Pinned dep-DAG planning & toolchain/flag-keyed content-addressed cache | OS sandboxing or kernel-level hermetic enforcement |
| `inspect.profile` | Representative PGO/LTO attribution, safe ISA fallback, remark/size analysis | WCET bounds or portability of unguarded host flags |
| `inspect.artifacts` | Reproducible manifest digests, valid SPDX/CycloneDX SBOM, SLSA provenance | Cryptographic signing itself or replacement of DRIFT release gates |
| `inspect.bom` | Iterative BOM DAG metrics, shortest cycle/missing-dep paths, transitive attestation chains & smoke coverage | Cryptographic signature verification (`signature_check == .not_run`) or DRIFT release approval |
| `inspect.spec` | Bounded BFS/DFS exploration, replayable counterexamples, TLA+/Alloy export | Universal proof beyond the stated state/depth bound |
| `inspect.proof` | Structured proof obligations, SMT/Lean/SPARK export, fail-closed verdicts | Prover soundness or replacement of DRIFT owner approval |

## 5. Stable Disjoint Error Code Ranges

Disjoint from `base` (`1000..8999`), `memory` (`10000..10999`), `kernels`/
`collections` (`20000..21199`), `codec`/`tasks` (`30000..30799`),
`storage`/`check`/`observe` (`40000..40599`), `bench`/`flow` (`50000..50399`),
`tensor` (`66000..66199`), `state`/`query` (`70000..70199`), and `embedded`
(`80000..80799`):

| Module | Error code range |
| --- | --- |
| `inspect` | `90000..90099` |
| `inspect.architecture` | `90100..90199` |
| `inspect.api` | `90200..90299` |
| `inspect.effects` | `90300..90399` |
| `inspect.lifetimes` | `90400..90499` |
| `inspect.generate` | `90500..90599` |
| `inspect.builds` | `90600..90699` |
| `inspect.profile` | `90700..90799` |
| `inspect.artifacts` | `90800..90899` |
| `inspect.spec` | `90900..90999` |
| `inspect.proof` | `91000..91099` |
| `inspect.bom` | `91100..91199` |

## 6. Module Specifications

- [inspect](modules/inspect.md) · [architecture](modules/architecture.md) · [api](modules/api.md) · [effects](modules/effects.md) · [lifetimes](modules/lifetimes.md)
- [generate](modules/generate.md) · [builds](modules/builds.md) · [profile](modules/profile.md) · [artifacts](modules/artifacts.md) · [bom](modules/bom.md) · [spec](modules/spec.md) · [proof](modules/proof.md)
