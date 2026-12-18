# Behaviour Contracts & Assurance — `radoxv/inspect`

[DRIFT](https://github.com/rad-ox/drift) schema 0.3 is the sole authoritative
behaviour contract for `radoxv/inspect`. README, module specifications, and
`inspect.artifacts` / `inspect.proof` reports explain or produce evidence—they
never override or replace owner-approved DRIFT contracts.

## Contract Perimeter (12 Modules)

Each of the twelve modules has a dedicated contract under `.drift/contracts/`
using the typed `inspect-api@1` profile (`.drift/profiles/inspect-api@1.toml`):

| Contract ID | Module | Code Binding | Focus |
| --- | --- | --- | --- |
| `inspect-core` | `inspect` | `*.v` | SHA-256 digest, parser/IR spans, CallGraph conservatism, `scan`, fail-closed limits |
| `inspect-architecture` | `inspect.architecture` | `architecture/*.v` | Topological sort, Tarjan SCC cycle reporting, boundary rules, unsafe audit |
| `inspect-api` | `inspect.api` | `api/*.v` | Single-AST `ApiSurface`, source vs ABI `ApiDiff`, versioned `ApiRule` checks |
| `inspect-effects` | `inspect.effects` | `effects/*.v` | `EffectSet` lattice, `UnknownEdge` propagation, monotone call-graph fixpoint |
| `inspect-lifetimes` | `inspect.lifetimes` | `lifetimes/*.v` | Ownership rules, `destroy()` checks, view escape, explicit non-borrow-checker flags |
| `inspect-generate` | `inspect.generate` | `generate/*.v` | Deterministic bindings (`memory.layout`), test skeletons, docs, AST -> `codec.schema` |
| `inspect-builds` | `inspect.builds` | `builds/*.v` | Pinned `BuildSpec`, dep DAG cycles, flag-sensitive cache key, CRC32C `BuildCache` |
| `inspect-profile` | `inspect.profile` | `profile/*.v` | Representative PGO profile, ISA fallback (`kernels.cpu`), vector remarks, `.text` budget |
| `inspect-artifacts` | `inspect.artifacts` | `artifacts/*.v` | Manifest reproducibility, SPDX/CycloneDX JSON (`codec.json`), SLSA trust policy |
| `inspect-bom` | `inspect.bom` | `bom/*.v` | Strict BOM/policy/smoke parsing, minimal cycle/missing-dep paths, transitive attestation chains, smoke coverage |
| `inspect-spec` | `inspect.spec` | `spec/*.v` | Bounded BFS/DFS exploration, safety vs liveness, replayable counterexamples, TLA+/Alloy |
| `inspect-proof` | `inspect.proof` | `proof/*.v` | Obligations, SMT-LIB2/Lean/SPARK export, fail-closed `unknown != verified` verdict |

## Assurance Boundaries

- `drift_v` is strictly dev-only (`tools/drift/bridges/drift_v`, verified by
  `make bridge-provenance`) and forbidden in production code by `make check-imports`.
- Every contract declares `scope.indirect = "none"` and binds its exact
  production `.v` files (verified by `drift sweep .drift/contracts --root . --json`).
- `verified` means scoped contract expectations were observed against real SUT
  execution under `-gc none`; `killed` measures sensitivity to contract mutants.
  Neither is a universal proof of defect absence.
- Owner approval (`drift approve`) is strictly manual and never executed by an agent.
