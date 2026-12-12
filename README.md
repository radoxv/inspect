# inspect

[![CI](https://github.com/radoxv/inspect/actions/workflows/ci.yml/badge.svg)](https://github.com/radoxv/inspect/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![11 modules](https://img.shields.io/badge/modules-11-2ea44f.svg)](#modules)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Explicit-policy static V source inspection, dependency/API/effect/lifetime
auditing, deterministic AST/schema code generation, reproducible build/profile/
artifact manifests (SPDX, CycloneDX, SLSA), bounded state-space model checking
(TLA+/Alloy export), and proof-obligation verification (SMT-LIB2/Lean/SPARK)
for **V**.

- **Single shared AST/IR & SHA-256 core (`import inspect`):** one bounded,
  zero-FFI V source lexer/parser, canonical `Span`, `Project`, conservative
  `CallGraph`, and FIPS 180-4 `Digest` reused by every analysis and generation
  submodule—never a second AST infrastructure.
- **Explicit mechanism vs policy:** zero values and `.unset` enum discriminants
  fail closed across every configuration, limit, rule, cache, target, manifest,
  model bound, and proof verdict. Rejected calls never partially mutate state.
- **Honest epistemic boundaries:**
  - `inspect.effects` reports dynamic dispatch, indirect function pointers, and
    C FFI as conservative `UnknownEdge` entries (`is_sound_effect_system() == false`).
  - `inspect.lifetimes` is static tooling for `-gc none` and view/lease audits
    with explicitly disclosed false negatives on aliasing and callbacks
    (`is_borrow_checker() == false`).
  - `inspect.spec` performs explicit bounded state-space exploration and never
    claims universal proof (`is_universal_proof() == false`).
  - `inspect.proof` enforces `unknown`, `timeout`, and `unsupported` !=
    `verified`, bound to commit SHA, model digest, and explicit assumptions.
  - `inspect.artifacts` verifies build reproducibility separately from
    cryptographic signatures and never acts as a parallel release gate to
    [DRIFT](https://github.com/rad-ox/drift).
- **Dual memory mode (GC default & `-gc none`):** verified **0 leaks** under
  Linux GCC ASan/LSan/UBSan (`make lsan` and `make ext-probe`) and **0
  diagnostics** under `vlint` (`make lint`).
- **Strictly acyclic Phase-07 DAG:** depends exclusively on
  [`radoxv/bench`](https://github.com/radoxv/bench),
  [`radoxv/codec`](https://github.com/radoxv/codec),
  [`radoxv/kernels`](https://github.com/radoxv/kernels),
  [`radoxv/memory`](https://github.com/radoxv/memory), and
  [`radoxv/state`](https://github.com/radoxv/state) (plus permitted transitive
  lower layers [`radoxv/base`](https://github.com/radoxv/base),
  [`radoxv/collections`](https://github.com/radoxv/collections),
  [`radoxv/storage`](https://github.com/radoxv/storage),
  [`radoxv/tasks`](https://github.com/radoxv/tasks), and
  [`radoxv/check`](https://github.com/radoxv/check)), audited by
  `python3 tools/check_imports.py`.

## Installation

Add `radoxv/inspect` and its pinned dependencies (see exact tags in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) `v_deps`) to your
`v.mod`:

```v
Module {
	name: 'my_tool'
	version: '0.1.0'
	dependencies: [
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/bench',
		'https://github.com/radoxv/state',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/kernels',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/base',
	]
}
```

## Quick Start

Parse a V source snippet into `inspect.Project`, verify dependency acyclicity
in `inspect.architecture`, audit API compatibility in `inspect.api`, and run a
bounded safety model check in `inspect.spec` under `-gc none`.

```v
module main

import base.errors
import inspect
import inspect.api
import inspect.architecture
import inspect.spec
import state

fn run() ! {
	pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    '0123456789abcdef0123456789abcdef01234567'
		c_compiler:  'gcc-13'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	lim := inspect.SourceLimits{
		max_files:      8
		max_file_bytes: 65536
		max_tokens:     4096
		max_decls:      128
		max_calls:      256
		max_imports:    64
		max_body_facts: 256
		max_findings:   64
	}
	files := [
		inspect.SourceInput{
			path:    'demo/demo.v'
			content: 'module demo\nimport base.errors\n// add sums two integers.\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
		},
	]
	defer {
		unsafe { files.free() }
	}
	mut proj := inspect.parse_project(pin, files, lim)!
	defer {
		proj.destroy()
	}

	mut dep_graph := architecture.from_project(&proj, architecture.GraphLimits{
		max_nodes:      32
		max_edges:      64
		max_cycles:     8
		max_violations: 32
	})!
	defer {
		dep_graph.destroy()
	}
	assert dep_graph.is_acyclic()

	mut surf := api.extract_surface(&proj, api.ApiLimits{
		max_symbols: 64
		max_changes: 64
	})!
	defer {
		surf.destroy()
	}
	assert surf.symbol_count() == 1

	init_ids := [u64(0)]
	defer {
		unsafe { init_ids.free() }
	}
	states := [
		spec.ModelState{
			id:       0
			revision: state.new_revision(0)
			label:    'idle'
			values:   []i64{}
		},
		spec.ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    'ready'
			values:   []i64{}
		},
	]
	defer {
		unsafe { states.free() }
	}
	edges := [
		spec.TransitionEdge{
			from_state: 0
			action:     'init'
			to_state:   1
		},
	]
	defer {
		unsafe { edges.free() }
	}
	props := [
		spec.PropertySpec{
			name:        'non_negative_rev'
			kind:        .safety
			expr_text:   'rev <= 1'
			description: 'state revision stays within bound'
			predicate:   fn (s &spec.ModelState, _ voidptr) bool {
				return s.revision.value() <= 1
			}
		},
	]
	defer {
		unsafe { props.free() }
	}
	mut model := spec.new_model('boot', 1, init_ids, states, edges, props, spec.ModelLimits{
		max_states:      16
		max_transitions: 32
		max_properties:  8
	})!
	defer {
		model.destroy()
	}
	mut rep := spec.check_model(&model, spec.BoundPolicy{
		max_states:      16
		max_depth:       8
		max_transitions: 32
		search_order:    .bfs
		revision_policy: .require_non_decreasing
	})!
	defer {
		rep.destroy()
	}
	assert rep.verdict() == .passed_bounded && !rep.is_universal_proof()
}

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('inspect quick start failed')
		exit(1)
	}
}
```

## Modules

Root module `inspect.v` (`import inspect`) exposes `inspect.version` alongside
ten non-colliding submodules (note: the `build` surface lives under
`inspect.builds` to avoid shadowing V's `vlib/build`):

| Module | Import | V6 Surface | Responsibility | Error range |
| --- | --- | --- | --- | --- |
| [`inspect`](docs/modules/inspect.md) | `import inspect` | `inspect` | Single V lexer/AST & body-fact IR, `Project`, `CallGraph`, `Finding`/`Rule`, `scan`, FIPS 180-4 `Digest`, `ToolchainPin` | `90000..90099` |
| [`architecture`](docs/modules/architecture.md) | `import inspect.architecture` | `inspect.architecture` | `DependencyGraph`, topological sort & Tarjan SCC cycles, `ArchitectureRule`, `UnsafeAuditReport` | `90100..90199` |
| [`api`](docs/modules/api.md) | `import inspect.api` | `inspect.api` | `ApiSurface`, `Signature`, `CostContract`, `ApiRule`, orthogonal source/ABI `ApiDiff` | `90200..90299` |
| [`effects`](docs/modules/effects.md) | `import inspect.effects` | `inspect.effects` | Conservative `EffectSet`, `CapabilityUse`, `UnknownEdge`, monotone call-graph fixpoint audit | `90300..90399` |
| [`lifetimes`](docs/modules/lifetimes.md) | `import inspect.lifetimes` | `inspect.lifetimes` | Static `-gc none` & view/lease audit (`OwnershipRule`, `EscapeSite`, `CopySite`, `ReleasePath`, `UnknownSite`) | `90400..90499` |
| [`generate`](docs/modules/generate.md) | `import inspect.generate` | `inspect.generate` | Provenance-stamped deterministic bindings (`memory.layout`), test skeletons, Markdown docs, `codec.schema.Schema` | `90500..90599` |
| [`builds`](docs/modules/builds.md) | `import inspect.builds` | `build` | Pinned `BuildSpec`, dep-DAG `BuildPlan`, flag/toolchain-keyed `BuildCache` (`codec` CRC32C framing) | `90600..90699` |
| [`profile`](docs/modules/profile.md) | `import inspect.profile` | `build.profile` | PGO/LTO `ProfileData` (`bench`), ISA `BuildTarget` with scalar fallback (`kernels.cpu`), vector remarks & code-size reports | `90700..90799` |
| [`artifacts`](docs/modules/artifacts.md) | `import inspect.artifacts` | `build.artifacts` | Paired `Manifest`, SPDX/CycloneDX `Sbom` (`codec.json`), subject-bound SLSA `Provenance` (repro != signature) | `90800..90899` |
| [`spec`](docs/modules/spec.md) | `import inspect.spec` | `spec` | Bounded state-space `Model` (`state.Revision`, frozen truth tables), safety/liveness, replayable counterexamples, TLA+/Alloy export | `90900..90999` |
| [`proof`](docs/modules/proof.md) | `import inspect.proof` | `verify.proof` | `Obligation`/`Assumption`, SMT-LIB2/Lean 4/SPARK export, receipt-bound fail-closed `ProofReport` (`unknown != verified`) | `91000..91099` |

## Documentation

- [Architecture & Acyclic DAG](docs/architecture.md) · [API Design Standard](docs/api-design.md)
- [Ownership, Lifetime (`-gc none`) & Error Atomicity](docs/ownership-lifetime.md) · [Mathematical Laws](docs/laws.md)
- [Behaviour Contracts (DRIFT)](docs/contract.md) · [Verification Strategy](docs/testing.md)
- [DRIFT Governance](docs/governance.md) · [Evidence & Reproducibility](docs/evidence.md) · [Release Checklist](docs/release.md)

## Verification & Development

Toolchain and policy pins live in machine-readable files:
[`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
[`tools/drift/revision`](tools/drift/revision), and
[`.github/workflows/ci.yml`](.github/workflows/ci.yml).
Behavioural assurance covers **11 contracts / 108 cases** under `.drift/contracts/`.

```sh
export V_C_ERROR_BUG_REPORT_DISABLED=1
make check             # full gate: imports, docs, ext-probe, fmt, vet, test, lsan, lint, drift, provenance
```

<details>
<summary>Individual verification targets</summary>

```sh
make check-imports     # enforce acyclic Phase-07 DAG and strict v.mod / vlib allow-list
make check-docs        # verify version parity, Markdown links, DRIFT counts, and Quick Start snippet
make ext-probe         # verify external VMODULES consumer imports (GC default and -gc none ASan/LSan/UBSan)
make fmt               # verify V formatting across all 11 modules and examples
make vet               # fail on any v vet diagnostic across all .v files (including *_test.v)
make test              # run all native unit/law suites and examples (GC default)
make lsan              # run every test suite and example under -gc none + ASan/LSan/UBSan (0 leaks)
make lint              # run vlint check-config and full-tree scan (0 warnings/errors)
make drift-check       # validate .drift/ config, profile, and contracts
make drift-gate        # execute tools/drift/tests/ bridge suite + contract mutants and run drift gate
make bridge-provenance # verify SHA-256 digests of vendored tools/drift/bridges/drift_v
make package           # build reproducible source archive and SHA256SUMS manifests
```

</details>

GitHub Actions CI uses the pinned shared reusable workflows in
[`radoxv/.github`](https://github.com/radoxv/.github) (`v-library-ci.yml` and
`v-library-release.yml`). Native CI is not the protected DRIFT release gate;
see [DRIFT governance](docs/governance.md) and [evidence setup](docs/evidence.md).

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security Reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT License ([`LICENSE`](LICENSE)).
