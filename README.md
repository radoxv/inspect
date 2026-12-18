# inspect

[![CI](https://img.shields.io/github/actions/workflow/status/radoxv/inspect/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/radoxv/inspect/actions/workflows/ci.yml)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5D87BF?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-455A64?style=flat-square)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-rad--ox-EA4AAA?style=flat-square&logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Static V source inspection, architecture/API/effect/lifetime auditing,
code generation, build/profile/SBOM manifests, bounded model checking
(TLA+/Alloy), and proof-obligation reports (SMT-LIB2/Lean/SPARK).

- **One shared AST/IR (`import inspect`):** every analysis and generation submodule reuses a single bounded V lexer/parser, `Project`, `CallGraph`, and SHA-256 `Digest`.
- **Conservative unknowns:** unresolvable calls, aliasing, and solver timeouts stay marked `.unknown` instead of silently passing.
- **GC and `-gc none`:** owning projects, graphs, and reports release memory via `destroy()`; Linux CI checks 0 leaks under ASan/LSan/UBSan.

## Installation

Add `inspect` and its direct dependencies to your `v.mod` (exact tested refs including transitive deps live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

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

For verified multi-module installation from pinned release tarballs, see the
[organization distribution guide](https://github.com/radoxv/.github/blob/main/README.md#ecosystem-bill-of-materials-bom-and-clean-room-smoke-test)
([`ecosystem/versions.json`](https://github.com/radoxv/.github/blob/main/ecosystem/versions.json)
and [`tools/bootstrap_vmodules.py`](https://github.com/radoxv/.github/blob/main/tools/bootstrap_vmodules.py)).

## Quick Start

Parse a V source file into `inspect.Project`, check that its dependency graph is
acyclic, and extract its public API surface:

```v
module main

import base.errors
import inspect
import inspect.api
import inspect.architecture

fn run() ! {
	pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    '0123456789abcdef0123456789abcdef01234567'
		c_compiler:  'gcc-13'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	lim := inspect.SourceLimits{
		max_files: 8, max_file_bytes: 65536, max_tokens: 4096, max_decls: 128
		max_calls: 256, max_imports: 64, max_body_facts: 256, max_findings: 64
	}
	mut proj := inspect.parse_project(pin, [
		inspect.SourceInput{
			path:    'demo/demo.v'
			content: 'module demo\nimport base.errors\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
		},
	], lim)!
	defer {
		proj.destroy()
	}

	mut dep_graph := architecture.from_project(&proj, architecture.GraphLimits{
		max_nodes: 32, max_edges: 64, max_cycles: 8, max_violations: 32
	})!
	defer {
		dep_graph.destroy()
	}
	assert dep_graph.is_acyclic()

	mut surf := api.extract_surface(&proj, api.ApiLimits{ max_symbols: 64, max_changes: 64 })!
	defer {
		surf.destroy()
	}
	assert surf.symbol_count() == 1
}

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('inspect quick start failed')
		exit(1)
	}
}
```

See [`examples/basic/main.v`](examples/basic/main.v) for bounded model checking
(`inspect.spec`), effect/lifetime audits, and artifact manifests (verified
leak-free under `-gc none` with `make lsan`).

## Modules

`inspect.builds` avoids colliding with `vlib/build`.

| Module | Import | Summary |
| :--- | :--- | :--- |
| [Inspect](docs/modules/inspect.md) | `import inspect` | V lexer/AST IR, `Project`, `CallGraph`, `Finding`/`RuleSpec`, `scan`, SHA-256 `Digest`, `ToolchainPin` |
| [Architecture](docs/modules/architecture.md) | `import inspect.architecture` | `DependencyGraph`, Tarjan SCC cycle checks, `ArchitectureRule`, `UnsafeAuditReport` |
| [API](docs/modules/api.md) | `import inspect.api` | `ApiSurface`, `Signature`, `CostContract`, `ApiRule`, source/ABI `ApiDiff`, bounded `DiffCache`, bounded-Levenshtein `RenameReport` |
| [Effects](docs/modules/effects.md) | `import inspect.effects` | Conservative `EffectSet`, `CapabilityUse`, `UnknownEdge`, round-robin & Tarjan SCC worklist call-graph audit |
| [Lifetimes](docs/modules/lifetimes.md) | `import inspect.lifetimes` | Static `-gc none` and view/lease checks (`OwnershipRule`, `EscapeSite`, `ReleasePath`) |
| [Generate](docs/modules/generate.md) | `import inspect.generate` | Provenance-stamped bindings (`memory.layout`), test skeletons, Markdown docs, `codec.schema` |
| [Builds](docs/modules/builds.md) | `import inspect.builds` | Pinned `BuildSpec`, `BuildPlan`, flag/toolchain-keyed `BuildCache`, incremental reverse-dep `BuildGraph` |
| [Profile](docs/modules/profile.md) | `import inspect.profile` | PGO/LTO `ProfileData`, ISA `BuildTarget`, vector remarks, code-size reports |
| [Artifacts](docs/modules/artifacts.md) | `import inspect.artifacts` | `Manifest`, SPDX/CycloneDX `SbomDocument`, subject-bound SLSA `Provenance` |
| [BOM](docs/modules/bom.md) | `import inspect.bom` | `BomManifest`, iterative cycle/closure/depth checks, declarative attestation chains (`signature_check == .not_run`), clean-room smoke coverage |
| [Spec](docs/modules/spec.md) | `import inspect.spec` | Bounded state-space `Model`, safety/liveness checks, counterexamples, TLA+/Alloy export |
| [Proof](docs/modules/proof.md) | `import inspect.proof` | `Obligation`/`Assumption`, SMT-LIB2/Lean 4/SPARK export, receipt-bound `ProofReport` |

## Scope & Limits

- **Not a sound effect system or borrow checker:** `inspect.effects` marks indirect calls and FFI as `UnknownEdge`; `inspect.lifetimes` is a static `-gc none` audit helper with known false negatives on aliasing and callbacks.
- **Bounded exploration, not universal proof:** `inspect.spec` explores finite state bounds; `inspect.proof` keeps `unknown`, `timeout`, and `unsupported` strictly distinct from `verified`.
- **Reproducibility is not a signature:** `inspect.artifacts` separates digest reproducibility from signing authority, `inspect.bom` keeps declarative BOM attestation flags distinct from cryptographic verification (`signature_check == .not_run`), and neither replaces [DRIFT](https://github.com/rad-ox/drift) release governance.

## Documentation

- [Architecture & Import DAG](docs/architecture.md) · [API Design](docs/api-design.md)
- [Ownership & Lifetime (`-gc none`)](docs/ownership-lifetime.md) · [Mathematical Laws](docs/laws.md)
- [Behaviour Contracts (DRIFT)](docs/contract.md) · [Testing](docs/testing.md) · [Governance](docs/governance.md) · [Evidence](docs/evidence.md) · [Release Checklist](docs/release.md)

## Verification & Development

Pins live in [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (12 contracts / 146
cases).

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check    # full local verification gate
V_C_ERROR_BUG_REPORT_DISABLED=1 make check-ci # full gate plus Linux GCC ThreadSanitizer
make package                                  # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

```sh
make check-imports     # enforce acyclic DAG and v.mod / vlib allow-list
make check-docs        # version parity, Markdown links, DRIFT counts, Quick Start check
make ext-probe         # external VMODULES consumer build (GC default and -gc none)
make fmt               # check V formatting
make vet               # reject v vet diagnostics across native production, test, and example files
make test              # run native unit/law suites and examples (GC default)
make lsan              # run native suites and examples under -gc none + ASan/LSan/UBSan
make tsan              # run selected suites under -gc none + Linux GCC ThreadSanitizer
make lint              # run vlint against vlint.toml
make drift-check       # validate .drift/ config, profile, and 12 contracts
make drift-gate        # run bridge suite + contract mutants + drift gate
make bridge-provenance # verify SHA-256 digests of vendored tools/drift/bridges/drift_v
```

</details>

Shared CI in [`radoxv/.github`](https://github.com/radoxv/.github) runs docs
checks, native Linux/Windows tests, Linux ASan/LSan/UBSan checks, `vlint`, and
DRIFT schema validation. The mutation-backed DRIFT gate runs locally and on
protected releases.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT — see [`LICENSE`](LICENSE).
