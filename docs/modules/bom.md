# Module `inspect.bom`

- **Surface:** `inspect.bom` (Ecosystem BOM, declarative attestation chains & clean-room smoke coverage)
- **Import:** `import inspect.bom`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `codec.json`, `kernels.bytes`, `memory`
- **Error code range:** `91100..91199`

## Responsibility

Implements strict fail-closed Bill-of-Materials (BOM) dependency graph
validation, iterative cycle and missing-dependency path extraction, transitive
closure and DAG depth accounting, per-module declarative attestation chain
analysis with shortest paths to unattested exceptions, pinned historical
exception and strict attestation policy enforcement, clean-room smoke
installed-vs-exercised coverage evaluation, and deterministic RFC 8259 JSON
serialization.

Mechanism and policy are strictly separated: zero organization names, URLs, or
release versions are hardcoded in production code; every BOM manifest, coverage
policy, and smoke matrix is passed explicitly through structured specs or
strictly validated JSON.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `91101` | `invalid_input` | Non-positive `BomLimits`, zero `max_json_bytes`, or `.unset` `AnalysisOptions` discriminant |
| `err_uninitialized` | `91102` | `invalid_input` | Zero-value or destroyed `BomManifest`, `CoveragePolicy`, `SmokeMatrix`, or `BomReport` |
| `err_limit_exceeded` | `91103` | `limit_exceeded` | Node, edge, scenario, exception, diagnostic, or JSON byte budget exceeded |
| `err_out_of_bounds` | `91104` | `invalid_input` | Accessor index out of range |
| `err_json_invalid` | `91105` | `corrupt` | Malformed RFC 8259 JSON, duplicate object key, invalid UTF-8, or non-standard constant (`NaN`/`Infinity`) |
| `err_buffer_too_small` | `91106` | `limit_exceeded` | Undersized destination slice for `to_json_into` (0 bytes written) |
| `err_duplicate_entry` | `91107` | `conflict` | Duplicate module, dependency, provenance category, policy exception, smoke scenario, or module token |
| `err_invalid_schema` | `91108` | `invalid_input` | Unsupported `schema_version`, missing/unknown policy or smoke keys, invalid module/semver tag, or provenance mismatch |
| `err_missing_dependency` | `91109` | `conflict` | `BomReport.verify_gate()` failed because the BOM references an undefined dependency |
| `err_cycle_detected` | `91110` | `conflict` | `BomReport.verify_gate()` failed because the BOM dependency graph contains a directed cycle |
| `err_gate_failed` | `91111` | `conflict` | `BomReport.verify_gate()` failed on attestation policy or clean-room smoke coverage diagnostics |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `AttestationMode { unset, informative, strict }`, `CoverageGateMode { unset, from_policy, enforce_required }`, `SignatureCheckStatus { unset, not_run }`, `StaleExceptionStatus { unset, removed_from_bom, now_attested }`, `DiagnosticKind`.
- Limits & options: `BomLimits { max_nodes, max_edges, max_scenarios, max_exceptions, max_json_bytes, max_diagnostics }`, `ReportInputs { bom_source, workflow_source, policy_source }`, `AnalysisOptions { attestation_mode, installed_coverage_gate, exercised_coverage_gate, inputs }` (both `BomLimits` and `AnalysisOptions` expose `validate() !`).
- Validators: `is_valid_module_name(s string) bool` (`^[a-z][a-z0-9_]*$`), `is_valid_semver_tag(s string) bool` (`^v[0-9]+\.[0-9]+\.[0-9]+$`). Blank-string validation rejects the full Python 3 Unicode whitespace set (`str.strip()`).
- `BomManifest`: constructed via `new_manifest(spec ManifestSpec, limits BomLimits) !BomManifest` (`has_provenance_notes` enables explicit validation of empty provenance notes) or `parse_manifest_json(input []u8, limits BomLimits) !BomManifest`; query via `is_valid()`, `organization()`, `attested_category()`, `library_count()`, `direct_edge_count()`, `library_at(index)`, `find_library(module_name)`, `manifest_digest()`; release via `destroy()`.
- `CoveragePolicy`: constructed via `new_policy(spec PolicySpec, limits BomLimits) !CoveragePolicy`, `parse_policy_json(input []u8, limits BomLimits) !CoveragePolicy`, or `no_policy()` (zero-value `CoveragePolicy{}` fails closed); query via `is_valid()`, `is_loaded()`, `require_full_installed()`, `require_full_exercised()`, `exception_count()`, `exception_at(index)`; release via `destroy()`.
- `SmokeMatrix`: constructed via `new_smoke_matrix(spec SmokeMatrixSpec, limits BomLimits) !SmokeMatrix`, `parse_smoke_matrix_json(input []u8, limits BomLimits) !SmokeMatrix`, or `empty_smoke_matrix()` (explicit zero-scenario opt-out for graph/attestation-only runs; zero-value `SmokeMatrix{}` fails closed); query via `is_valid()`, `job_name()`, `scenario_count()`, `scenario_at(index)`; release via `destroy()`.
- `BomReport`: created by `analyze(manifest &BomManifest, policy &CoveragePolicy, smoke &SmokeMatrix, opts AnalysisOptions, limits BomLimits) !BomReport`; query via `is_valid()`, `passed()`, `verify_gate() !`, `signature_check()` (always `.not_run`), `verifies_cryptographic_signatures()` (always `false`), `is_drift_release_gate()` (always `false`), `graph_metrics()`, `is_acyclic()`, `is_complete()`, `missing_dependency_count()`, `missing_dependency_at(index)`, `shortest_cycle()`, `shortest_cycle_text()`, `attestation_summary()`, `declared_attested_modules()`, `declared_unattested_modules()`, `all_positive_chains()`, `module_chain_count()`, `module_chain_at(index)`, `find_module_chain(module_name)`, `accepted_exception_count()`/`accepted_exception_at()`, `unexpected_unattested_count()`/`unexpected_unattested_at()`, `stale_exception_count()`/`stale_exception_at()`, `smoke_summary()`, `installed_union()`, `missing_installed()`, `installed_only_union()`, `exercised_union()`, `missing_exercised()`, `scenario_coverage_count()`/`scenario_coverage_at()`, `diagnostic_count()`/`diagnostic_at()`, `to_json_into(mut dst, max_json_bytes) !int` (error-atomic), `to_json(max_json_bytes) !string` (caller-owned, validated via `codec.json.parse(..., .reject)`); release via `destroy()`.

## Invariants & Epistemic Boundaries

- **Declarative BOM metadata != cryptographic verification:** `signature_check()` is always `.not_run` and `verifies_cryptographic_signatures()` is always `false`. Passing `analyze()` verifies BOM flags, dependency closure, and pinned policy rules—never cryptographic signatures or live release registries.
- **Not a DRIFT release gate:** `is_drift_release_gate()` is always `false`.
- **Iterative graph algorithms & conservative materialization budget:** shortest directed cycles, Kahn topological transitive closures, and per-module shortest paths to unattested exceptions are purely iterative (no recursion) and invariant to input library/dependency order. Graph bitset scratch storage is `O(max_nodes^2 / 8)` bytes bounded by `limits.max_nodes`. `limits.max_json_bytes` also serves as the conservative aggregate memory materialization budget (using `sizeof` record/descriptor sizes, lazy diagnostic backing capacity, and cloned string bytes with NUL terminators) across report-owned records, diagnostics, attestation paths, and scenario coverage lists during `analyze()` (typically ~2–3× compact JSON size on short-identifier graphs), rejecting oversized materializations with `err_limit_exceeded` before allocation.
- **JSON schema & intentional fail-closed strictness:** emitted JSON matches the `coverage_report.py` report structure (`schema_version`, `ok`, `inputs`, `graph`, `attestations`, `smoke_coverage`, `errors`) plus the additive `attestations.module_chains` array (RV04 per-module chains & shortest paths). Input parsing accepts string or JSON `null` for `organization` (rejecting other non-string types), rejects non-string `repo` fields and whitespace-only scenario names; `empty_smoke_matrix()` provides an explicit opt-out for graph/attestation-only runs without smoke scenarios.
- **Error-atomic serialization:** `to_json_into` preflights exact encoded byte length and limits before writing any byte to `dst`.
