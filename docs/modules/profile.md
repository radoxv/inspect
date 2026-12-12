# Module `inspect.profile`

- **V6 Surface:** `build.profile` (P2)
- **Import:** `import inspect.profile`
- **Layer:** 2
- **Allowed runtime imports:** `inspect`, `inspect.builds`, `base.errors`, `bench`, `bench.analysis`, `kernels.cpu`, `math`, `memory`
- **Error code range:** `90700..90799`

## Responsibility

Manages PGO/LTO workload profile attribution bound to a validated
`builds.BuildPlan` (`bench.Environment` and `bench.analysis.DistributionSummary`
using validated `p50`), safe CPU ISA specialization with mandatory scalar
baseline fallback (reusing `kernels.cpu.choose_kernel`), pinned compiler
vectorization remark parsing, and precision-preserving `.text`/I-cache
code-size trade-off analysis.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90701` | `invalid_input` | Invalid workload/summary/target/pin (mapped locally)/limits or `.unset` enum |
| `err_uninitialized` | `90702` | `invalid_input` | Uninitialized `BuildPlan`, `ProfileData`, `BuildTarget`, `VectorizationReport`, or `CodeSizeReport` |
| `err_non_representative` | `90703` | `invalid_input` | PGO/LTO workload lacks `representative_attested == true` or valid `bench.Environment` |
| `err_non_portable_flag` | `90704` | `invalid_input` | Host-bound flag (`-march=native`, `-mcpu=native`, `-mtune=native`) or ISA flag on scalar fallback rejected |
| `err_missing_fallback` | `90705` | `invalid_input` | Target candidate set has no matching-arch scalar baseline (`required_features == 0`) fallback |
| `err_limit_exceeded` | `90706` | `limit_exceeded` | Remarks or section count exceeds configured cap |
| `err_out_of_bounds` | `90707` | `invalid_input` | Accessor index out of range |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `OptMode`, `FallbackPolicy`, `RemarkStatus`.
- `WorkloadSpec { name, workload_digest, sample_count, env bench.Environment, representative_attested bool }`.
- `ProfileData`: created by `collect_profile(plan &builds.BuildPlan, workload WorkloadSpec, mode OptMode, summary analysis.DistributionSummary) !ProfileData` (verifies `summary.valid`, `summary.count == workload.sample_count`, finite non-negative `summary.p50`); query via `is_valid()`, `plan_cache_key()`, `digest()`, `mode()`, `is_representative()`, `p50_ns()`; release via `destroy()`.
- `TargetSpec { name, arch cpu.Arch, required_features u64, priority int, opt_mode OptMode, cflags []string }`.
- `BuildTarget`: selected by `select_target(plan &builds.BuildPlan, host cpu.Features, candidates []TargetSpec, fallback FallbackPolicy) !BuildTarget`; query via `is_valid()`, `plan_cache_key()`, `name()`, `arch()`, `required_features()`, `opt_mode()`, `cflag_count()`, `cflag_at(i)`, `used_fallback()`; release via `destroy()`.
- `VectorRemark`, `VectorizationReport`: created by `parse_vector_remarks(compiler_pin inspect.ToolchainPin, remarks_text string, max_remarks int) !VectorizationReport`; query via `is_valid()`, `remark_count()`, `vectorized_count()`, `missed_count()`, `vectorization_ratio() ?f64` (widened `i64` sum; `none` when 0), `remark_at(i)`, `destroy()`.
- `SectionSize`, `CodeSizeReport`: created by `analyze_code_size(binary_digest inspect.Digest, sections []SectionSize, baseline_text_bytes u64, icache_budget_bytes u64) !CodeSizeReport`; query via `is_valid()`, `text_bytes()`, `total_bytes()`, `growth_ratio() ?f64` (ordered `u64` subtraction before float division), `exceeds_icache_budget() bool`, `section_count()`, `section_at(i)`, `destroy()`.

## Invariants & Epistemic Boundaries

- Never duplicates the builder (`inspect.builds`) or CPU probe (`kernels.cpu`).
- Rejects unguarded `-march=native` / `-mcpu=native` flags and always guarantees a baseline scalar target when host lacks optional SIMD ISA extensions.
- Observed PGO/LTO metrics and code-size ratios are diagnostic trade-offs, never WCET guarantees.
