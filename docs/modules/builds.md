# Module `inspect.builds`

- **V6 Surface:** `build` (P1 — hosted at `inspect.builds` to avoid shadowing `vlib/build`)
- **Import:** `import inspect.builds`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `codec`, `kernels.bits`, `memory`
- **Error code range:** `90600..90699`

## Responsibility

Defines pinned reproducible build specifications, dependency-DAG validation and
topological ordering, toolchain/C-compiler/flag/input-sensitive content-addressed
cache keys, and bounded CRC32C-framed incremental `BuildCache` (`codec` framing
+ `kernels.bits.crc32c`) with explicit `lookup`, `record_artifact`, and `freeze()`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90601` | `invalid_input` | Invalid `BuildSpec`, `BuildLimits`, `ToolchainPin` (mapped locally), or `.unset` enum |
| `err_uninitialized` | `90602` | `invalid_input` | Uninitialized `BuildPlan`, `BuildCache`, or `BuildArtifact` |
| `err_unpinned_dependency` | `90603` | `invalid_input` | Dependency missing 40-char ASCII hex commit SHA or valid content digest |
| `err_cycle_detected` | `90604` | `conflict` | Dependency DAG contains a cycle |
| `err_unknown_dependency` | `90605` | `not_found` | `DepLock` references an undeclared dependency name |
| `err_limit_exceeded` | `90606` | `limit_exceeded` | Dependency, C dep, input, flag, cache entry, or artifact size limit exceeded |
| `err_cache_policy_denied` | `90607` | `conflict` | Write attempted on `.disabled` or `.read_only` cache, or `freeze()` on `.disabled` |
| `err_digest_mismatch` | `90608` | `corrupt` | Artifact bytes do not match declared digest or CRC32C frame failed verification |
| `err_buffer_too_small` | `90609` | `invalid_input` | Caller `dst.len` too small for `encode_entry_into` |
| `err_out_of_bounds` | `90610` | `invalid_input` | Index out of bounds |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `IsolationPolicy`, `CachePolicy`, `BuildMode`.
- `DepLock`, `CDepPin`, `BuildInput`, `BuildLimits`, `BuildSpec`.
- `BuildPlan`: created by `plan_build(spec BuildSpec, limits BuildLimits) !BuildPlan`; query via `is_valid()`, `name()`, `version()`, `toolchain()`, `mode()`, `isolation()`, `cache_key() inspect.Digest`, `dep_count()`, `dep_order_at(i)`, `dep_at(i)`, `c_dep_count()`, `c_dep_at(i)`, `input_count()`, `input_at(i)`, `flag_count()`, `flag_at(i)`; release via `destroy()`.
- `BuildArtifact`: `is_valid()`, `name()`, `path()`, `digest()`, `cache_key()`, `byte_len()`, `from_cache()`, `payload_view()`, `destroy()`.
- `BuildArtifactView`: non-owning view (`name`, `path`, `digest`, `cache_key`, `byte_len`, `payload_view []u8`; invalidated by `put` or `destroy`).
- `BuildCache`: `new_cache(max_entries int, max_entry_bytes u64, policy CachePolicy) !BuildCache`, `freeze() !` (transitions `.read_write` to `.read_only` retaining populated entries), `is_valid()`, `policy()`, `len()`, `cap()`, `hits()`, `misses()`, `get(key inspect.Digest) ?BuildArtifactView`, `put(art &BuildArtifact) !`, `destroy()`.
- Free functions: `lookup(plan &BuildPlan, mut cache BuildCache) ?BuildArtifactView`, `record_artifact(plan &BuildPlan, mut cache BuildCache, output_path string, output_bytes []u8) !BuildArtifact`, `encode_entry_into(art &BuildArtifact, mut dst []u8) !int`, `decode_entry(wire []u8, max_bytes u64) !BuildArtifact`.

## Invariants & Epistemic Boundaries

- `BuildPlan.cache_key()` deterministically commits to toolchain (`v_version`, `v_commit`, `target_os`, `target_arch`), `mode`, `isolation`, exact ordered `flags`, canonically sorted `deps`, `c_deps`, and `inputs`. Changing any flag or toolchain pin changes `cache_key()`.
- `BuildCache.put` is error-atomic: rejected writes leave `len()`, `hits()`, `misses()`, and stored entries unchanged.
- Does not spawn shell processes or guarantee OS container/sandbox isolation on its own.
