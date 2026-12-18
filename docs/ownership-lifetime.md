# Ownership, Lifetime (`-gc none`) & Error Atomicity — `radoxv/inspect`

`radoxv/inspect` compiles and runs under both default Boehm GC and `-gc none`,
verified with **0 leaks** under Linux GCC ASan/LSan/UBSan (`make lsan` and
`make ext-probe`) and **0 diagnostics** under `vlint` (`make lint`).

## 1. Uniform Input Borrowing & Single Ownership

- **Borrowed constructor inputs:** every constructor and analysis function
  (`parse_project`, `from_edges`, `new_model`, `new_proof_spec`, `plan_build`,
  `collect_profile`, `select_target`, `build_manifest`, `create_provenance`,
  `check_rules`, `audit`, etc.) treats all caller-provided structs, strings,
  and slices as **borrowed for the duration of the call** and deep-clones every
  retained allocation (including nested strings and slices, and `ToolchainPin`'s
  five string fields) with full rollback on error. Callers may safely free all
  input buffers immediately after construction.
- **Idempotent `destroy()`:** every heap-owning type releases all owned strings,
  slices, and nested records in reverse ownership order, zeroes fields, and sets
  `initialized = false`. Calling `destroy()` multiple times or on a zero value
  is a safe no-op. Never shallow-copy an owning struct and destroy both copies.
- **No retained callbacks:** `spec.new_model` evaluates `PropertySpec.predicate`
  once per state during construction and freezes the boolean truth tables inside
  `Model`; no function pointer or raw `voidptr` is ever retained after return.

### Owning Types Requiring `destroy()` Under `-gc none`

| Module | Owning types |
| --- | --- |
| `inspect` | `Project`, `EdgeList`, `CallGraph`, `ScanReport` |
| `inspect.architecture` | `ModuleList`, `DependencyGraph`, `ArchReport`, `UnsafeAuditReport` |
| `inspect.api` | `ApiSurface`, `ApiDiff`, `DiffCache`, `ApiCheckReport`, `RenameReport` |
| `inspect.effects` | `EffectAuditReport` |
| `inspect.lifetimes` | `LifetimeAuditReport` |
| `inspect.generate` | `GenerateResult` (and returned `codec.schema.Schema`) |
| `inspect.builds` | `BuildPlan`, `BuildCache`, `BuildArtifact`, `BuildGraph`, `InvalidationPlan` |
| `inspect.profile` | `ProfileData`, `BuildTarget`, `VectorizationReport`, `CodeSizeReport` |
| `inspect.artifacts` | `Manifest`, `SbomDocument`, `Provenance` |
| `inspect.bom` | `BomManifest`, `CoveragePolicy`, `SmokeMatrix`, `BomReport` |
| `inspect.spec` | `Model`, `ExploreReport` |
| `inspect.proof` | `ProofSpec`, `ProofReport` |

### Value, Borrowed, and Caller-Owned String Types

- **Pure 0-heap value types:** `Digest`, `Span`, `EffectSet`, `ProvenanceCheck`,
  enum discriminants.
- **Non-owning borrowed records (`*_at`, `find_*`, `toolchain()`, `counterexample_view()`, `BuildCache.get()`, `lookup()`):**
  return shallow copies of records whose strings/slices alias memory owned by
  the parent container. Callers must **never** free fields of returned records,
  and all borrowed views become invalid upon parent `destroy()` or mutating
  operations such as `BuildCache.put()`.
- **Caller-owned strings (`Digest.hex`, `spec.export_tla_plus`, `spec.export_alloy`, `proof.export_obligations`, `artifacts.export_slsa_json`, `bom.BomReport.to_json`):**
  return a freshly allocated `string` owned by the caller; under `-gc none`,
  release it with `unsafe { s.free() }`.

## 2. Error Teardown & `-gc none` Discipline

- All errors are constructed with `base.errors.new_literal(code, category, '...')`
  using compile-time literal messages and module-local codes (`90000..91199`).
  Under `-gc none`, release caught errors via `base.errors.destroy_error(err)`.
- Multi-step constructors guard partial allocations with explicit rollback
  (`mut ok := false; defer { if !ok { ... } }`) so rejected calls leak 0 bytes.
- **V 0.5.3 `-gc none` escape-analysis note (`vlang/v#33658`):** `Digest` uses
  four scalar `u64` words instead of `[32]u8` so containing structs do not
  trigger V's `escaping_fixed_array_view_sources` heap promotion. For large
  owners whose address is passed to `&T` methods returning `!bool` (such as
  `spec.ExploreReport.replay_counterexample`), `-gc none` callers that observe
  stack-to-heap promotion should allocate via `&T{}` and pair `destroy()` with
  `unsafe { free(ptr) }`, as verified in `spec/spec_test.v` and
  `spec/spec_laws_test.v`.
- No C FFI exists inside `radoxv/inspect`; `unsafe` blocks are confined to
  documented `-gc none` deallocation (`free`) and `.noslices` array flags.

## 3. Error Atomicity Guarantees

- `BuildCache.put` validates artifact digest, size limits, policy, and capacity
  before inserting; rejected puts leave `len()`, `hits()`, `misses()`, and
  stored entries unchanged. `api.diff_surfaces_cached` stages all cache updates
  and commits only after the entire `ApiDiff` succeeds within `max_changes`, so
  any rejection (invalid policy, uninitialized input, or `err_limit_exceeded`)
  leaves `DiffCache` entries, surface index, eviction order, and counters
  completely untouched.
- `*_into` buffer writers (`Digest.format_hex_into`, `builds.encode_entry_into`,
  `bom.BomReport.to_json_into`) require `dst.len` (not merely `cap`) to hold
  the full output before writing any byte; undersized buffers return
  `err_buffer_too_small` with zero bytes modified.
- Failed analyses, diffs, model checks, or evaluations never mutate their input
  owners.

## 4. Concurrency Contract

All types are **single-owner / externally synchronized** for mutation. Immutable
initialized objects are safe for concurrent read-only queries once constructed
provided no thread calls `destroy()` while readers are active. No background
threads or global mutable state exist anywhere in the library.
