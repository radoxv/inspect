# Changelog

All notable changes to `radoxv/inspect` are documented in this file.

## [Unreleased]

- Require 65% line coverage per executable library source file in Linux CI.

## 0.5.1

- Split BOM analysis into private graph, attestation, policy, and smoke-coverage phases without changing report behavior.
- Write build cache frames directly into caller buffers, reuse parser scratch, and update vlint, DRIFT, and shared CI pins.

## 0.5.0

- **Unsafe audit:** capture declaration annotations, unions and complete unsafe
  block spans; classify idioms, use canonical module confinement, and project
  public unsafe/FFI/unknown effects with deterministic witnesses and a baseline ratchet.
  `python3 tools/check_unsafe_ast.py --max-other-percent 10 --check-ratchet-repo ../security . ../security ../memory`
  compares the current tracked `inspect` sources and sibling Git snapshots against
  the pinned compiler AST, retaining both compile-time branches, and self-tests
  the in-memory ratchet (it does not enforce a stored baseline).
- **Breaking configuration change:** unsafe confinement allowlists and effect
  function lookups now require canonical module names such as `a.internal`
  instead of ambiguous short names such as `internal`.

- **Tooling (`vlint.toml`):** enable `vlint 0.3.6` rules `mem-spawn-stack-addr-leak = "error"` (`vlang/v#35004`) and `mem-uninit-voidptr-hazard = "warn"` (76/76 rules).
## 0.4.0
- **`inspect.bom` (`bom/`):** add pure-V, zero-hardcoded-policy ecosystem BOM
  auditor (`91100..91199`) with strict `codec.json`-backed fail-closed parsing
  (`parse_manifest_json`, `parse_policy_json`, `parse_smoke_matrix_json` plus
  structured `new_manifest`, `new_policy`, `new_smoke_matrix` constructors),
  iterative shortest directed cycle and missing-dependency path extraction,
  bitset Kahn transitive closures and max DAG depth, per-module declarative
  attestation chains with shortest paths to reachable `slsa_attested == false`
  modules (`signature_check == .not_run`, `verifies_cryptographic_signatures()
  == false`, `is_drift_release_gate() == false`), pinned historical exception /
  stale-exception / strict-mode policy evaluation, clean-room smoke installed
  vs exercised closure gating, and error-atomic RFC 8259 JSON serialization
  (`to_json_into` / `to_json`). Verified for exact metric, diagnostic, and
  report-structure parity on the 38-library snapshot (38/237/337/depth 10/38
  attested) and the historical 32-library snapshot (32/200/273/depth 10/25
  attested/2 all-positive chains), plus independent Floyd-Warshall/DFS/BFS law
  suites and 0-leak `-gc none` ASan/LSan/UBSan execution.
- **CI & Tooling:** enable Linux GCC ThreadSanitizer (`make tsan`,
  `make check-ci`, `run_tsan: true` in `.github/workflows/ci.yml`), update
  `vlint.toml` to all 74 rules (`build-prod-lto-perf`,
  `mem-unsafe-mut-alias-hazard`), bump `tools/drift/cli-version` to `0.16.2`,
  prepare `0.4.0` version parity, and add owner-approved DRIFT contract
  `.drift/contracts/inspect-bom.toml` + `tools/drift/tests/inspect_bom_drift_test.v`
  (13 cases, 62 mutants killed).

## 0.3.1
- **`inspect` (`parser.v`):** eliminate `-gc none` memory leak in struct-method
  resolution on same-module qualified parameters (`mod.Type`), disambiguate
  struct methods across homonymous modules and aliased imports by normalized
  directory identity, and normalize `..` segments across POSIX, relative,
  Windows drive, and UNC roots in `path_dir_norm` and `qual_module_name_parser`
  (preserving ordinary qualification under leading `..` and clamping traversal
  at absolute/drive/UNC roots).
- **`inspect.architecture` (`architecture/architecture.v`):** replace recursive
  `tarjan_strongconnect` with explicit heap-stack iterative Tarjan SCC detection
  plus `O(N log N)` heapsort and binary-search edge validation in `from_edges`
  (eliminating ASan stack overflow on deep cyclic graphs), normalize `..`
  segments across POSIX, Windows drive, and UNC roots in `qual_module_name`,
  preserve exact canonical matches before import suffix shortening, and fail
  closed (`err_invalid_config`) when physically distinct directories claim the
  same dotted canonical module name (while continuing to merge bare short names
  such as multiple `module main` entrypoints).
- **`inspect.api` (`api/diff_cache.v`):** resolve live signature IDs during
  `diff_surfaces_cached` Phase 2 LRU touches instead of reusing Phase 1 raw
  slot IDs, preventing ABA eviction-order corruption when earlier misses in the
  same diff evict and recycle freed signature slots.
- **`inspect.artifacts` (`artifacts/artifacts.v`):** sort `Manifest` V and C
  dependencies canonically by name in `build_manifest` so SPDX 2.3 SBOM,
  CycloneDX 1.5 SBOM, and SLSA v1.0 provenance exports are byte-for-byte
  deterministic under `BuildSpec` dependency permutation.
- **`inspect.profile` (`profile/profile.v`):** canonicalize `-0.0` to `+0.0` in
  `collect_profile` (`profile_digest` and `p50_ns()`), tokenize whitespace and
  forwarded prefixes (`/clang:`, `-Wa,`, `-Xclang`, `-arch:`, `/arch:`) in
  scalar ISA-flag checks, and scope the baseline `-m*` allowlist by candidate
  `cpu.Arch`.
- **`inspect.lifetimes` (`lifetimes/lifetimes.v`):** qualify `auto_owning`,
  `view_structs`, and `destroy_receivers` by normalized directory and module
  identity, unify explicit `owning_type_names`/`view_type_names` qualified and
  unqualified matching, and resolve imported aliases during `var_copy` and view
  escape checks.
- **`inspect.builds` (`builds/builds.v`):** fail closed on forged CRC32C wire
  frames with empty `art_name` or `art_path` in `decode_entry` with
  overflow-safe bounds checks, and compute `encode_entry_into` frame sizes in
  checked `u64` arithmetic before narrowing to `int`.
- **`inspect.generate` (`generate/generate.v`):** neutralize `*/`/`/*`/newlines
  in emitted C/V header comments, escape C11-reserved identifiers
  (digit-leading, C11 keywords, `__*`/`_[A-Z]*`, `<stddef.h>`/`<stdint.h>`
  types/macros, and leading `_` at file scope) with `id_` while preserving legal
  C11 member names (using `@<kw>` for V keywords in V FFI wrappers), fail closed
  (`err_invalid_config`) on sanitized field collisions, and use checked `u64`
  short-circuiting byte counting capped at `max_int - 1` (reserving the
  `bytestr()` NUL terminator) in `ByteWriter`.

## 0.3.0

- **`inspect.effects` (`effects/scc_worklist.v`):** add opt-in iterative Tarjan
  SCC condensation and topological differential worklist propagation via
  `PropagationMode` (`.unset`, `.round_robin_fixpoint`, `.scc_worklist`) and
  `audit_with_propagation`, plus `EffectAuditReport` accessors
  `propagation_mode()`, `scc_count()`, and `worklist_steps()`. Preserves
  existing `audit()` round-robin `max_fixpoint_iters` budget semantics and
  `is_sound_effect_system() == false` identically while delivering `O(V + E)`
  convergence in a single condensation pass (`fixpoint_iterations() == 1`) with
  100% bit-exact parity against `audit()` and naive Bellman-Ford relaxation on
  all graphs where round-robin converges within budget.
- **`inspect.api` (`api/diff_cache.v`):** preserve `diff_surfaces` unchanged
  (0 drift) and add opt-in bounded structural signature-comparison memoization
  via `DiffCache` (`DiffCacheConfig`, `DiffCacheEvictionPolicy` `.fifo`/`.lru`,
  `new_diff_cache`, `diff_surfaces_cached`, `clear`, idempotent `-gc none`
  `destroy()`). Cache keys verify exact canonical `Signature` pairs,
  `DiffPolicy.strictness`, and both `ToolchainPin` descriptors (with
  SHA-256 `surface_digest()` surface-ID reuse), maintain `O(max_entries)`
  bounded slot counts via reference-counted interning and backward-shift
  open-addressed deletion, and commit cache updates transactionally only after
  the full diff succeeds within `max_changes` (zero partial mutation on any
  rejection).
- **Verification & DRIFT:** add independent differential-oracle law suites for
  SCC worklist propagation and multi-version `DiffCache` parity, and expand
  DRIFT coverage to 11 contracts / 133 cases (awaiting explicit owner approval).

## 0.2.0

- **`inspect.builds` (`builds/invalidation.v`):** add incremental multi-target
  build invalidation via `BuildGraph` (flat CSR reverse adjacency lists
  `O(V + E)` and min-heap Kahn canonical topological ordering),
  `plan_invalidation`, and `plan_invalidation_diff` covering reverse transitive
  closures, source and generated input/output chains, removed/added
  dependencies, toolchain/flag rebuilds, explicit fail-closed
  `UnknownInputPolicy` (`.reject` vs `.rebuild_all_conservative`), additive
  error codes `err_unknown_target` (`90611`) and `err_unknown_input` (`90612`),
  and idempotent `-gc none` `destroy()`.
- **`inspect.api` (`api/rename.v`):** add opt-in bounded-Levenshtein rename
  suggestion post-pass (`bounded_levenshtein`, `suggest_renames`,
  `RenamePolicy`, `RenameMatchPolicy`, `RenameReport`) with strict
  `(module_name, kind, receiver_type, param_arity, return_arity)` bucket
  pre-filtering, length-window binary search, reusable zero-alloc UTF-8 scalar
  banded DP rows, canonical `(distance, module, kind, receiver, old_name, new_name)`
  tie-breaking with explicit `.one_to_one_greedy` vs `.strict_unique_best`
  ambiguity policies, honest epistemic predicate
  `is_complete_rename_proof() == false`, and byte-for-byte invariance of
  `diff_surfaces` / `ApiDiff`.
- **CI, Release & Verification:** refresh pinned `v_deps` in
  `.github/workflows/ci.yml`, enable `attach_drift_evidence: true` in
  `.github/workflows/release.yml`, add independent differential-oracle law
  suites for reverse closure / clean-build simulation and full Wagner-Fischer
  DP matching, and expand DRIFT coverage to 11 contracts / 122 cases.

## 0.1.2

- **`inspect.artifacts` (`artifacts/artifacts.v`):** fix `-gc none` memory leak in
  `JsonBuf` when emitted SPDX 2.3, CycloneDX 1.5, or SLSA JSON exceeds the
  4096-byte initial capacity by marking the owned builder buffer `.noslices`
  during growth (clearing `.noslices` before handing the immutable buffer to
  `SbomDocument`) and guarding `ensure()` against `int` length overflow.
- **`inspect.builds`, `inspect.architecture`, `inspect.proof`:** prevent `-gc none`
  reallocation leaks by setting `.noslices` on `BuildCache.entries` (growth past
  64), `check_rules` `violations` (growth past 64, cleared before returning
  `ArchReport`), and local scratch/export byte buffers in `proof/proof.v`
  (including `lean_ident_str('')` initial capacity `id.len + 8`).

## 0.1.1

- **`inspect` (`parser.v`):** eliminate file-order-dependent concrete call-edge
  resolution across homonymous imported modules (e.g. `x.util` vs `y.util`);
  resolve unambiguously by canonical module path/directory when unique and leave
  ambiguous or absent homonymous imports conservative (`callee_decl_id == -1`).

## 0.1.0

- Root module `inspect` (`90000..90099`): zero-FFI FIPS 180-4 SHA-256 `Digest`,
  40-hex `ToolchainPin` (including C backend), single-pass bounded V lexer/AST
  and located `BodyFact` IR with canonical path-sorted declaration IDs
  (`Project`, `SourceFile`, `Decl`, `UnsafeSite`, `CallEdge`), conservative
  `CallGraph` bound to `project_digest()`, `EdgeList`, and policy-driven
  `scan` (`Finding`, `RuleSpec`, `ScanReport`).
- Submodule `inspect.architecture` (`90100..90199`): `DependencyGraph` with
  canonical nested-module resolution and self-import retention, Kahn
  topological sort (`ModuleList`), Tarjan SCC elementary cycle extraction,
  direct/transitive `ArchitectureRule` enforcement, and fail-closed
  `UnsafeAuditReport` (`claims_complete_safety() == false`).
- Submodule `inspect.api` (`90200..90299`): single-AST `ApiSurface` extraction
  with receiver-qualified lookup and `CostContract` parsing, versioned
  `ApiRule` checks, and orthogonal source/ABI `ApiDiff` (`memory.layout`,
  field visibility narrowing, enum discriminant shifts, `.source_only` vs
  `.source_and_abi`).
- Submodule `inspect.effects` (`90300..90399`): validated `EffectSet` bitmask
  lattice, capability import tracking, explicit `UnknownEdge` propagation for
  dynamic dispatch / indirect calls / C FFI / untyped receivers, project-digest
  pairing guard, and monotone fixed-point auditing (`is_sound_effect_system() == false`).
- Submodule `inspect.lifetimes` (`90400..90499`): static `-gc none` and
  view/lease audit over shared `BodyFact` IR (`OwnershipRule`, `EscapeSite`,
  `CopySite`, `ReleasePath`, `UnknownSite`) with explicit non-borrow-checker
  disclosure (`is_borrow_checker() == false`, `has_false_negatives() == true`).
- Submodule `inspect.generate` (`90500..90599`): provenance-stamped
  deterministic C11 (`_Static_assert` / `_Alignof`) and V FFI bindings via
  `memory.layout`, boundary/negative test skeletons (`claims_complete_coverage == false`),
  Markdown API docs, and AST-derived `codec.schema.Schema`.
- Submodule `inspect.builds` (`90600..90699`): pinned `BuildSpec`, acyclic
  dependency-DAG `BuildPlan` with toolchain/C-compiler/flag-sensitive canonical
  cache keys, and error-atomic CRC32C-framed `BuildCache` (`codec`, `freeze()`,
  `lookup`, `record_artifact`, non-reproducible digest conflict detection).
- Submodule `inspect.profile` (`90700..90799`): `BuildPlan`-bound PGO/LTO
  `ProfileData` (`bench`, `bench.analysis`), ISA `BuildTarget` specialization
  with mandatory scalar baseline fallback (`kernels.cpu`) and strict baseline
  flag allowlisting, compiler vectorization remark parsing (`missing != 0`),
  and `2^53`-safe `.text` I-cache `CodeSizeReport`.
- Submodule `inspect.artifacts` (`90800..90899`): paired `Manifest`
  (`base.clock`) separating timestamp-independent `reproducibility_digest()`
  from `manifest_digest()`, strict `codec.json`-validated SPDX 2.3 and
  CycloneDX 1.5 SBOM export, and subject-bound SLSA v1.0-shaped `Provenance`
  with fail-closed tri-state `TrustPolicy` (`is_drift_release_gate() == false`).
- Submodule `inspect.spec` (`90900..90999`): explicit bounded BFS/DFS
  state-space model checker with declared `initial_state_ids`, `state.Revision`
  monotonicity enforcement, frozen per-state truth tables (zero retained
  callbacks), safety vs liveness lasso counterexamples with digest-checked
  replay, and faithful TLA+ (`[]<>` + `WF`) and Alloy export
  (`is_universal_proof() == false`).
- Submodule `inspect.proof` (`91000..91099`): commit- and model-digest-bound
  `ProofSpec` with explicit `expr_format` and assumptions, per-obligation
  SMT-LIB2 `(push)/(assert (not ...))/(check-sat)/(pop)`, Lean 4, and SPARK Ada
  export, and `spec_digest`-bound fail-closed `ProofReport` enforcing
  `unknown`/`timeout`/`unsupported`/audit waivers != `verified`
  (`is_drift_release_gate() == false`).
- Verified locally with `make check`: `check-imports`, `check-docs`,
  `ext-probe` (GC + `-gc none` ASan/LSan/UBSan), `fmt`, `vet`, 22 native
  unit/law suites + example, `lsan` (0 leaks), `vlint` schema v2 (0
  diagnostics), `bridge-provenance`, and 11 owner-approved DRIFT 0.3 contracts /
  108 cases (`gate green`, 0 survived mutants).
