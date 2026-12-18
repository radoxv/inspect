# Mathematical Laws & Independent Oracles — `radoxv/inspect`

Every module in `radoxv/inspect` is tested not only by unit and boundary cases
but by algebraic, metamorphic, and differential law tests using independent
reference oracles and pinned deterministic seeds (`check.Seed`). Law tests
never reuse internal production predicates as their own oracle.

## 1. Root Module `inspect`

- **FIPS 180-4 SHA-256 Official Vectors & Avalanche:** `sha256_bytes` matches
  official NIST FIPS 180-4 / RFC 6234 digests (`""`, `"abc"`, 448-bit block
  boundary, multi-block message) and satisfies strict sensitivity (flipping any
  single bit changes the digest).
- **Digest Hex Round-Trip:** `digest_from_hex(d.hex()) == d` for all generated
  byte buffers; invalid lengths or non-hex bytes fail closed.
- **Deterministic Parse & Span Bounds:** parsing the same `[]SourceInput` twice
  yields identical declaration counts, names, digests, and valid spans
  (`0 <= start_byte <= end_byte <= file.byte_len`, `line >= 1`, `col >= 1`).
- **CallGraph Conservatism:** every dynamic dispatch, indirect function-pointer
  call, or unresolved external call increments `unknown_edge_count()` and
  preserves `is_conservative_for_dynamic_dispatch() == true`.

## 2. `inspect.architecture`

- **Topological Order Validity (Independent Edge Oracle):** whenever
  `graph.is_acyclic()` is true, `topological_order()` returns a permutation of
  all nodes where for every edge `(u, v)`, `pos(u) < pos(v)` (or dependency
  precedence order as documented) verified by an independent O(|V|+|E|) oracle.
- **Cycle Completeness:** introducing any back-edge into a DAG makes
  `is_acyclic() == false`, causes `topological_order()` to fail with
  `err_cycle_detected`, and yields at least one explicit `CyclePath` whose
  consecutive pairs are all genuine edges in the input graph.
- **Transitive Closure Monotonicity:** every direct edge `(u, v)` appears in
  `transitive_deps(u)`, and adding edges never shrinks `transitive_deps(u)`.

## 3. `inspect.api`

- **Reflexivity (`diff(S, S)`):** diffing any `ApiSurface` against itself yields
  `overall_compat() == .identical`, `change_count() == 0`,
  `is_source_compatible() == true`, and `is_abi_compatible() == true`.
- **Source vs ABI Distinction:** reordering public struct fields or enum
  variants with identical names preserves or distinguishes ABI breakage
  (`abi_breaking`) explicitly, while removing a public function yields
  `source_breaking` (and `is_source_compatible() == false`).
- **Surface Digest Invariance:** identical public signatures produce identical
  `surface_digest()` regardless of private function body edits or comment
  whitespace (modulo doc presence when required by rule).

## 4. `inspect.effects`

- **Lattice Laws on `EffectSet`:** union is commutative (`A ∪ B == B ∪ A`),
  associative (`(A ∪ B) ∪ C == A ∪ (B ∪ C)`), idempotent (`A ∪ A == A`), and
  has identity `effect_none`.
- **Monotone Fixpoint Soundness (Relative to Observed CallGraph):** for every
  function `f`, `direct(f) ⊆ transitive(f)`; for every resolved edge `f -> g`,
  `transitive(g) ⊆ transitive(f)`; for every `UnknownEdge` from `f`,
  `effect_unknown ∈ transitive(f)`.
- **Epistemic Invariant:** `is_sound_effect_system()` is always `false`.

## 5. `inspect.lifetimes`

- **Rule Monotonicity & Positive/Negative Separation:** adding an owning type
  without `destroy()` triggers `missing_destroy_method`; adding an idempotent
  `destroy()` eliminates that finding.
- **Explicit False-Negative Disclosure:** `is_borrow_checker()` is always
  `false` and `has_false_negatives()` is always `true`; callbacks/aliasing sites
  record explicit `UnknownSite` entries rather than claiming safety.

## 6. `inspect.generate`

- **Byte-for-Byte Reproducibility (Idempotence):** invoking `generate_bindings`,
  `generate_tests`, `generate_docs`, or `generate_schema` twice on identical
  inputs produces byte-identical output and identical `content_digest`.
- **Independent C11 ABI Layout Oracle:** C11 `_Static_assert(sizeof(...))`,
  `_Alignof(...)`, and `_Static_assert(offsetof(...))` assertions emitted by
  `generate_bindings` are verified against an independent alignment/offset
  calculation (not reusing the generator's own layout function) and C11 syntax
  probed with `gcc -std=c11 -fsyntax-only`.
- **Schema Round-Trip Fidelity:** `generate_schema` maps every supported V
  struct field to its exact `codec.schema.FieldKind` and rejects unsupported
  field types fail-closed.

## 7. `inspect.builds`

- **Cache Key Sensitivity (Metamorphic):** mutating any single toolchain field
  (including `c_compiler`), build mode, compiler flag, dependency commit/digest,
  C dep digest, or input digest changes `plan.cache_key()`.
- **Permutation Invariance of Canonical Ordering:** permuting the input order
  of independent `DepLock` entries or `BuildInput` entries produces the exact
  same canonical `cache_key()`.
- **CRC32C Cache Frame Round-Trip & Corruption Detection:** encoding and
  decoding a `BuildArtifact` via `builds.encode_entry_into` /
  `builds.decode_entry` preserves every field exactly; flipping any byte in the
  framed wire payload fails closed with checksum/framing error (`90608`), and
  an undersized destination leaves sentinel bytes untouched (`90609`).
- **Error Atomicity & Read-Only Freeze:** `cache.freeze()` preserves populated
  entries for read-only hits while rejecting overwrites atomically (`90607`)
  without mutating `len()`, `hits()`, `misses()`, or stored entries.

## 8. `inspect.profile`

- **Scalar Fallback & Flag Hygiene:** for any synthetic `kernels.cpu.Features`
  mask (including zero SIMD features), `select_target` with
  `.require_scalar_fallback` matches `host.arch()`, rejects non-portable host
  flags (`-march=native`) and ISA flags on scalar candidates (`90704`), and
  never selects an unsupported feature bit.
- **Precision Near `2^53`:** `growth_ratio()` computes ordered `u64`
  subtraction before float conversion so `base = 2^53`, `text = 2^53 + 1`
  reports a strictly positive non-zero ratio.
- **Missing != Zero for Vectorization Ratio:** zero remarks yields
  `vectorization_ratio() == none`, never `0.0` or `NaN`.

## 9. `inspect.artifacts`

- **Strict RFC 8259 JSON Validity:** every SPDX 2.3, CycloneDX 1.5, and SLSA
  JSON document parses cleanly with zero errors under `codec.json.parse(..., .reject)`
  and contains expected schema/version, subject digest, and dependency entries.
- **Reproducibility vs Timestamp & Signature Orthogonality:** two manifests
  built at different `created_at` timestamps with identical plan/artifact
  digests satisfy `verify_reproducibility == .reproduced_match` (independent of
  signatures); swapped artifacts fail `build_manifest` (`90806`), and
  mismatched receipt subjects fail `create_provenance` (`90807`).

## 10. `inspect.spec`

- **Counterexample Replay Validity:** every `CounterexampleView` emitted by
  `check_model` replays cleanly step-by-step against the model
  (`replay_counterexample(model) == true`), checks `model_digest` parity
  (failing with `90905` on a different model), starts at a declared
  `initial_state_ids` entry, follows declared transitions, and ends at a state
  violating the frozen truth table (or forms a genuine non-accepting lasso).
- **BFS Shortest-Path Property:** under `SearchOrder.bfs`, a discovered safety
  counterexample has minimal transition depth compared to an independent
  shortest-path reference oracle, invariant to input transition order.
- **Monotone Revision Enforcement:** under `RevisionPolicy.require_non_decreasing`,
  any reachable transition where `to.revision.value() < from.revision.value()`
  is flagged as a safety violation.

## 11. `inspect.proof`

- **Stale Receipt & Format Fail-Closed Laws:** observations with
  `spec_digest != spec.spec_digest()` fail closed (`91007`); exporting in a
  format conflicting with `Obligation.expr_format` fails closed (`91008`).
- **Fail-Closed Verdict & Audit-Only Dominance:** if ANY obligation is
  `.refuted`, overall verdict is `.refuted`; if ANY obligation is `.unknown`,
  `.timeout`, `.unsupported`, or missing, `is_verified() == false`; under
  `.audit_allow_undischarged` or `.audit_allow_unpinned`, `evidence_kind()` is
  `.audit_ev` and `is_verified()` is always `false`.

## 12. `inspect.bom`

- **Permutation Invariance:** permuting the order of libraries or dependencies
  in `BomManifest` preserves `manifest_digest()`, graph metrics, per-module
  chains, and emitted JSON byte-for-byte.
- **Independent Floyd-Warshall / DP / BFS Oracles:** `transitive_pairs_count`,
  `max_dag_depth`, per-module `transitive_dep_count`, and shortest paths to
  reachable `slsa_attested == false` modules match independent matrix/BFS
  reference oracles on seeded random DAGs.
- **Minimal Canonical Cycle Oracle:** on seeded random cyclic digraphs,
  `shortest_cycle()` matches an independent minimum-cycle-length oracle,
  consists solely of genuine BOM edges, and rotates so its lexicographically
  smallest node is first.
- **Monotonicity & Strict JSON Validity:** toggling `slsa_attested` from
  `false` to `true` never shrinks `all_positive_chains()`; adding smoke
  scenarios never shrinks `installed_union()` or `exercised_union()`;
  `to_json()` and `to_json_into()` agree byte-for-byte and parse cleanly under
  `codec.json.parse(..., .reject)`.
