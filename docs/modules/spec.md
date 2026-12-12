# Module `inspect.spec`

- **V6 Surface:** `spec` (P2)
- **Import:** `import inspect.spec`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `memory`, `state`
- **Error code range:** `90900..90999`

## Responsibility

Provides explicit bounded state-space model checking (BFS and DFS) over finite
transition models with explicit `initial_state_ids`, `state.Revision`
monotonicity enforcement (`RevisionPolicy`), frozen per-state property truth
tables (zero retained callbacks or raw `voidptr`), distinct safety vs liveness
(lasso cycle) properties, replayable counterexamples, and deterministic TLA+
and Alloy export.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90901` | `invalid_input` | Invalid `ModelLimits`, `BoundPolicy`, `ExportLimits`, or `.unset` enum |
| `err_uninitialized` | `90902` | `invalid_input` | Uninitialized `Model` or `ExploreReport` |
| `err_invalid_model` | `90903` | `invalid_input` | Empty initial_state_ids/states/properties, duplicate state ID, unknown initial/transition state, empty `expr_text`, or nil predicate |
| `err_limit_exceeded` | `90904` | `limit_exceeded` | Model size or export byte limit exceeded |
| `err_replay_mismatch` | `90905` | `conflict` | Report `model_digest` mismatch or counterexample step invalid against model |
| `err_out_of_bounds` | `90906` | `invalid_input` | Accessor index out of range |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `EvidenceKind`, `PropertyKind { unset, safety, liveness }`, `CheckVerdict { unset, passed_bounded, violated, unknown_bound_reached }`, `SearchOrder { unset, bfs, dfs }`, `RevisionPolicy { unset, unchecked, require_non_decreasing }`.
- `PropertyPredicate = fn (&ModelState, voidptr) bool` (evaluated ONCE per state during `new_model()` to freeze truth tables; never retained).
- `ModelState { id u64, revision state.Revision, label string, values []i64 }`, `TransitionEdge`, `PropertySpec { name, kind, expr_text, description, predicate, user_data }`, `ModelLimits`, `BoundPolicy`, `ExportLimits`.
- `Model`: created by `new_model(name string, version u32, initial_state_ids []u64, states []ModelState, transitions []TransitionEdge, properties []PropertySpec, limits ModelLimits) !Model`; query via `is_valid()`, `name()`, `version()`, `initial_state_count()`, `state_count()`, `transition_count()`, `property_count()`, `model_digest() inspect.Digest` (covers initial states, states, revisions, transitions, `expr_text`, and frozen truth tables); release via `destroy()`.
- `CounterexampleView`: non-owning view returned by `ExploreReport.counterexample_view()`.
- `ExploreReport`: produced by `check_model(model &Model, policy BoundPolicy) !ExploreReport`; query via `is_valid()`, `verdict()`, `evidence_kind()` (`.bounded_ev` when initialized, `.unset` on zero value), `is_universal_proof() bool` (always `false`), `states_explored()`, `transitions_explored()`, `max_depth_reached()`, `bound_hit()`, `model_digest()`, `has_counterexample()`, `counterexample_view()`, `replay_counterexample(model &Model) !bool`; release via `destroy()`.
- `export_tla_plus(model &Model, limits ExportLimits) !string` and `export_alloy(model &Model, scope_bound int, limits ExportLimits) !string` (caller frees returned string under `-gc none`).

## Invariants & Epistemic Boundaries

- **Bounded check != universal proof:** `evidence_kind()` is always `.bounded_ev` and `is_universal_proof()` is always `false`.
- **Safety vs liveness distinction:** `.safety` properties check every reachable state (`predicate(s) == true`); `.liveness` properties check that no reachable non-accepting lasso cycle (`predicate(s) == false` on every state along the cycle) exists within the stated bound.
- Every emitted `Counterexample` replays deterministically step-by-step against the model (`replay_counterexample(model) == true`).
