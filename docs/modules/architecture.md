# Module `inspect.architecture`

- **V6 Surface:** `inspect.architecture` (P1)
- **Import:** `import inspect.architecture`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `memory`
- **Error code range:** `90100..90199`

## Responsibility

Constructs module dependency graphs from parsed `inspect.Project` units or
explicit edge sets, verifies DAG acyclicity via Kahn topological sort and
Tarjan strongly connected components, enforces direct/transitive boundary rules,
and audits confined `unsafe` / FFI sites.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90101` | `invalid_input` | Zero/invalid `GraphLimits`, `ArchitectureRule`, `UnsafeAuditConfig`, empty `modules`/`rules`, or `.unset` enum |
| `err_uninitialized` | `90102` | `invalid_input` | Uninitialized `Project`, `ModuleList`, `DependencyGraph`, `ArchReport`, or `UnsafeAuditReport` |
| `err_limit_exceeded` | `90103` | `limit_exceeded` | Node, edge, cycle, violation, or unsafe site limit exceeded |
| `err_cycle_detected` | `90104` | `conflict` | `topological_order()` called on a cyclic dependency graph |
| `err_unknown_module` | `90105` | `not_found` | `transitive_deps(mod_name)` queried for a module absent from the graph |
| `err_out_of_bounds` | `90106` | `invalid_input` | Index out of range on accessor |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `RuleAction { unset, allow, deny }`, `BoundaryScope { unset, direct_only, transitive }`, `ConfinementPolicy { unset, deny_all, allowlist_only }`, `CFfiPolicy { unset, forbid_c_ffi, allow_c_ffi }`.
- `GraphLimits { max_nodes, max_edges, max_cycles, max_violations }` (all `> 0`).
- `DependencyEdge`, `CyclePath`, `ArchitectureRule`, `ModuleList` (`is_valid()`, `len()`, `at(i)`, `destroy()`).
- `DependencyGraph`: constructed by `from_project(proj &inspect.Project, limits GraphLimits) !DependencyGraph` or `from_edges(modules []string, edges []DependencyEdge, limits GraphLimits) !DependencyGraph`; query via `is_valid()`, `node_count()`, `edge_count()`, `is_acyclic()`, `cycle_count()`, `cycle_at(i)`, `topological_order() !ModuleList`, `transitive_deps(mod_name string) !ModuleList`; release via `destroy()`.
- `RuleViolation`, `ArchReport`: produced by `check_rules(graph &DependencyGraph, rules []ArchitectureRule, max_violations int) !ArchReport`; query via `is_valid()`, `passed()`, `violation_count()`, `violation_at(i)`; release via `destroy()`.
- `UnsafeAuditConfig { confinement ConfinementPolicy, c_ffi_policy CFfiPolicy, allowed_modules []string, max_sites int }` (`validate() !` rejects `.unset` and empty `allowed_modules` under `.allowlist_only`), `UnsafeAuditReport`: produced by `audit_unsafe(proj &inspect.Project, cfg UnsafeAuditConfig) !UnsafeAuditReport`; query via `is_valid()`, `total_sites()`, `unconfined_count()`, `site_at(i)`, `passed()`, `claims_complete_safety() bool` (always `false`); release via `destroy()`.

## Invariants & Epistemic Boundaries

- `is_acyclic() == true` iff `cycle_count() == 0` iff `topological_order()` succeeds.
- Every returned `CyclePath` consists solely of genuine edges present in the graph.
- Unsafe confinement uses the same canonical module identities as `DependencyGraph`. Ambiguous qualified identities are rejected; unattributed sites count as unconfined. `UnsafeSite.id` indexes the audit inventory, and `enclosing_decl_id` independently identifies the owning declaration, including for synthetic C declaration sites.
- In existing `allowed_modules` configurations, replace the short name `internal` with its qualified identity (for example `a.internal`) when the graph qualifies the module.
- `UnsafeAuditReport.claims_complete_safety()` is always `false`: auditing lexical `unsafe` blocks and `fn C.` declarations never proves complete memory safety or FFI soundness.
