# Module `inspect.effects`

- **V6 Surface:** `inspect.effects` (P2)
- **Import:** `import inspect.effects`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `memory`
- **Error code range:** `90300..90399`

## Responsibility

Performs conservative call-graph effect propagation, capability import tracking,
and unsafe/FFI/dynamic-dispatch boundary auditing over paired `inspect.Project`
(using its shared `BodyFact`, `UnsafeSite`, and `ImportDecl` IR) and
`inspect.CallGraph` without claiming a compiler-enforced static effect system.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90301` | `invalid_input` | Invalid `EffectPolicy`, `.unset` `EffectMode`/`UnknownEffectPolicy`, invalid mask bits |
| `err_uninitialized` | `90302` | `invalid_input` | Uninitialized `Project`, `CallGraph`, `EffectSet`, or `EffectAuditReport` |
| `err_limit_exceeded` | `90303` | `limit_exceeded` | Fixpoint iteration cap or diagnostic cap exceeded |
| `err_out_of_bounds` | `90304` | `invalid_input` | Accessor index out of range |
| `err_project_mismatch` | `90305` | `conflict` | `CallGraph.project_digest()` does not match `Project.project_digest()` |
| `err_invalid_site_owner` | `90306` | `invalid_input` | A site has no valid enclosing declaration, or a projected call edge has no callable owner |

## Public Types & Functions

- Bitmask constants: `effect_none`, `effect_alloc`, `effect_mut_state`, `effect_io`, `effect_ffi`, `effect_unsafe`, `effect_concurrency`, `effect_unknown`, `effect_all_known_mask`.
- Enums (all fail-closed on `.unset`): `EffectFlag`, `EffectMode { unset, inventory_only, enforce_forbid_mask }`, `UnknownEffectPolicy { unset, treat_as_violation, record_only }`, `PropagationMode { unset, round_robin_fixpoint, scc_worklist }`.
- `EffectSet`, `CapabilityUse`, `UnknownEdge`, `FunctionEffects` (includes `module_name`, `receiver_type`, `decl_name`), `EffectDiagnostic`, `EffectPolicy`.
- `EffectAuditReport`: produced by `audit(proj &inspect.Project, graph &inspect.CallGraph, policy EffectPolicy) !EffectAuditReport` (classic round-robin fixpoint bounded by `policy.max_fixpoint_iters`) or opt-in `audit_with_propagation(proj &inspect.Project, graph &inspect.CallGraph, policy EffectPolicy, prop_mode PropagationMode) !EffectAuditReport` (supporting `.round_robin_fixpoint` and `O(V + E)` iterative Tarjan SCC condensation + differential worklist `.scc_worklist`); query via `is_valid()`, `function_count()`, `function_at(i)`, `find_function(module_name, receiver_type, name)`, `capability_count()`, `capability_at(i)`, `unknown_edge_count()`, `unknown_edge_at(i)`, `diagnostic_count()`, `diagnostic_at(i)`, `fixpoint_iterations()`, `propagation_mode()`, `scc_count()`, `worklist_steps()`, `passed()`, `is_sound_effect_system() bool` (always `false`); release via `destroy()`.

## Invariants & Epistemic Boundaries

- Monotone fixpoint: for every function `f`, `direct(f) ⊆ transitive(f)`; for every resolved edge `f -> g`, `transitive(g) ⊆ transitive(f)`; every dynamic dispatch, indirect function pointer, or unresolved C/external call records an `UnknownEdge` and forces `effect_unknown ∈ transitive(f)`.
- Exact mode parity & budget distinction: `audit()` preserves the classic round-robin `max_fixpoint_iters` budget contract identically. Under `audit_with_propagation(..., .scc_worklist)`, `policy.max_fixpoint_iters` is still validated `> 0`, `fixpoint_iterations()` always returns `1` (single topological condensation sweep over iterative Tarjan SCCs in callee-before-caller order), and `FunctionEffects`, `CapabilityUse`, `UnknownEdge`, and `EffectDiagnostic` match `audit()` bit-for-bit on every graph where round-robin converges within `max_fixpoint_iters` (while deep chains that exceed a small round-robin `max_fixpoint_iters` converge in `O(V + E)` in one pass).
- `is_sound_effect_system()` is always `false`: V does not enforce static effect polymorphism or track hidden globals/FFI side effects in the type system.
- `FunctionEffects.canonical_module` is the lookup identity; `module_name` retains the short spelling. `find_function()` returns `none` for ambiguous identities, including duplicate platform variants.

## Public unsafe exposure

`project_public_unsafe(project, graph, ExposureLimits{...})` projects unsafe, C FFI,
and unknown effects from public functions and methods not marked `@[unsafe]`.
It treats explicit unsafe or direct-array-access declarations as unsafe terminals.
Known bookkeeping block shapes do not seed unsafe exposures, but unresolved calls
still produce unknowns. FFI is never implicitly trusted.
Explicit generic applications and calls on computed receivers are conservatively
unresolved where this structural graph cannot establish the target.
Sites in non-callable declarations, such as constant initializers and field
defaults, have no function witness or baseline key. Both reports expose their
count via `noncallable_site_count()`; the public projection cannot pass while
any are present. Use `architecture.audit_unsafe` to enforce policy at those sites.

`PublicUnsafeReport.at()` returns borrowed entries with one shortest declaration
path per root and effect; ties are deterministic in declaration order. The terminal
span locates the underlying fact. The report owns its data; destroy it when done.
`passed()` is false if there are any entries, including unknowns, or any
non-callable sites.

`baseline_text()` returns caller-owned, versioned text. `compare_baseline()` validates
that text and exposes addition/removal counts. A ratchet rejects nonzero additions;
it does not certify existing entries. Keys include the canonical module, receiver,
name, source path and effect, but not line numbers or witness paths. Use stable
project-relative source paths for portable baselines.
