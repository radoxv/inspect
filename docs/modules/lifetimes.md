# Module `inspect.lifetimes`

- **V6 Surface:** `inspect.lifetimes` (P2)
- **Import:** `import inspect.lifetimes`
- **Layer:** 1
- **Allowed runtime imports:** `inspect`, `base.errors`, `memory`, `memory.layout`
- **Error code range:** `90400..90499`

## Responsibility

Provides static tooling over `inspect.Project`'s shared declarations and
located `BodyFact` IR to audit `-gc none` ownership conventions, view/lease
escapes, shallow copies of owning types, normal-vs-error release paths, and
aliasing/callback uncertainty—explicitly positioned as static tooling, never a
sound borrow checker.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90401` | `invalid_input` | Invalid `OwnershipRule`, `LifetimeLimits`, or `.unset` `OwnershipModel`/`DestroyCheckPolicy`/`CallbackAuditPolicy` |
| `err_uninitialized` | `90402` | `invalid_input` | Uninitialized `Project` or `LifetimeAuditReport` |
| `err_limit_exceeded` | `90403` | `limit_exceeded` | Findings or site counts exceed configured limits |
| `err_out_of_bounds` | `90404` | `invalid_input` | Accessor index out of range |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `OwnershipModel`, `DestroyCheckPolicy { unset, require_destroy, skip_destroy_check }`, `CallbackAuditPolicy { unset, flag_unknown, ignore_unknown }`, `LifetimeFindingKind`.
- `OwnershipRule { id, model, destroy_policy, callback_policy, owning_type_names []string, view_type_names []string }`.
- `LifetimeLimits { max_findings, max_sites }`.
- `EscapeSite`, `CopySite`, `ReleasePath`, `UnknownSite`, `LifetimeFinding`.
- `LifetimeAuditReport`: created by `audit(proj &inspect.Project, rule OwnershipRule, limits LifetimeLimits) !LifetimeAuditReport`; query via `is_valid()`, `escape_count()`, `escape_at(i)`, `copy_count()`, `copy_at(i)`, `release_path_count()`, `release_path_at(i)`, `unknown_count()`, `unknown_at(i)`, `finding_count()`, `finding_at(i)`, `passed()`, `is_borrow_checker() bool` (always `false`), `has_false_negatives() bool` (always `true`); release via `destroy()`.

## Invariants & Epistemic Boundaries

- `is_borrow_checker()` is always `false` and `has_false_negatives()` is always `true`.
- Callbacks, indirect function pointers, and C FFI pointer transfers are recorded as `UnknownSite` entries rather than silently declared safe.
- Must be paired with dynamic ASan/LSan/UBSan (`make lsan`) and `vlint` (`make lint`) for real `-gc none` verification.
