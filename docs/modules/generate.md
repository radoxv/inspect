# Module `inspect.generate`

- **V6 Surface:** `inspect.generate` (P2)
- **Import:** `import inspect.generate`
- **Layer:** 2
- **Allowed runtime imports:** `inspect`, `inspect.api`, `base.errors`, `codec.schema`, `memory`, `memory.layout`
- **Error code range:** `90500..90599`

## Responsibility

Deterministic, provenance-stamped generation of fixed-width C11/V ABI bindings,
negative/boundary V test skeletons, Markdown API docs, and versioned
`codec.schema.Schema` definitions directly from parsed AST IR (`inspect.Project`),
`inspect.api.ApiSurface`, `codec.schema.Schema`, and `memory.layout.Layout`—never
from fragile regexes.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90501` | `invalid_input` | Invalid `GenerateLimits`, `.unset` `TargetLang`, empty title/struct name, or invalid `SchemaVersion`/`SchemaLimits` (mapped locally) |
| `err_uninitialized` | `90502` | `invalid_input` | Uninitialized `Schema`, `ApiSurface`, `Project`, or `GenerateResult` |
| `err_limit_exceeded` | `90503` | `limit_exceeded` | File count or output byte budget exceeded |
| `err_unsupported_type` | `90504` | `unsupported` | Struct field type cannot be safely mapped to fixed-width C ABI or `codec.schema.FieldKind` |
| `err_not_found` | `90505` | `not_found` | Named struct not found in `inspect.Project` |
| `err_out_of_bounds` | `90506` | `invalid_input` | Accessor index out of range |

## Public Types & Functions

- `TargetLang { unset, c_header, v_ffi_wrapper, v_tests, markdown_docs, codec_schema_v }`.
- `ProvenanceHeader { generator_name, generator_version, source_digest inspect.Digest, schema_fingerprint u64 }`.
- `GenerateLimits { max_files, max_output_bytes }`.
- `GeneratedFile { path, content, content_digest, provenance, claims_complete_coverage }` (non-owning view returned by `GenerateResult.file_at(i)`; owned and released by `GenerateResult.destroy()`).
- `GenerateResult` (`is_valid()`, `file_count()`, `file_at(i)`, `destroy()`).
- `generate_bindings(s &schema.Schema, target TargetLang, limits GenerateLimits) !GenerateResult` — computes fixed-width scalar field offsets, alignment, and size via `memory.layout.compute_layout` (identical across LP64/LLP64 64-bit targets) and emits C11 `stdint.h` structs with `_Static_assert` / `_Alignof` checks or matching V FFI structs with schema fingerprint metadata.
- `generate_tests(surface &api.ApiSurface, limits GenerateLimits) !GenerateResult` — emits deterministic boundary/zero-value V test skeletons with `claims_complete_coverage == false`.
- `generate_docs(surface &api.ApiSurface, module_title string, limits GenerateLimits) !GenerateResult` — emits deterministic Markdown API reference tables stamped with provenance metadata.
- `generate_schema(proj &inspect.Project, struct_name string, ver schema.SchemaVersion, schema_limits schema.SchemaLimits) !schema.Schema` — extracts a versioned `codec.schema.Schema` from a parsed V `struct` declaration, mapping validation errors to `90501` and failing closed on unsupported field types.

## Invariants & Epistemic Boundaries

- Output bytes and `content_digest` are 100% deterministic across repeated invocations on identical inputs.
- Generated tests always carry `claims_complete_coverage == false`; generated code still requires independent compilation, testing, and review.
