# Module `inspect` (root)

- **V6 Surface:** `inspect` (P1)
- **Import:** `import inspect`
- **Layer:** 0 (zero internal `inspect.*` imports)
- **Allowed runtime imports:** `base.errors`, `kernels.bytes`, `memory`
- **Error code range:** `90000..90099`

## Responsibility

Owns the single shared V source lexer/structural AST + located body-fact IR,
source spans, conservative call graph, built-in scan engine, pinned toolchain
descriptor (including C backend), and zero-FFI FIPS 180-4 SHA-256 `Digest`
reused by every submodule.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90001` | `invalid_input` | Zero/invalid `ToolchainPin` (non-hex40 commit), `SourceLimits`, `ScanConfig`, or `.unset` enum |
| `err_uninitialized` | `90002` | `invalid_input` | Operation called on zero-value or destroyed `Project`/`EdgeList`/`CallGraph`/`ScanReport` |
| `err_invalid_source` | `90003` | `invalid_input` | Empty files/path, invalid UTF-8, or duplicate source file path |
| `err_limit_exceeded` | `90004` | `limit_exceeded` | File, byte, token, decl, import, call, body-fact, or finding limit exceeded |
| `err_parse_failed` | `90005` | `invalid_input` | Unterminated string/block comment, unbalanced delimiters or malformed declaration header |
| `err_out_of_bounds` | `90006` | `invalid_input` | Index out of range or span out of file bounds |
| `err_invalid_digest` | `90007` | `invalid_input` | Invalid SHA-256 hex digest string (must be 64 ASCII hex chars) |
| `err_buffer_too_small` | `90008` | `invalid_input` | Caller `dst.len` shorter than 64 bytes for `format_hex_into` |

## Public Types & Functions

- `pub const version = '0.3.1'`
- `is_ascii_hex(s string, expected_len int) bool`
- `Digest`: stack-allocated `[32]u8` FIPS 180-4 SHA-256 value type (`sha256_bytes(data []u8) Digest`, `digest_from_hex(hex string) !Digest`, `is_valid() bool`, `bytes() [32]u8`, `equal(other Digest) bool`, `format_hex_into(mut dst []u8) !int`, `hex() !string`).
- `ToolchainPin { v_version, v_commit, c_compiler, target_os, target_arch }` with `validate() !` (checks 40 ASCII hex chars on `v_commit`).
- `Span { file_index, start_byte, end_byte, line, col }` (1-based `line` and `col`).
- `SourceLimits { max_files, max_file_bytes, max_tokens, max_decls, max_calls, max_imports, max_body_facts, max_findings }` (all `> 0`).
- Enums (all fail-closed on `.unset`): `Visibility`, `DeclKind`, `CallKind`, `UnsafeKind`, `Severity`, `Confidence`, `BuiltinRuleKind`, `BodyFactKind`.
- `SourceInput`, `ImportDecl`, `ParamSpec`, `FieldDecl`, `BodyFact`, `Decl`, `UnsafeSite`, `CallEdge`, `SourceFile`.
- `Project`: owning container created by `parse_project(pin ToolchainPin, files []SourceInput, limits SourceLimits) !Project` (borrows inputs and deep-clones all retained data); query via `is_valid()`, `project_digest()`, `toolchain()`, `file_count()`, `file_at(i)`, `decl_count()`, `decl_at(i)`, `find_decl(module_name, receiver_type, name)`, `unsafe_site_count()`, `unsafe_site_at(i)`, `call_edge_count()`, `call_edge_at(i)`, `body_fact_count()`, `body_fact_at(i)`; release via `destroy()`.
- `EdgeList`: owning edge collection (`is_valid()`, `len()`, `at(i)`, `destroy()`).
- `CallGraph`: owning graph bound to `project_digest()` created by `build_call_graph(proj &Project) !CallGraph`; query via `is_valid()`, `project_digest()`, `edge_count()`, `edge_at(i)`, `callees_of(decl_id) !EdgeList`, `callers_of(decl_id) !EdgeList`, `unknown_edge_count()`, `is_conservative_for_dynamic_dispatch() bool` (`true` iff initialized); release via `destroy()`.
- `RuleSpec`, `ScanConfig` (`validate() !` rejects empty/disabled rules and `.unset` severities), `Finding`, `ScanReport`: created by `scan(proj &Project, cfg ScanConfig) !ScanReport`; query via `is_valid()`, `finding_count()`, `finding_at(i)`, `passed()`, `toolchain()`, `is_complete_safety_proof() bool` (always `false`); release via `destroy()`.

## Invariants & Epistemic Boundaries

- `Decl.attributes` records `unsafe`, `direct_array_access`, `manualfree`, `packed` and `typedef`; `Decl.is_union` distinguishes unions without changing `DeclKind`.
- Unsafe block spans are byte ranges from `unsafe` through the closing brace (exclusive end), including blocks in constant initializers, field defaults, and braced string interpolation. C calls in initializers are separate sites. `UnsafeSite.idiom` classifies the lexical shape, and `is_benign` marks only recognized bookkeeping patterns; it is not a proof of safety.
- `Project.fact_gaps_count()` counts located unsafe blocks that lack an extracted declaration (`enclosing_decl_id == -1`). A zero count is not a completeness claim; `Project.claims_complete_safety()` always returns `false`.
- `Project.canonical_module_at(i)` returns a borrowed import-resolved module name. `has_ambiguous_modules()` reports collisions between distinct normalized source directories.
- Every emitted `Finding.span` satisfies `0 <= start_byte <= end_byte <= file.byte_len`, `line >= 1`, `col >= 1`.
- Dynamic interface dispatch, indirect function-pointer calls, and unresolved C/external calls are classified conservatively (`callee_decl_id == -1`, `CallKind.dynamic_dispatch` / `.indirect_fn_ptr` / `.c_ffi`).
- Does **not** perform full V type-checking, comptime expansion, or prove memory safety or lifetimes.
