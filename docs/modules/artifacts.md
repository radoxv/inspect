# Module `inspect.artifacts`

- **V6 Surface:** `build.artifacts` (P2)
- **Import:** `import inspect.artifacts`
- **Layer:** 2
- **Allowed runtime imports:** `inspect`, `inspect.builds`, `base.clock`, `base.errors`, `codec.json`, `memory`
- **Error code range:** `90800..90899`

## Responsibility

Constructs paired build `Manifest` records (binding `builds.BuildPlan` and
matching `builds.BuildArtifact` with validated `base.clock.Timestamp` and both
V and C dependencies), exports deterministic RFC 8259 SPDX 2.3 and CycloneDX
1.5 SBOM JSON documents strictly validated via `codec.json.parse`, and models
subject-bound SLSA `Provenance` verification with fail-closed tri-state
`TrustPolicy` separating reproducibility from cryptographic signatures.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `90801` | `invalid_input` | Invalid URI, timestamp, limits, `TrustPolicy`, empty allowlist, or `.unset` enum |
| `err_uninitialized` | `90802` | `invalid_input` | Uninitialized `BuildPlan`, `BuildArtifact`, `Manifest`, `SbomDocument`, or `Provenance` |
| `err_limit_exceeded` | `90803` | `limit_exceeded` | Dependency or output JSON byte limit exceeded |
| `err_json_invalid` | `90804` | `corrupt` | Emitted JSON failed strict `codec.json.parse` self-validation |
| `err_out_of_bounds` | `90805` | `invalid_input` | Accessor index out of range |
| `err_artifact_plan_mismatch` | `90806` | `conflict` | `BuildArtifact.cache_key()` does not match `BuildPlan.cache_key()` |
| `err_digest_mismatch` | `90807` | `conflict` | `ReproReceipt` or `SignatureReceipt` `subject_digest` does not match `Manifest.artifact_digest()` |

## Public Types & Functions

- Enums (all fail-closed on `.unset`): `SbomFormat`, `SignatureStatus`, `ReproStatus`, `RequirementMode { unset, required, waived }`, `BuilderPolicy { unset, allowlist_only, any_non_empty }`.
- `ArtifactRef`, `ReproReceipt { subject_digest, status }`, `SignatureReceipt { subject_digest, status }`, `ManifestLimits`, `SbomLimits`, `ManifestDep`.
- `Manifest`: created by `build_manifest(plan &builds.BuildPlan, artifact &builds.BuildArtifact, uri string, created_at clock.Timestamp, limits ManifestLimits) !Manifest`; query via `is_valid()`, `manifest_digest()`, `reproducibility_digest()`, `artifact_digest()`, `cache_key()`, `dep_count()`, `c_dep_count()`, `verify_reproducibility(other &Manifest) !ReproStatus` (compares `reproducibility_digest()`, independent of `created_at` and signatures); release via `destroy()`.
- `SbomDocument`: created by `export_sbom(manifest &Manifest, format SbomFormat, limits SbomLimits) !SbomDocument`; query via `is_valid()`, `format()`, `json_bytes()`, `digest()`; release via `destroy()`.
- `TrustPolicy { builder_policy, allowed_builder_ids, repro_policy, sig_policy, toolchain_policy }` (`validate() !` rejects `.unset` and empty allowlist under `.allowlist_only`).
- `ProvenanceCheck`, `Provenance`: created by `create_provenance(manifest &Manifest, builder_id string, invocation_id string, sig_receipt SignatureReceipt, repro_receipt ReproReceipt) !Provenance`; methods `is_valid()`, `export_slsa_json(limits SbomLimits) !string`, `verify(policy TrustPolicy) !ProvenanceCheck`, `is_drift_release_gate() bool` (always `false`), `destroy()`.

## Invariants & Epistemic Boundaries

- **Reproducibility != signature:** `verify_reproducibility` compares canonical toolchain, dependency, input, and artifact digests independently of `SignatureStatus`. An externally verified signature never masks `.reproduced_mismatch`.
- **Not a parallel gate to DRIFT:** `Provenance.is_drift_release_gate()` and `ProvenanceCheck.is_drift_release_gate` are always `false`. DRIFT owns release approval and behavioural contracts.
- Every exported SPDX 2.3, CycloneDX 1.5, and SLSA JSON payload is parsed by `codec.json.parse(..., .reject)` before returning.
