# DRIFT Governance — Owner Activation

Pinned upstream DRIFT revision lives in [`tools/drift/revision`](../tools/drift/revision)
and CLI version in [`tools/drift/cli-version`](../tools/drift/cli-version). The
vendored bridge in `tools/drift/bridges/drift_v/` is provenance-pinned by
`PROVENANCE.sha256` (`make bridge-provenance`).

1. **Owner review & approval:** inspect `.drift/config.toml`,
   `.drift/profiles/inspect-api@1.toml`, and `.drift/contracts/inspect-*.toml`,
   then seal approvals explicitly with `drift approve`. Agents never run
   `drift approve` on the owner's behalf.
2. **Local pilot vs release gate:** `bash tools/drift/run-drift.sh pilot` runs
   the local gate with fresh retained evidence under `.drift-work/`;
   `bash tools/drift/run-drift.sh release` invokes the explicit release phase.
   Neither replaces an owner-controlled trusted runner.
3. **Trusted runner perimeter:** protect `tools/drift/cli.sha256`,
   `tools/drift/cli-version`, `tools/drift/revision`, `tools/v-commit`,
   `tools/verify_drift.py`, `tools/test.py`, `.drift/config.toml`, and
   `.github/workflows/`. Never run untrusted PR code under
   `pull_request_target` with secrets.
4. **Adversarial checks:** verify that deleting a bridge test, weakening an
   assertion, modifying a contract without approval, or omitting evidence fails
   the gate closed.
