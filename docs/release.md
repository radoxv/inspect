# Release Checklist — `radoxv/inspect`

1. **Pin & verify toolchain:** confirm `.v-version`, `tools/v-commit`,
   `vlint.toml`, `tools/drift/cli-version`, `tools/drift/revision`, `v.mod`,
   `inspect.v` (`pub const version`), and `.github/workflows/{ci,release}.yml`
   use identical release pins (same 40-char workflow SHA in both `ci.yml` and
   `release.yml`).
2. **Full local pre-flight:** run `V_C_ERROR_BUG_REPORT_DISABLED=1 make check`
   (`check-imports`, `check-docs`, `ext-probe`, `fmt`, `vet`, `test`, `lsan`
   with 0 leaks, `lint` with 0 diagnostics, `bridge-provenance`, `drift-check`,
   `drift-gate`) plus `v -os windows -check` and `drift sweep`.
3. **Owner contract approval:** obtain explicit owner approval on `.drift/`
   config and all 11 contracts (never self-approved by agents).
4. **CI & hardening:** confirm green Linux and Windows CI (`ci / ci-gate`) on
   `main`, then run `tools/harden-github-repo.sh --repo radoxv/inspect --ci-check "ci / ci-gate" --topics "vlang,library,gc-none,inspect,static-analysis,architecture" --discussions`.
5. **Packaging & evidence verification:** run `make package` and verify both
   inner and outer `SHA256SUMS`; update `CHANGELOG.md` with a clean `## X.Y.Z`
   heading (no date); run an [Assertide](https://github.com/rad-ox/assertide)
   evidence-bound check against HEAD commits, CI runs, and DRIFT receipts.
6. **Tagged release:** push annotated tag `vX.Y.Z` and verify
   `.github/workflows/release.yml` publishes the GitHub Release, verified
   archive + `SHA256SUMS`, and SLSA provenance attestation.
