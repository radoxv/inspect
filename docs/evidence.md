# Evidence & Reproducibility — `radoxv/inspect`

`tools/drift/run-drift.sh` allocates a fresh `.drift-work/run.<utc>.<pid>`
directory per invocation and retains resolved contract views, observation JSONL
shards, contract mutant plans, mutation events, toolchain/commit metadata, and
exit codes on both pass and fail.

- **Authenticated CLI digest:** verify the upstream DRIFT executable signature
  independently, then record its lowercase 64-hex SHA-256 in
  `tools/drift/cli.sha256`. `tools/verify_drift.py` fails closed on missing or
  mismatched digests or versions.
- **No shard reuse:** never mix `.jsonl` event shards across commits or runs;
  `make drift-gate` clears `.build/events`, `.build/mut-events`, and
  `.build/resolved` before each run.
- **Reproducible source archives:** `make package` invokes `tools/package.sh`
  under `TZ=UTC LC_ALL=C` with sorted GNU `tar`, fixed `--mtime="@$EPOCH"`,
  `gzip -n -9`, and strict inner and outer `SHA256SUMS` verification.
- **Evidence boundaries:** local logs and CI green checks do not substitute for
  owner-approved DRIFT contracts or trusted release provenance. Missing
  evidence is a blocker, never a waiver.
