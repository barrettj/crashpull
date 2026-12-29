---
name: crashpull
description: Use crashpull to collect and locally symbolicate Apple crash reports and investigate fixes.
---

# Agent Workflow: Get Recent Crash Reports and Investigate Fixes

Use this deterministic 3-step workflow whenever asked to "get recent crash reports and investigate fixes" (or inspect recent App Store / TestFlight crashes for a configured app).

## Prerequisites

- Confirm `crashes.json` exists (or run `crashpull init --config crashes.json` and ask the user to fill in their `bundle_id`, `platform`, optional `asc_app_id`, and `dsym_paths`).
- Never write `.p8` keys or secrets into `crashes.json`. For `asc-testflight`, ensure `ASC_KEY_ID`, `ASC_ISSUER_ID`, and `ASC_PRIVATE_KEY_PATH` (mode `0600`) are set in the environment.

## Step 1: Preflight (`doctor --json`)

```bash
crashpull doctor --config crashes.json --json
```

Check the single JSON object on stdout:
- Verify `status` is `"ok"` (exit `0`).
- Inspect `organizer_cache` freshness (`refresh_date`) and whether `xcrun atos` / `xcrun dwarfdump` and local dSYMs are available.
- Inspect `asc_testflight` credential readiness if enabled.
- If `status` is not `"ok"`, act on `error_code` and `next_action` before fetching.

## Step 2: Fetch and Symbolicate (`fetch --json`)

```bash
crashpull fetch --config crashes.json --since 14d --out ./crashes --json
```

Useful flags:
- `--app <id>` to narrow to one app
- `--version <ver>` / `--build <build>` to narrow to a release
- `--require-symbolicated` if you must fail (exit `7`) when any report lacks matching dSYMs
- `--dry-run` to preview matching reports with zero filesystem writes

Handle exit codes strictly:
- `0` (`ok` / `ok_empty`): proceed to Step 3 (`ok_empty` means zero matching crashes, not an error).
- `10` (`partial`): some sources/apps succeeded and were written; read `manifest.json` for failed targets and report the gap honestly.
- `2` (`config_invalid`): fix config or output path (never bypass symlink rejection).
- `3` (`auth_required`): missing/invalid ASC credentials or key permissions (`chmod 600`).
- `4` (`permission_denied`): unreadable cache or unwritable `--out`.
- `5` (`deferred_environment`): active lockfile (`retryable: true`); retry later.
- `6` (`source_unavailable`): missing cache or ASC 429/network error (respect `retry_after_seconds`).
- `7` (`symbolication_incomplete`): inspect `missing_dsyms` in `manifest.json`, obtain matching UUID+arch dSYMs, and run `crashpull symbolicate --out ./crashes --dsym <path> --json`.
- `8` (`timeout`): rerun with a narrower timeframe/app filter or higher `limits.timeout_seconds`.

## Step 3: Inspect Coverage and Investigate Fixes

1. Read `./crashes/manifest.json`:
   - Report `coverage.freshness_per_source`, `coverage.window_requested` vs `coverage.window_exposed_by_apple`, `coverage.channels_covered`, `coverage.unparsed_date_count`, `coverage.known_exclusions`, and `coverage.team_verification` honestly.
   - Check `symbolication` counts and any `missing_dsyms` (`image`, `uuid`, `arch`).
2. Group crashes by shape:
   ```bash
   crashpull list --out ./crashes --json
   ```
   (or read `./crashes/SUMMARY.md`).
3. Open the highest-impact symbolicated `.crash`/`.ips` files, locate the crashing thread's top app frames, map them to the repository's source files, and diagnose root causes and fixes.
4. Never fabricate symbols for unsymbolicated frames or claim coverage beyond what `manifest.json` reports.
