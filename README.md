# crashpull

`crashpull` is a standalone, agent-ready CLI for collecting Apple crash reports across configured apps, versions, builds, and timeframes, symbolicating raw frames with UUID-matched local dSYMs, and writing reports plus an honest coverage manifest to a user-specified directory.

## What it supports

- **Xcode Organizer cache (`organizer-cache`)**: Reads `~/Library/Developer/Xcode/Products/<bundle_id>/Crashes/` on macOS. Reads `.crash` and `.ips` reports under each crash point’s `Filters/` folder, under the older `DistributionInfos/<distribution>/Logs/` layout, and directly in `Logs/` and `LocallySymbolicated/` at the point root.
- **App Store Connect TestFlight feedback API (`asc-testflight`)**: Queries `GET /v1/apps/{id}/betaFeedbackCrashSubmissions` and `betaCrashLogs` using `.p8` ES256 JWT credentials supplied via environment variables or an owner-only key file. Tester `email` and `comment` PII are stripped by default.
- **UUID+arch-verified local symbolication**: Matches local `.dSYM` bundles via `xcrun dwarfdump --uuid` and resolves raw frames via `xcrun atos`, never guessing mismatched UUIDs, and records exact per-report `symbolication_status` and `missing_dsyms`.
- **Safe noninteractive agentic contract**: Strict single-object JSON output on stdout (`--json`), logs on stderr only, zero stdin prompts, symlink/path-escape rejection, per-output-dir lockfile, atomic `.staging-<run-id>` promotion, and 9 distinct exit codes.

See [docs/LIMITS.md](docs/LIMITS.md) for Apple's official interface boundaries and what neither source can observe.

## Installation

Core (`organizer-cache` + local symbolication, zero third-party dependencies):

```bash
pip install .
```

With App Store Connect TestFlight API support (adds `cryptography` for ES256 `.p8` JWT signing):

```bash
pip install ".[asc]"
```

Requires Python 3.10+. Local dSYM symbolication requires macOS with Xcode command-line tools (`xcrun dwarfdump`, `xcrun atos`).

## Quickstart

1. Generate a template configuration:

```bash
crashpull init --config crashes.json
```

2. Edit `crashes.json` with your apps, versions, builds, timeframes, and local `dsym_paths`. Never put API keys or secrets in `crashes.json`.

3. Run a read-only preflight check:

```bash
crashpull doctor --config crashes.json --json
```

4. Fetch and symbolicate reports into your chosen directory:

```bash
crashpull fetch --config crashes.json --since 14d --out ./crashes --json
```

5. Group downloaded reports by crash shape (`exception + top app frame`):

```bash
crashpull list --out ./crashes --format markdown
```

6. Re-symbolicate previously exported reports after downloading new dSYMs:

```bash
crashpull symbolicate --out ./crashes --dsym /path/to/Archives --json
```

## App Store Connect credentials

For `asc-testflight`, supply credentials via environment variables (never in `crashes.json`):

- `ASC_KEY_ID` — App Store Connect API Key ID
- `ASC_ISSUER_ID` — App Store Connect Issuer ID
- `ASC_PRIVATE_KEY_PATH` — path to an owner-only (`chmod 600`) `.p8` private key file (or pass `--asc-key-file PATH`)

Key bytes are read in memory and never passed on command-line arguments, printed to stdout/stderr, or written into manifests.

## Agentic workflow: "get recent crash reports and investigate fixes"

`crashpull` ships with [SKILL.md](SKILL.md) and versioned JSON Schemas in `schemas/` (`config.v1.json`, `manifest.v1.json`, `result.v1.json`) so coding agents can run a deterministic 3-step loop:

1. **Preflight**: `crashpull doctor --config crashes.json --json` — verify config validity, Organizer cache freshness, `xcrun` availability, dSYM count, and ASC credential readiness.
2. **Fetch**: `crashpull fetch --config crashes.json --since 14d --out ./crashes --json` — collect and symbolicate matching reports atomically; inspect exit code (`0`, `10`, `2`–`8`) and structured `next_action`.
3. **Investigate**: read `./crashes/manifest.json` (honest coverage, freshness, `team_verification`, `symbolication_status`, `missing_dsyms`) and `./crashes/SUMMARY.md` (or `crashpull list --out ./crashes --json`), then inspect the symbolicated `.crash`/`.ips` files against the app's source code to diagnose and propose fixes.

## Output layout

```text
<output_dir>/
  manifest.json
  SUMMARY.md
  <app-id>/<bundle-id>/<version>_build-<build>/
    <source>__<incident-id>__<sha8>.crash   # or .ips
    <source>__<incident-id>__<sha8>.meta.json
```

## Exit codes

| Exit | `status` / `error_code` | Meaning |
| --- | --- | --- |
| `0` | `ok` / `ok_empty` | All targets succeeded (`ok_empty` when zero reports matched). |
| `10` | `partial` | Some apps or sources succeeded and were written; manifest lists failed targets. |
| `2` | `config_invalid` | Invalid config, unknown filter, secret in config, or unsafe/symlinked output path. |
| `3` | `auth_required` | Missing/invalid ASC `.p8` key, insecure key permissions, or HTTP 401/403. |
| `4` | `permission_denied` | Unreadable cache or unwritable output directory. |
| `5` | `deferred_environment` | Concurrent output-dir lock held by another active run (`retryable: true`). |
| `6` | `source_unavailable` | Missing Organizer cache, ASC network failure, or HTTP 429 (includes `retry_after_seconds`). |
| `7` | `symbolication_incomplete` | Returned only with `--require-symbolicated` when one or more reports remain unsymbolicated or partial. |
| `8` | `timeout` | Configured timeout expired cleanly with owned child processes terminated. |

## License

MIT License. See [LICENSE](LICENSE).
