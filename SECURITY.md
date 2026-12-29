# Security Policy

## Credential handling

- `crashpull` never stores credentials in `crashes.json` and rejects configuration files containing secret-like keys (`private_key`, `asc_private_key`, `api_key`, `token`, `secret`).
- App Store Connect `.p8` keys are read strictly from `ASC_PRIVATE_KEY_PATH` or `--asc-key-file`. On POSIX systems, `crashpull` requires owner-only file permissions (no group or other read/write/execute bits, e.g. `chmod 600`) and fails closed with exit code `3` (`auth_required`) otherwise.
- Key material is read in memory for ES256 JWT signing and is never passed on process `argv`, logged to stderr/stdout, or written to `manifest.json` or `.meta.json`.

## Tester PII protection

- App Store Connect TestFlight crash feedback responses can include tester `email` and `comment` fields.
- By default (`privacy.include_tester_pii: false`), `crashpull` strips tester `email` and `comment` before writing `.meta.json`, `manifest.json`, or `SUMMARY.md`.
- Only set `privacy.include_tester_pii: true` when your local workflow explicitly requires tester contact metadata and your output directory is access-controlled.

## Output directory safety

- `crashpull` refuses symlinked or path-escaping `--out` destinations (exit code `2`) and sanitizes path components derived from bundle IDs, versions, builds, and incident IDs.
- All writes are staged in `<output_dir>/.staging-<run-id>` under a per-directory lockfile and promoted atomically so interrupted runs do not corrupt the last valid `manifest.json`.

## Reporting a vulnerability

If you discover a security issue in `crashpull`, please report it privately to the repository maintainers with reproduction steps and affected versions rather than opening a public issue with exploit details or real crash logs.
