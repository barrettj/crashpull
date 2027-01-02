# Apple Crash Interface Limits

`crashpull` reports coverage and symbolication honestly because Apple's crash interfaces have strict, documented boundaries.

## 1. Xcode Organizer Cache (`organizer-cache`)

- **Path**: `~/Library/Developer/Xcode/Products/<bundle_id>/Crashes/` (`ListablePoints.json`, `Points/*.xccrashpoint`, `DistributionInfo.json`). Reads `.crash` and `.ips` files beneath `Filters/` and the older `DistributionInfos/<distribution>/Logs/` layout, or directly in `Logs/` and `LocallySymbolicated/` at the point root. Linked crash points, folders, and report files are skipped, as are folders and reports that disappear while `crashpull` reads them.
- **Counts**: The same incident can appear in several cache views. `crashpull` counts it once, preferring a copy from `LocallySymbolicated/` when present.
- **Coverage**: Only proven local source for App Store production `.crash`/`.ips` logs (alongside TestFlight crash points synced by Xcode).
- **Windows**: Xcode Organizer exposes `last14Days` and `last365Days` periods; `crashpull` applies arbitrary version, build, and timeframe filters locally from crash headers (including build-first `Version: <build> (<marketing>)` lines) and nearby `DistributionInfo.json` and `PointInfo.json` files. Nested metadata takes precedence over point-root metadata; crash headers still take precedence for version and build.
- **Freshness**: `crashpull` reads the cache on disk without launching, refreshing, or controlling Xcode. `manifest.json` records `ListablePoints.json`'s `refreshDate` so users and agents know how fresh the cache is.
- **Known exclusions**:
  - Excludes devices whose users did not opt in to sharing analytics/crash diagnostics with developers.
  - Excludes termination classes that Apple's Organizer crash service omits (such as jetsam memory limits, watchdogs, thermal events, and invalid-signature terminations).
- **Team verification**: Xcode Organizer's UI does not expose an Apple Team ID text field, so `crashpull` records `team_verification: "unverified_not_exposed_in_organizer_ui"` for Organizer cache entries.
- **Symbolication**: Apple pre-symbolicates most app frames when dSYMs were uploaded with the build. Raw app or system frames require local UUID+arch-matched `.dSYM` bundles via `xcrun dwarfdump` and `xcrun atos` on macOS.

## 2. App Store Connect TestFlight Feedback API (`asc-testflight`)

- **Endpoints**: `GET /v1/apps/{id}/betaFeedbackCrashSubmissions` and related `betaCrashLogs` (App Store Connect API v4.0+).
- **Auth**: Cross-platform REST using a `.p8` API key (ES256 JWT; Admin, App Manager, or Developer role).
- **Query filters**: `filter[appPlatform]`, `filter[build.preReleaseVersion]`, `filter[build]`, `filter[osVersion]`, `sort=-createdDate`, `limit<=200`, `include=build`. Timeframes are filtered client-side on `createdDate`.
- **Known exclusions**:
  - Strictly limited to **TestFlight tester-submitted crash feedback**.
  - Returns **zero App Store production crashes** and **zero silent/unsubmitted TestFlight crashes**.
  - Apple documents a **120-day download window** and notes that individual submissions may have missing crash logs.
  - Raw `logText` may require local dSYMs on macOS if unsymbolicated.
  - Responses may include tester `email` and `comment` PII, which `crashpull` strips by default (`privacy.include_tester_pii: false`).

## 3. Out-of-Scope Apple Interfaces

- **App Store Connect `diagnosticSignatures` / `perfPowerMetrics` / Analytics**: `DiagnosticSignature.Attributes.diagnosticType` covers `DISK_WRITES`, `HANGS`, and `LAUNCHES` only (zero individual crash logs); Analytics exports aggregate CSV counts only.
- **Xcode `mcpbridge` crash tools**: Fixed 14-day window, 1-log-per-signature cap, no build filter or pagination, no local dSYM symbolication, and requires an open foreground workspace with Organizer loaded; unsuitable as a primary downloader.
- **MetricKit (`MXCrashDiagnostic`) and third-party crash SDKs**: Require integrating an in-app SDK, shipping a new app release, and operating a custom ingestion backend; they cannot retroactively download Apple crash reports.
