"""Command-line interface for crashpull (init, doctor, fetch, list, symbolicate)."""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from crashpull import SCHEMA_VERSION, __version__
from crashpull.config import (
    load_config,
    parse_iso_datetime,
    parse_window_delta,
    resolve_timeframe_bounds,
    write_init_config,
)
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.models import (
    AppConfig,
    FetchedReport,
    TimeframeSpec,
    VALID_SOURCES,
)
from crashpull.parser import parse_crash_content
from crashpull.sources.asc_testflight import (
    DEFAULT_ASC_BASE_URL,
    AscTestFlightAdapter,
    inspect_asc_readiness,
)
from crashpull.sources.organizer_cache import (
    OrganizerCacheAdapter,
    inspect_organizer_cache,
)
from crashpull.storage import (
    OutputDirLock,
    confine_relative_path,
    group_reports_by_shape,
    stage_and_promote,
    summarize_symbolication,
    validate_output_dir,
)
from crashpull.symbolicate import (
    check_symbolication_tools,
    discover_dsym_bundles,
    index_dsyms,
    symbolicate_report,
)


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Invalid command arguments: {message}",
            next_action="Run `crashpull --help` to check command syntax.",
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="crashpull",
        description="Collect and locally symbolicate Apple crash reports from Xcode Organizer cache and App Store Connect TestFlight feedback.",
    )
    parser.add_argument("--version", action="version", version=f"crashpull {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Write a clean template crashes.json.")
    p_init.add_argument("--config", default="crashes.json", help="Path to config file (default: crashes.json).")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing config file.")
    p_init.add_argument("--json", action="store_true", help="Emit one v1 JSON result object on stdout.")

    p_doc = sub.add_parser("doctor", help="Read-only preflight check of config, cache, tools, and credentials.")
    p_doc.add_argument("--config", default="crashes.json", help="Path to crashes.json.")
    p_doc.add_argument("--out", default=None, help="Override output directory to validate.")
    p_doc.add_argument("--asc-key-file", default=None, help="Path to owner-only .p8 key file.")
    p_doc.add_argument("--organizer-root", default=None, help="Override Organizer Products root directory.")
    p_doc.add_argument("--check-network", action="store_true", help="Probe App Store Connect API reachability.")
    p_doc.add_argument("--json", action="store_true", help="Emit one v1 JSON result object on stdout.")

    p_fetch = sub.add_parser("fetch", help="Collect, symbolicate, and atomically write crash reports.")
    p_fetch.add_argument("--config", default="crashes.json", help="Path to crashes.json.")
    p_fetch.add_argument("--out", default=None, help="Output directory (overrides config.output_dir).")
    p_fetch.add_argument("--app", action="append", default=[], help="Filter to specific app id (repeatable).")
    p_fetch.add_argument("--version", action="append", dest="versions", default=[], help="Filter to version/wildcard (repeatable).")
    p_fetch.add_argument("--build", action="append", dest="builds", default=[], help="Filter to build number (repeatable).")
    p_fetch.add_argument("--since", default=None, help="Timeframe window (e.g. 14d, 24h) or ISO-8601 timestamp.")
    p_fetch.add_argument("--until", default=None, help="Upper bound ISO-8601 timestamp.")
    p_fetch.add_argument("--source", action="append", dest="sources", default=[], help="Override enabled sources (repeatable).")
    p_fetch.add_argument("--dsym", action="append", dest="dsyms", default=[], help="Additional dSYM/Archive search path (repeatable).")
    p_fetch.add_argument("--asc-key-file", default=None, help="Path to owner-only .p8 key file.")
    p_fetch.add_argument("--organizer-root", default=None, help="Override Organizer Products root directory.")
    p_fetch.add_argument("--require-symbolicated", action="store_true", help="Exit 7 if any report lacks matching dSYMs.")
    p_fetch.add_argument("--dry-run", action="store_true", help="Preview matching reports with zero filesystem writes.")
    p_fetch.add_argument("--json", action="store_true", help="Emit one v1 JSON result object on stdout.")

    p_list = sub.add_parser("list", help="Group downloaded reports by crash shape.")
    p_list.add_argument("--out", default="./crash-reports", help="Directory containing manifest.json.")
    p_list.add_argument("--app", default=None, help="Filter to one app id.")
    p_list.add_argument("--format", choices=["text", "markdown", "json"], default="text", help="Output format.")
    p_list.add_argument("--json", action="store_true", help="Emit one v1 JSON result object on stdout.")

    p_sym = sub.add_parser("symbolicate", help="Re-run UUID-verified local symbolication on exported reports.")
    p_sym.add_argument("--out", default="./crash-reports", help="Directory containing manifest.json.")
    p_sym.add_argument("--dsym", action="append", dest="dsyms", required=True, help="dSYM or Archives search path (repeatable).")
    p_sym.add_argument("--require-symbolicated", action="store_true", help="Exit 7 if any report remains unsymbolicated.")
    p_sym.add_argument("--json", action="store_true", help="Emit one v1 JSON result object on stdout.")

    return parser


def _result_envelope(
    *,
    command: str,
    status: str,
    error_code: str | None,
    retryable: bool = False,
    next_action: str | None = None,
    retry_after_seconds: int | None = None,
    apps: list[dict[str, Any]] | None = None,
    coverage: dict[str, Any] | None = None,
    symbolication: dict[str, Any] | None = None,
    manifest_path: str | None = None,
    message: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "command": command,
        "status": status,
        "error_code": error_code,
        "retryable": retryable,
        "next_action": next_action,
        "apps": apps if apps is not None else [],
        "coverage": coverage,
        "symbolication": symbolication,
        "manifest_path": manifest_path,
    }
    if retry_after_seconds is not None:
        obj["retry_after_seconds"] = retry_after_seconds
    if message is not None:
        obj["message"] = message
    if details is not None:
        obj["details"] = details
    return obj


def _emit(payload: dict[str, Any], *, as_json: bool, human_text: str | None = None) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        if human_text is not None:
            sys.stdout.write(human_text)
            if not human_text.endswith("\n"):
                sys.stdout.write("\n")
        else:
            sys.stdout.write(f"{payload['status']}: {payload.get('message') or payload['error_code']}\n")


def _parse_since_arg(raw: str) -> tuple[str | None, datetime | None]:
    text = raw.strip()
    if text and text[-1] in ("h", "d", "w") and text[:-1].isdigit():
        parse_window_delta(text)
        return text, None
    return None, parse_iso_datetime(text)


def _cmd_init(args: argparse.Namespace) -> tuple[ExitCode, dict[str, Any], str]:
    target = Path(args.config)
    written = write_init_config(target, force=bool(args.force))
    payload = _result_envelope(
        command="init",
        status="ok",
        error_code="ok",
        next_action=f"Edit {written} with your apps and run `crashpull doctor --config {written} --json`.",
        message=f"Wrote template config to {written}",
        details={"config_path": str(written)},
    )
    return ExitCode.OK, payload, f"Wrote template config to {written}"


def _cmd_doctor(args: argparse.Namespace) -> tuple[ExitCode, dict[str, Any], str]:
    config = load_config(Path(args.config))
    out_dir = validate_output_dir(args.out or config.output_dir)
    tools = check_symbolication_tools()
    organizer_root = Path(args.organizer_root).expanduser() if args.organizer_root else None
    key_override = Path(args.asc_key_file).expanduser() if args.asc_key_file else None

    all_dsym_paths: list[str] = []
    apps_diag: list[dict[str, Any]] = []
    for app in config.apps:
        all_dsym_paths.extend(app.dsym_paths)
        org_info = (
            inspect_organizer_cache(app.bundle_id, organizer_root=organizer_root)
            if "organizer-cache" in config.sources
            else None
        )
        apps_diag.append(
            {
                "id": app.id,
                "bundle_id": app.bundle_id,
                "platform": app.platform,
                "asc_app_id_configured": bool(app.asc_app_id),
                "organizer_cache": org_info,
                "dsym_bundles_found": len(discover_dsym_bundles(app.dsym_paths)),
            }
        )

    asc_diag = (
        inspect_asc_readiness(key_file_override=key_override)
        if "asc-testflight" in config.sources
        else {"enabled": False}
    )

    network_diag: dict[str, Any] | None = None
    if args.check_network and "asc-testflight" in config.sources:
        try:
            req = urllib.request.Request(DEFAULT_ASC_BASE_URL, method="HEAD")
            with urllib.request.urlopen(req, timeout=5) as resp:
                network_diag = {"reachable": True, "http_status": resp.status}
        except urllib.error.HTTPError as exc:
            # HTTP 401/403/404 still proves network reachability to Apple's endpoint.
            network_diag = {"reachable": True, "http_status": exc.code}
        except Exception as exc:
            network_diag = {"reachable": False, "error": str(exc)}

    total_dsyms = len(discover_dsym_bundles(all_dsym_paths))
    details = {
        "config_valid": True,
        "output_dir": str(out_dir),
        "output_dir_safe": True,
        "sources": list(config.sources),
        "symbolication_tools": tools,
        "total_dsym_bundles": total_dsyms,
        "asc_testflight": asc_diag,
    }
    if network_diag is not None:
        details["network"] = network_diag

    payload = _result_envelope(
        command="doctor",
        status="ok",
        error_code="ok",
        apps=apps_diag,
        next_action=f"Run `crashpull fetch --config {args.config} --out {out_dir} --json`.",
        message="Preflight complete.",
        details=details,
    )
    human = (
        f"crashpull doctor: config OK, output_dir={out_dir}, "
        f"sources={','.join(config.sources)}, dsyms={total_dsyms}, "
        f"xcrun_supported={tools['supported_host']}"
    )
    return ExitCode.OK, payload, human


def _cmd_fetch(
    args: argparse.Namespace,
    *,
    adapters: dict[str, Any] | None = None,
    on_before_promote: Any | None = None,
) -> tuple[ExitCode, dict[str, Any], str]:
    config = load_config(Path(args.config))
    out_dir = validate_output_dir(args.out or config.output_dir)

    selected_sources = tuple(args.sources) if args.sources else config.sources
    invalid_sources = [s for s in selected_sources if s not in VALID_SOURCES]
    if invalid_sources:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Unknown source(s): {invalid_sources}. Allowed: {list(VALID_SOURCES)}",
        )

    app_map = {a.id: a for a in config.apps}
    if args.app:
        unknown_apps = [aid for aid in args.app if aid not in app_map]
        if unknown_apps:
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"Unknown app id(s): {unknown_apps}. Configured: {list(app_map.keys())}",
            )
        selected_apps = [app_map[aid] for aid in args.app]
    else:
        selected_apps = list(config.apps)

    cli_last: str | None = None
    cli_since: datetime | None = None
    cli_until: datetime | None = None
    if args.since:
        cli_last, cli_since = _parse_since_arg(args.since)
    if args.until:
        cli_until = parse_iso_datetime(args.until)
    if cli_since and cli_until and cli_since > cli_until:
        raise CrashpullError(ExitCode.CONFIG_INVALID, "--since must not be later than --until.")

    effective_apps: list[AppConfig] = []
    for app in selected_apps:
        tf = app.timeframe
        if args.since or args.until:
            tf = TimeframeSpec(
                last=cli_last if args.since else tf.last,
                since=cli_since if args.since else tf.since,
                until=cli_until if args.until else tf.until,
            )
        versions = tuple(args.versions) if args.versions else app.versions
        builds = tuple(args.builds) if args.builds else app.builds
        dsyms = tuple(dict.fromkeys([*app.dsym_paths, *(args.dsyms or [])]))
        effective_apps.append(
            replace(app, timeframe=tf, versions=versions, builds=builds, dsym_paths=dsyms)
        )

    now_utc = datetime.now(timezone.utc)
    # Validate all resolved timeframe bounds up front before locking or calling sources.
    resolved_windows = {
        app.id: resolve_timeframe_bounds(app.timeframe, now=now_utc) for app in effective_apps
    }

    deadline = time.monotonic() + float(config.limits.timeout_seconds)
    organizer_root = Path(args.organizer_root).expanduser() if args.organizer_root else None
    key_override = Path(args.asc_key_file).expanduser() if args.asc_key_file else None

    source_adapters: dict[str, Any] = adapters if adapters is not None else {
        "organizer-cache": OrganizerCacheAdapter(organizer_root=organizer_root),
        "asc-testflight": AscTestFlightAdapter(key_file_override=key_override),
    }

    def _run_pipeline() -> tuple[ExitCode, dict[str, Any], str]:
        all_reports: list[FetchedReport] = []
        apps_summary: list[dict[str, Any]] = []
        freshness_per_source: dict[str, Any] = {}
        window_requested: dict[str, Any] = {}
        window_exposed: dict[str, str] = {}
        channels_covered: set[str] = set()
        known_exclusions: list[str] = []
        team_verification: dict[str, str] = {}
        unparsed_date_count = 0

        succeeded_targets = 0
        failed_errors: list[CrashpullError] = []

        all_dsym_paths = list(dict.fromkeys(p for a in effective_apps for p in a.dsym_paths))
        dsym_index = index_dsyms(all_dsym_paths, deadline=deadline) if all_dsym_paths else {}
        sym_tools = check_symbolication_tools()

        for app in effective_apps:
            since_dt, until_dt = resolved_windows[app.id]
            window_requested[app.id] = {
                "since": since_dt.isoformat().replace("+00:00", "Z") if since_dt else None,
                "until": until_dt.isoformat().replace("+00:00", "Z") if until_dt else None,
            }
            app_reports: list[FetchedReport] = []
            app_errors: list[dict[str, Any]] = []
            app_succeeded_sources = 0

            for src_name in selected_sources:
                adapter = source_adapters[src_name]
                try:
                    res = adapter.fetch(
                        app,
                        config,
                        since=since_dt,
                        until=until_dt,
                        deadline=deadline,
                    )
                    succeeded_targets += 1
                    app_succeeded_sources += 1
                    # Preserve the stalest (or missing) freshness across multiple apps sharing a source.
                    if src_name not in freshness_per_source:
                        freshness_per_source[src_name] = res.freshness
                    elif freshness_per_source[src_name] is not None:
                        if res.freshness is None or str(res.freshness) < str(freshness_per_source[src_name]):
                            freshness_per_source[src_name] = res.freshness
                    if res.window_exposed:
                        window_exposed[src_name] = res.window_exposed
                    channels_covered.update(res.channels_covered)
                    if res.team_verification:
                        team_verification[src_name] = res.team_verification
                    for ex in res.known_exclusions:
                        if ex not in known_exclusions:
                            known_exclusions.append(ex)
                    for warn in res.warnings:
                        print(f"[crashpull warning] {warn}", file=sys.stderr)
                    app_reports.extend(res.reports)
                except CrashpullError as exc:
                    failed_errors.append(exc)
                    app_errors.append(
                        {
                            "source": src_name,
                            "error_code": exc.error_code,
                            "message": exc.message,
                            "retryable": exc.retryable,
                            "retry_after_seconds": exc.retry_after_seconds,
                        }
                    )
                    print(f"[crashpull error] {app.id}/{src_name}: {exc.message}", file=sys.stderr)

            app_reports.sort(
                key=lambda r: (
                    r.crash_date is not None,
                    r.crash_date or datetime.min.replace(tzinfo=timezone.utc),
                ),
                reverse=True,
            )
            if config.limits.max_reports_per_app is not None:
                app_reports = app_reports[: config.limits.max_reports_per_app]

            for rep in app_reports:
                symbolicate_report(rep, dsym_index, tools=sym_tools, deadline=deadline)
            unparsed_date_count += sum(1 for r in app_reports if r.date_unparsed)

            if app_errors and app_succeeded_sources == 0:
                app_status = "error"
            elif app_errors:
                app_status = "partial"
            elif not app_reports:
                app_status = "ok_empty"
            else:
                app_status = "ok"

            apps_summary.append(
                {
                    "id": app.id,
                    "bundle_id": app.bundle_id,
                    "platform": app.platform,
                    "status": app_status,
                    "report_count": len(app_reports),
                    "errors": app_errors,
                }
            )
            all_reports.extend(app_reports)

        if succeeded_targets == 0 and failed_errors:
            primary = failed_errors[0]
            raise primary

        coverage = {
            "freshness_per_source": freshness_per_source,
            "window_requested": window_requested,
            "window_exposed_by_apple": window_exposed,
            "channels_covered": sorted(channels_covered),
            "unparsed_date_count": unparsed_date_count,
            "known_exclusions": known_exclusions,
            "team_verification": team_verification,
        }

        manifest_path_str: str | None = None
        if args.dry_run:
            sym_entries = [
                {
                    "symbolication_status": r.symbolication.status if r.symbolication else "unsymbolicated_missing_dsym",
                    "missing_dsyms": [m.to_dict() for m in (r.symbolication.missing_dsyms if r.symbolication else [])],
                }
                for r in all_reports
            ]
            sym_summary = summarize_symbolication(sym_entries)
        else:
            manifest, manifest_path = stage_and_promote(
                out_dir,
                all_reports,
                sources=list(selected_sources),
                apps_summary=apps_summary,
                coverage=coverage,
                on_before_promote=on_before_promote,
            )
            sym_summary = manifest["symbolication"]
            manifest_path_str = str(manifest_path)

        incomplete_count = (
            sym_summary["counts"].get("partial", 0)
            + sym_summary["counts"].get("unsymbolicated_missing_dsym", 0)
            + sym_summary["counts"].get("unsymbolicated_unsupported_host", 0)
        )

        if failed_errors:
            exit_code = ExitCode.PARTIAL
            status = "partial"
            error_code = "partial"
            next_action = "Inspect apps[].errors in manifest.json and retry failed targets."
        elif args.require_symbolicated and incomplete_count > 0:
            exit_code = ExitCode.SYMBOLICATION_INCOMPLETE
            status = "error"
            error_code = "symbolication_incomplete"
            next_action = "Supply matching UUID+arch dSYMs and run `crashpull symbolicate --out <dir> --dsym <path> --json`."
        elif not all_reports:
            exit_code = ExitCode.OK
            status = "ok_empty"
            error_code = "ok_empty"
            next_action = None
        else:
            exit_code = ExitCode.OK
            status = "ok"
            error_code = "ok"
            next_action = f"Run `crashpull list --out {out_dir} --json` or read {out_dir / 'SUMMARY.md'}."

        payload = _result_envelope(
            command="fetch",
            status=status,
            error_code=error_code,
            retryable=any(e.retryable for e in failed_errors),
            next_action=next_action,
            apps=apps_summary,
            coverage=coverage,
            symbolication=sym_summary,
            manifest_path=manifest_path_str,
            message=f"{'Dry-run matched' if args.dry_run else 'Fetched'} {len(all_reports)} report(s).",
            details={"dry_run": bool(args.dry_run), "report_count": len(all_reports)},
        )
        human = f"crashpull fetch ({status}): {len(all_reports)} report(s) -> {out_dir}"
        return exit_code, payload, human

    if args.dry_run:
        return _run_pipeline()

    with OutputDirLock(out_dir):
        return _run_pipeline()


def _load_manifest(out_dir: Path) -> tuple[dict[str, Any], Path]:
    manifest_path = confine_relative_path(out_dir, "manifest.json")
    if not manifest_path.is_file():
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"manifest.json not found in {out_dir}",
            next_action=f"Run `crashpull fetch --out {out_dir}` first.",
        )
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except PermissionError as exc:
        raise CrashpullError(ExitCode.PERMISSION_DENIED, f"Cannot read {manifest_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CrashpullError(ExitCode.CONFIG_INVALID, f"Invalid manifest.json: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise CrashpullError(ExitCode.CONFIG_INVALID, f"Unsupported manifest.json schema in {manifest_path}")
    return data, manifest_path


def _cmd_list(args: argparse.Namespace) -> tuple[ExitCode, dict[str, Any], str]:
    out_dir = validate_output_dir(args.out)
    manifest, manifest_path = _load_manifest(out_dir)
    groups = group_reports_by_shape(manifest.get("reports") or [], app_filter=args.app)

    status = "ok" if groups else "ok_empty"
    payload = _result_envelope(
        command="list",
        status=status,
        error_code=status,
        apps=manifest.get("apps") or [],
        coverage=manifest.get("coverage"),
        symbolication=manifest.get("symbolication"),
        manifest_path=str(manifest_path),
        message=f"Grouped {sum(g['count'] for g in groups)} report(s) into {len(groups)} crash shape(s).",
        details={"groups": groups},
    )

    if args.format == "markdown":
        lines = ["# Crash Shapes", ""]
        if not groups:
            lines.append("No matching crash reports.")
        else:
            for g in groups:
                lines.append(f"- **{g['crash_shape']}** — {g['count']} report(s), latest `{g['latest_date'] or 'unknown'}`")
        human = "\n".join(lines)
    else:
        if not groups:
            human = "No matching crash reports."
        else:
            human = "\n".join(f"{g['count']:>3}  {g['crash_shape']}" for g in groups)

    return ExitCode.OK, payload, human


def _cmd_symbolicate(args: argparse.Namespace) -> tuple[ExitCode, dict[str, Any], str]:
    out_dir = validate_output_dir(args.out)
    with OutputDirLock(out_dir):
        manifest, _manifest_path = _load_manifest(out_dir)
        dsym_index = index_dsyms(args.dsyms)
        sym_tools = check_symbolication_tools()

        rebuilt: list[FetchedReport] = []
        old_rel_paths: set[str] = set()
        for entry in manifest.get("reports") or []:
            raw_rel = entry.get("path", "")
            full_path = confine_relative_path(out_dir, raw_rel)
            old_rel_paths.add(Path(raw_rel).as_posix())
            if entry.get("meta_path"):
                confine_relative_path(out_dir, entry["meta_path"])
                old_rel_paths.add(Path(entry["meta_path"]).as_posix())
            if not full_path.is_file():
                continue
            raw_text = full_path.read_text(encoding="utf-8", errors="replace")
            parsed = parse_crash_content(raw_text, format_hint=entry.get("format"))
            crash_dt = parse_iso_datetime(entry["crash_date"]) if entry.get("crash_date") else parsed.crash_date
            rep = FetchedReport(
                app_id=entry["app_id"],
                bundle_id=entry["bundle_id"],
                platform=entry.get("platform", "iOS"),
                source=entry["source"],
                channel=entry["channel"],
                incident_id=entry["incident_id"],
                version=entry["version"],
                build=entry["build"],
                crash_date=crash_dt,
                date_unparsed=bool(entry.get("date_unparsed", crash_dt is None)),
                report_format=entry.get("format", parsed.report_format),
                raw_content=raw_text,
                os_version=entry.get("os_version") or parsed.os_version,
                exception_type=entry.get("exception_type") or parsed.exception_type,
                crash_shape=entry.get("crash_shape") or parsed.crash_shape,
                source_metadata=entry.get("source_metadata") or {},
            )
            symbolicate_report(
                rep,
                dsym_index,
                tools=sym_tools,
                previous_status=entry.get("symbolication_status"),
            )
            rebuilt.append(rep)

        counts_by_app: dict[str, int] = {}
        for rep in rebuilt:
            counts_by_app[rep.app_id] = counts_by_app.get(rep.app_id, 0) + 1
        updated_apps = []
        for app_entry in manifest.get("apps") or []:
            copy_entry = dict(app_entry)
            copy_entry["report_count"] = counts_by_app.get(copy_entry.get("id", ""), 0)
            updated_apps.append(copy_entry)

        new_manifest, new_manifest_path = stage_and_promote(
            out_dir,
            rebuilt,
            sources=manifest.get("sources") or [],
            apps_summary=updated_apps,
            coverage=manifest.get("coverage") or {},
        )

        # Clean up replaced unsymbolicated report/meta files after atomic manifest promotion.
        new_rel_paths: set[str] = set()
        for rep_entry in new_manifest.get("reports") or []:
            new_rel_paths.add(Path(rep_entry["path"]).as_posix())
            new_rel_paths.add(Path(rep_entry["meta_path"]).as_posix())
        for stale_rel in old_rel_paths - new_rel_paths:
            stale_path = confine_relative_path(out_dir, stale_rel)
            try:
                stale_path.unlink(missing_ok=True)
            except OSError:
                pass
        sym_summary = new_manifest["symbolication"]
        incomplete = (
            sym_summary["counts"].get("partial", 0)
            + sym_summary["counts"].get("unsymbolicated_missing_dsym", 0)
            + sym_summary["counts"].get("unsymbolicated_unsupported_host", 0)
        )

        if args.require_symbolicated and incomplete > 0:
            exit_code = ExitCode.SYMBOLICATION_INCOMPLETE
            status = "error"
            error_code = "symbolication_incomplete"
            next_action = "Provide dSYMs matching missing_dsyms UUIDs and re-run `crashpull symbolicate`."
        elif not rebuilt:
            exit_code = ExitCode.OK
            status = "ok_empty"
            error_code = "ok_empty"
            next_action = None
        else:
            exit_code = ExitCode.OK
            status = "ok"
            error_code = "ok"
            next_action = f"Run `crashpull list --out {out_dir} --json` to inspect symbolicated crash shapes."

        payload = _result_envelope(
            command="symbolicate",
            status=status,
            error_code=error_code,
            apps=new_manifest.get("apps") or [],
            coverage=new_manifest.get("coverage"),
            symbolication=sym_summary,
            manifest_path=str(new_manifest_path),
            message=f"Re-symbolicated {len(rebuilt)} report(s).",
            details={"dsym_uuids_indexed": len(dsym_index)},
        )
        human = f"crashpull symbolicate ({status}): processed {len(rebuilt)} report(s) in {out_dir}"
        return exit_code, payload, human


def _wants_json(raw_argv: list[str]) -> bool:
    if "--json" in raw_argv:
        return True
    if "list" in raw_argv:
        if "--format=json" in raw_argv:
            return True
        for idx, tok in enumerate(raw_argv[:-1]):
            if tok == "--format" and raw_argv[idx + 1] == "json":
                return True
    return False


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    want_json = _wants_json(raw_argv)
    command_guess = next((tok for tok in raw_argv if tok in ("init", "doctor", "fetch", "list", "symbolicate")), "fetch")

    def _emit_error(exc: CrashpullError) -> int:
        payload = _result_envelope(
            command=command_guess,
            status="error",
            error_code=exc.error_code,
            retryable=exc.retryable,
            next_action=exc.next_action,
            retry_after_seconds=exc.retry_after_seconds,
            message=exc.message,
            details=exc.details or None,
        )
        if want_json:
            _emit(payload, as_json=True)
        else:
            print(f"error ({exc.error_code}): {exc.message}", file=sys.stderr)
            if exc.next_action:
                print(f"next: {exc.next_action}", file=sys.stderr)
        return int(exc.exit_code)

    try:
        parser = _build_parser()
        args = parser.parse_args(raw_argv)
        as_json = bool(getattr(args, "json", False)) or (args.command == "list" and getattr(args, "format", None) == "json")

        if args.command == "init":
            code, payload, human = _cmd_init(args)
        elif args.command == "doctor":
            code, payload, human = _cmd_doctor(args)
        elif args.command == "fetch":
            code, payload, human = _cmd_fetch(args)
        elif args.command == "list":
            code, payload, human = _cmd_list(args)
        elif args.command == "symbolicate":
            code, payload, human = _cmd_symbolicate(args)
        else:
            raise CrashpullError(ExitCode.CONFIG_INVALID, f"Unknown command: {args.command}")

        _emit(payload, as_json=as_json, human_text=human)
        return int(code)
    except CrashpullError as exc:
        return _emit_error(exc)
    except PermissionError as exc:
        return _emit_error(
            CrashpullError(
                ExitCode.PERMISSION_DENIED,
                f"Permission denied: {exc}",
                next_action="Check filesystem permissions and retry.",
            )
        )
    except OSError as exc:
        return _emit_error(
            CrashpullError(
                ExitCode.SOURCE_UNAVAILABLE,
                f"Filesystem error: {exc}",
                next_action="Check paths and disk availability, then retry.",
            )
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
