"""Xcode Organizer local cache reader (organizer-cache)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from crashpull.config import build_matches, parse_iso_datetime, version_matches
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.models import AppConfig, CrashpullConfig, FetchedReport, SourceFetchResult
from crashpull.parser import parse_crash_content

APPLE_COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)
_POINT_LOG_FOLDERS = ("Logs", "LocallySymbolicated")
ORGANIZER_TEAM_VERIFICATION = "unverified_not_exposed_in_organizer_ui"
ORGANIZER_KNOWN_EXCLUSIONS = [
    "Devices whose users did not opt in to sharing crash diagnostics with developers.",
    "Organizer crash service exclusions (jetsam memory limits, watchdogs, thermal events, invalid-signature terminations).",
    "Xcode Organizer cache is read-only; freshness reflects the last time Xcode Organizer synced.",
]


def default_organizer_root() -> Path:
    override = os.environ.get("CRASHPULL_ORGANIZER_ROOT")
    if override:
        return Path(override).expanduser()
    return Path.home() / "Library" / "Developer" / "Xcode" / "Products"


def _parse_refresh_date(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        # Apple plists/JSON sometimes serialize CFAbsoluteTime (seconds since 2001-01-01)
        if value < 1_200_000_000:
            dt = APPLE_COCOA_EPOCH + timedelta(seconds=float(value))
        else:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        try:
            return parse_iso_datetime(value).isoformat().replace("+00:00", "Z")
        except CrashpullError:
            return value.strip()
    return None


def _safe_bundle_crashes_dir(root: Path, bundle_id: str) -> Path:
    if not bundle_id or bundle_id in (".", "..") or "/" in bundle_id or "\\" in bundle_id:
        raise CrashpullError(ExitCode.CONFIG_INVALID, f"Unsafe bundle_id for Organizer cache lookup: {bundle_id!r}")
    return root / bundle_id / "Crashes"


def inspect_organizer_cache(bundle_id: str, *, organizer_root: Path | None = None) -> dict[str, Any]:
    root = organizer_root or default_organizer_root()
    crashes_dir = _safe_bundle_crashes_dir(root, bundle_id)
    info: dict[str, Any] = {
        "bundle_id": bundle_id,
        "crashes_dir": str(crashes_dir),
        "present": False,
        "readable": False,
        "refresh_date": None,
        "point_count": 0,
        "team_verification": ORGANIZER_TEAM_VERIFICATION,
    }
    if not crashes_dir.exists():
        return info
    info["present"] = True
    try:
        os.listdir(crashes_dir)
        info["readable"] = True
    except PermissionError:
        return info

    listable = crashes_dir / "ListablePoints.json"
    if listable.is_file():
        try:
            payload = json.loads(listable.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                info["refresh_date"] = _parse_refresh_date(
                    payload.get("refreshDate") or payload.get("lastRefreshDate")
                )
        except Exception:
            pass

    points_dir = crashes_dir / "Points"
    if points_dir.is_dir():
        try:
            info["point_count"] = sum(1 for p in points_dir.iterdir() if p.name.endswith(".xccrashpoint"))
        except PermissionError:
            info["readable"] = False
    return info


def _normalize_channel(raw: Any) -> str:
    text = str(raw or "").lower()
    if "beta" in text or "testflight" in text:
        return "testflight"
    return "appstore"


def _read_json_if_exists(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _read_report_metadata(directory: Path) -> dict[str, str]:
    point_info = _read_json_if_exists(directory / "PointInfo.json")
    dist_info = _read_json_if_exists(directory / "DistributionInfo.json")
    metadata: dict[str, str] = {}
    distribution = dist_info.get("distribution") or dist_info.get("channel") or point_info.get("distribution")
    if distribution:
        metadata["channel"] = _normalize_channel(distribution)
    elif dist_info.get("isBeta") is not None:
        metadata["channel"] = "testflight" if dist_info["isBeta"] else "appstore"
    for field in ("version", "build"):
        value = dist_info.get(field) or point_info.get(field)
        if value:
            metadata[field] = str(value)
    return metadata


def _metadata_for_log(
    point_dir: Path, log_path: Path, by_directory: dict[Path, dict[str, str]]
) -> dict[str, str]:
    relative = log_path.relative_to(point_dir)
    parents = (Path("."),) if relative.parts[0] in _POINT_LOG_FOLDERS else reversed(relative.parents)
    metadata: dict[str, str] = {}
    for parent in parents:
        directory = point_dir / parent
        if directory not in by_directory:
            by_directory[directory] = metadata | _read_report_metadata(directory)
        metadata = by_directory[directory]
    return metadata


# Xcode can replace cache folders and reports while they are being read.
_REMOVED_ERRORS = (FileNotFoundError, NotADirectoryError)


def _raise_unless_removed(error: OSError) -> None:
    if not isinstance(error, _REMOVED_ERRORS):
        raise error


def _sorted_entries(directory: Path) -> list[Path]:
    try:
        return sorted(directory.iterdir())
    except _REMOVED_ERRORS:
        return []


def _is_report_file(path: Path) -> bool:
    return path.suffix.lower() in (".crash", ".ips") and not path.is_symlink() and path.is_file()


def _iter_log_paths(point_dir: Path) -> Iterator[Path]:
    # Links must not widen the scan beyond the cache.
    if point_dir.is_symlink():
        return
    try:
        for name in _POINT_LOG_FOLDERS:
            directory = point_dir / name
            if not directory.is_symlink() and directory.is_dir():
                yield from (path for path in _sorted_entries(directory) if _is_report_file(path))

        # Nested views can have arbitrary folder names.
        roots = [point_dir / "Filters"]
        legacy = point_dir / "DistributionInfos"
        if not legacy.is_symlink() and legacy.is_dir():
            roots.extend(view / "Logs" for view in _sorted_entries(legacy) if not view.is_symlink())
        for root in roots:
            if root.is_symlink() or not root.is_dir():
                continue
            for directory, dirs, files in os.walk(root, onerror=_raise_unless_removed):
                dirs.sort()
                for name in sorted(files):
                    path = Path(directory) / name
                    if _is_report_file(path):
                        yield path
    except PermissionError as exc:
        raise CrashpullError(
            ExitCode.PERMISSION_DENIED,
            f"Permission denied listing crash logs in {point_dir}",
            next_action="Grant read permission to the Organizer crash point directory.",
        ) from exc


class OrganizerCacheAdapter:
    name = "organizer-cache"

    def __init__(self, organizer_root: Path | None = None) -> None:
        self.organizer_root = organizer_root

    def fetch(
        self,
        app: AppConfig,
        config: CrashpullConfig,
        *,
        since: datetime | None,
        until: datetime | None,
        deadline: float | None = None,
    ) -> SourceFetchResult:
        root = self.organizer_root or default_organizer_root()
        crashes_dir = _safe_bundle_crashes_dir(root, app.bundle_id)
        if not crashes_dir.exists():
            raise CrashpullError(
                ExitCode.SOURCE_UNAVAILABLE,
                f"Xcode Organizer cache not found for {app.bundle_id}: {crashes_dir}",
                next_action="Open Xcode Organizer Crashes for this app to populate the local cache, or pass --organizer-root.",
            )
        try:
            os.listdir(crashes_dir)
        except PermissionError as exc:
            raise CrashpullError(
                ExitCode.PERMISSION_DENIED,
                f"Permission denied reading Organizer cache: {crashes_dir}",
                next_action="Grant read permission to the Organizer cache directory.",
            ) from exc

        status = inspect_organizer_cache(app.bundle_id, organizer_root=root)
        points_dir = crashes_dir / "Points"
        result = SourceFetchResult(
            source=self.name,
            app_id=app.id,
            freshness=status["refresh_date"],
            window_exposed="last14Days / last365Days (Xcode Organizer cache)",
            channels_covered=list(app.channels),
            team_verification=ORGANIZER_TEAM_VERIFICATION,
            known_exclusions=list(ORGANIZER_KNOWN_EXCLUSIONS),
        )

        if not points_dir.is_dir():
            return result

        # First pass: collect candidate reports before applying latest-major version filtering.
        candidates: dict[tuple[str, str], tuple[bool, FetchedReport]] = {}
        try:
            point_dirs = sorted(p for p in points_dir.iterdir() if p.name.endswith(".xccrashpoint"))
        except PermissionError as exc:
            raise CrashpullError(
                ExitCode.PERMISSION_DENIED,
                f"Permission denied listing crash points in {points_dir}",
            ) from exc

        for point_dir in point_dirs:
            if deadline is not None and time.monotonic() > deadline:
                raise CrashpullError(
                    ExitCode.TIMEOUT,
                    "Timed out while reading Xcode Organizer cache.",
                    retryable=True,
                    next_action="Increase limits.timeout_seconds or narrow app/version filters.",
                )
            metadata_by_directory: dict[Path, dict[str, str]] = {}
            for log_path in _iter_log_paths(point_dir):
                if deadline is not None and time.monotonic() > deadline:
                    raise CrashpullError(
                        ExitCode.TIMEOUT,
                        "Timed out while parsing crash logs.",
                        retryable=True,
                    )
                metadata = _metadata_for_log(point_dir, log_path, metadata_by_directory)
                channel = metadata.get("channel", "appstore")
                if channel not in app.channels:
                    continue
                try:
                    raw_bytes = log_path.read_bytes()
                except _REMOVED_ERRORS:
                    continue
                except PermissionError as exc:
                    raise CrashpullError(
                        ExitCode.PERMISSION_DENIED,
                        f"Permission denied reading {log_path}",
                    ) from exc

                if len(raw_bytes) > config.limits.max_bytes_per_report:
                    result.warnings.append(
                        f"Skipped {log_path.name}: exceeds max_bytes_per_report ({len(raw_bytes)} bytes)."
                    )
                    continue

                raw_text = raw_bytes.decode("utf-8", errors="replace")
                fmt_hint = "ips" if log_path.suffix.lower() == ".ips" else "crash"
                parsed = parse_crash_content(raw_text, format_hint=fmt_hint)

                version = parsed.version or metadata.get("version", "unknown")
                build = parsed.build or metadata.get("build", "unknown")
                if not (parsed.date_unparsed or parsed.crash_date is None):
                    if since is not None and parsed.crash_date < since:
                        continue
                    if until is not None and parsed.crash_date > until:
                        continue

                # Copies of an incident can occur under different names in different views.
                if parsed.incident_id:
                    key = ("incident", parsed.incident_id.casefold())
                else:
                    key = ("content", hashlib.sha256(raw_bytes).hexdigest())
                is_local = "LocallySymbolicated" in log_path.relative_to(point_dir).parts[:-1]
                previous = candidates.get(key)
                if previous is not None and (previous[0] or not is_local):
                    continue

                candidates[key] = is_local, FetchedReport(
                    app_id=app.id,
                    bundle_id=app.bundle_id,
                    platform=app.platform,
                    source=self.name,
                    channel=channel,
                    incident_id=parsed.incident_id or log_path.stem,
                    version=version,
                    build=build,
                    crash_date=parsed.crash_date,
                    date_unparsed=parsed.date_unparsed,
                    report_format=parsed.report_format,
                    raw_content=raw_text,
                    os_version=parsed.os_version,
                    exception_type=parsed.exception_type,
                    crash_shape=parsed.crash_shape,
                    source_metadata={
                        "point_name": point_dir.name,
                        "origin_file": log_path.name,
                        "team_verification": ORGANIZER_TEAM_VERIFICATION,
                    },
                )

        all_versions = [report.version for _, report in candidates.values()]
        filtered: list[FetchedReport] = []
        for _, report in candidates.values():
            if not version_matches(report.version, app.versions, all_candidate_versions=all_versions):
                continue
            if not build_matches(report.build, app.builds):
                continue
            filtered.append(report)

        filtered.sort(
            key=lambda r: (
                r.crash_date is not None,
                r.crash_date or datetime.min.replace(tzinfo=timezone.utc),
            ),
            reverse=True,
        )
        result.unparsed_date_count = sum(1 for r in filtered if r.date_unparsed)
        result.reports = filtered
        return result
