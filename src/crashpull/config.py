"""Configuration loading, validation, template creation, and filter matching."""

from __future__ import annotations

import fnmatch
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from crashpull import SCHEMA_VERSION
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.models import (
    AppConfig,
    CrashpullConfig,
    LimitsConfig,
    PrivacyConfig,
    TimeframeSpec,
    VALID_CHANNELS,
    VALID_PLATFORMS,
    VALID_SOURCES,
)

FORBIDDEN_CONFIG_KEYS = frozenset(
    {
        "private_key",
        "asc_private_key",
        "asc_private_key_path",
        "asc_key_id",
        "asc_issuer_id",
        "api_key",
        "token",
        "secret",
        "password",
        "credential",
        "credentials",
        "jwt",
    }
)

_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
_WINDOW_RE = re.compile(r"^([0-9]+)([hdw])$")

_ROOT_KEYS = frozenset({"schema_version", "output_dir", "sources", "defaults", "privacy", "limits", "apps"})
_DEFAULTS_KEYS = frozenset({"timeframe", "versions", "builds", "channels", "dsym_paths"})
_PRIVACY_KEYS = frozenset({"include_tester_pii"})
_LIMITS_KEYS = frozenset({"max_reports_per_app", "max_bytes_per_report", "timeout_seconds"})
_APP_KEYS = frozenset(
    {"id", "bundle_id", "platform", "asc_app_id", "versions", "builds", "channels", "timeframe", "dsym_paths"}
)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_unknown_keys(obj: dict[str, Any], allowed: frozenset[str], context: str) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Unknown key(s) in {context}: {extra}",
            next_action="Remove unrecognized fields to match schemas/config.v1.json.",
        )


def default_config_template() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "output_dir": "./crash-reports",
        "sources": ["organizer-cache", "asc-testflight"],
        "defaults": {
            "timeframe": {"last": "14d"},
            "versions": "latest-major",
            "channels": ["appstore", "testflight"],
            "dsym_paths": [],
        },
        "privacy": {"include_tester_pii": False},
        "limits": {
            "max_reports_per_app": None,
            "max_bytes_per_report": 10_485_760,
            "timeout_seconds": 120,
        },
        "apps": [
            {
                "id": "demo-app",
                "bundle_id": "com.example.DemoApp",
                "platform": "iOS",
                "asc_app_id": "123456789",
                "versions": ["2.4", "2.4.*"],
                "builds": [],
                "timeframe": {"last": "30d"},
                "dsym_paths": [],
            }
        ],
    }


def write_init_config(path: Path, *, force: bool = False) -> Path:
    if path.exists() and not force:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Config file already exists: {path}",
            next_action="Pass --force to overwrite or choose another --config path.",
        )
    if path.is_symlink():
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Refusing to write config through symlink: {path}",
            next_action="Provide a non-symlink path for --config.",
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(default_config_template(), indent=2) + "\n", encoding="utf-8")
    except PermissionError as exc:
        raise CrashpullError(
            ExitCode.PERMISSION_DENIED,
            f"Cannot write config file {path}: {exc}",
            next_action="Check directory permissions and retry.",
        ) from exc
    return path


def _check_forbidden_keys(obj: Any, trail: str = "") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            lowered = str(key).lower()
            full_key = f"{trail}.{key}" if trail else str(key)
            if lowered in FORBIDDEN_CONFIG_KEYS or "private_key" in lowered:
                raise CrashpullError(
                    ExitCode.CONFIG_INVALID,
                    f"Secrets are forbidden in crashes.json (found key '{full_key}').",
                    next_action="Remove credentials from crashes.json and pass ASC_KEY_ID, ASC_ISSUER_ID, and ASC_PRIVATE_KEY_PATH via environment variables.",
                )
            _check_forbidden_keys(value, full_key)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _check_forbidden_keys(item, f"{trail}[{idx}]")


def parse_iso_datetime(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Invalid ISO-8601 timestamp: '{value}'",
            next_action="Use an ISO-8601 date or timestamp such as 2026-12-01T00:00:00Z.",
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_window_delta(window: str) -> timedelta:
    match = _WINDOW_RE.match(window.strip())
    if not match:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Invalid timeframe window '{window}' (expected e.g. '14d', '24h', or '2w').",
            next_action="Use a positive integer followed by h, d, or w.",
        )
    amount = int(match.group(1))
    unit = match.group(2)
    if amount <= 0:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Timeframe window must be positive: '{window}'.",
            next_action="Use a positive timeframe such as 14d.",
        )
    if unit == "h":
        return timedelta(hours=amount)
    if unit == "d":
        return timedelta(days=amount)
    return timedelta(weeks=amount)


def parse_timeframe(raw: Any) -> TimeframeSpec:
    if raw is None:
        return TimeframeSpec(last="14d")
    if not isinstance(raw, dict):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "timeframe must be a JSON object.")
    allowed = {"last", "since", "until"}
    extra = set(raw.keys()) - allowed
    if extra:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Unknown timeframe keys: {sorted(extra)}",
        )
    last_val = raw.get("last")
    since_raw = raw.get("since")
    until_raw = raw.get("until")
    if last_val is not None:
        if not isinstance(last_val, str):
            raise CrashpullError(ExitCode.CONFIG_INVALID, "timeframe.last must be a string.")
        parse_window_delta(last_val)
    since_dt = parse_iso_datetime(since_raw) if isinstance(since_raw, str) else None
    if since_raw is not None and not isinstance(since_raw, str):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "timeframe.since must be an ISO string.")
    until_dt = parse_iso_datetime(until_raw) if isinstance(until_raw, str) else None
    if until_raw is not None and not isinstance(until_raw, str):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "timeframe.until must be an ISO string.")
    if since_dt and until_dt and since_dt > until_dt:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            "timeframe.since must not be later than timeframe.until.",
        )
    return TimeframeSpec(last=last_val, since=since_dt, until=until_dt)


def resolve_timeframe_bounds(
    spec: TimeframeSpec, *, now: datetime | None = None
) -> tuple[datetime | None, datetime | None]:
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    until_dt = spec.until if spec.until is not None else current
    since_dt = spec.since
    if spec.last is not None and since_dt is None:
        since_dt = until_dt - parse_window_delta(spec.last)
    if since_dt is not None and until_dt is not None and since_dt > until_dt:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            "Resolved timeframe has since later than until.",
            next_action="Adjust --since, --until, or timeframe in crashes.json so since <= until.",
        )
    return since_dt, until_dt


def _parse_versions(raw: Any) -> str | tuple[str, ...]:
    if raw is None:
        return "latest-major"
    if isinstance(raw, str):
        if raw not in ("all", "latest-major"):
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"Invalid versions selector '{raw}'; expected 'all', 'latest-major', or a list.",
            )
        return raw
    if isinstance(raw, (list, tuple)) and all(isinstance(v, str) and v.strip() for v in raw):
        return tuple(v.strip() for v in raw)
    raise CrashpullError(
        ExitCode.CONFIG_INVALID,
        "versions must be 'all', 'latest-major', or a list of non-empty strings.",
    )


def _parse_str_list(raw: Any, field_name: str, *, allowed: tuple[str, ...] | None = None) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(v, str) and v.strip() for v in raw):
        raise CrashpullError(ExitCode.CONFIG_INVALID, f"{field_name} must be a list of strings.")
    values = tuple(v.strip() for v in raw)
    if allowed is not None:
        invalid = [v for v in values if v not in allowed]
        if invalid:
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"Invalid {field_name}: {invalid}. Allowed: {list(allowed)}",
            )
    return values


def load_config(path: Path) -> CrashpullConfig:
    if not path.exists():
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Config file not found: {path}",
            next_action="Run `crashpull init` or pass a valid --config path.",
        )
    try:
        raw_text = path.read_text(encoding="utf-8")
    except PermissionError as exc:
        raise CrashpullError(
            ExitCode.PERMISSION_DENIED,
            f"Cannot read config file {path}: {exc}",
            next_action="Check file permissions on crashes.json.",
        ) from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Invalid JSON in {path}: {exc}",
            next_action="Fix JSON syntax in crashes.json.",
        ) from exc

    if not isinstance(data, dict):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "Config root must be a JSON object.")

    _check_forbidden_keys(data)
    _reject_unknown_keys(data, _ROOT_KEYS, "config root")

    schema_version = data.get("schema_version")
    if not _is_strict_int(schema_version) or schema_version != SCHEMA_VERSION:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Unsupported schema_version: {schema_version!r} (expected {SCHEMA_VERSION}).",
        )

    output_dir = data.get("output_dir", "./crash-reports")
    if not isinstance(output_dir, str) or not output_dir.strip():
        raise CrashpullError(ExitCode.CONFIG_INVALID, "output_dir must be a non-empty string.")

    sources_raw = data.get("sources", ["organizer-cache"])
    sources = _parse_str_list(sources_raw, "sources", allowed=VALID_SOURCES)
    if not sources:
        raise CrashpullError(ExitCode.CONFIG_INVALID, "sources must contain at least one source.")

    defaults = data.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "defaults must be a JSON object.")
    _reject_unknown_keys(defaults, _DEFAULTS_KEYS, "defaults")
    default_tf = parse_timeframe(defaults.get("timeframe"))
    default_versions = _parse_versions(defaults.get("versions", "latest-major"))
    default_builds = _parse_str_list(defaults.get("builds", []), "defaults.builds")
    default_channels = _parse_str_list(
        defaults.get("channels", ["appstore", "testflight"]),
        "defaults.channels",
        allowed=VALID_CHANNELS,
    ) or ("appstore", "testflight")
    default_dsyms = _parse_str_list(defaults.get("dsym_paths", []), "defaults.dsym_paths")

    privacy_raw = data.get("privacy") or {}
    if not isinstance(privacy_raw, dict):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "privacy must be a JSON object.")
    _reject_unknown_keys(privacy_raw, _PRIVACY_KEYS, "privacy")
    include_pii = privacy_raw.get("include_tester_pii", False)
    if not isinstance(include_pii, bool):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "privacy.include_tester_pii must be a boolean.")
    privacy = PrivacyConfig(include_tester_pii=include_pii)

    limits_raw = data.get("limits") or {}
    if not isinstance(limits_raw, dict):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "limits must be a JSON object.")
    _reject_unknown_keys(limits_raw, _LIMITS_KEYS, "limits")
    max_reports = limits_raw.get("max_reports_per_app")
    if max_reports is not None and (not _is_strict_int(max_reports) or max_reports < 1):
        raise CrashpullError(ExitCode.CONFIG_INVALID, "limits.max_reports_per_app must be a positive int or null.")
    max_bytes = limits_raw.get("max_bytes_per_report", 10_485_760)
    if not _is_strict_int(max_bytes) or max_bytes < 1024:
        raise CrashpullError(ExitCode.CONFIG_INVALID, "limits.max_bytes_per_report must be >= 1024.")
    timeout_s = limits_raw.get("timeout_seconds", 120)
    if not _is_strict_int(timeout_s) or timeout_s < 1:
        raise CrashpullError(ExitCode.CONFIG_INVALID, "limits.timeout_seconds must be >= 1.")
    limits = LimitsConfig(
        max_reports_per_app=max_reports,
        max_bytes_per_report=max_bytes,
        timeout_seconds=timeout_s,
    )

    apps_raw = data.get("apps")
    if not isinstance(apps_raw, list) or not apps_raw:
        raise CrashpullError(ExitCode.CONFIG_INVALID, "apps must be a non-empty list.")

    seen_ids: set[str] = set()
    apps: list[AppConfig] = []
    for idx, entry in enumerate(apps_raw):
        if not isinstance(entry, dict):
            raise CrashpullError(ExitCode.CONFIG_INVALID, f"apps[{idx}] must be an object.")
        _reject_unknown_keys(entry, _APP_KEYS, f"apps[{idx}]")
        app_id = entry.get("id")
        bundle_id = entry.get("bundle_id")
        platform = entry.get("platform")
        if not isinstance(app_id, str) or not _ID_RE.match(app_id):
            raise CrashpullError(ExitCode.CONFIG_INVALID, f"apps[{idx}].id is invalid.")
        if app_id in seen_ids:
            raise CrashpullError(ExitCode.CONFIG_INVALID, f"Duplicate app id: '{app_id}'.")
        seen_ids.add(app_id)
        if not isinstance(bundle_id, str) or not _ID_RE.match(bundle_id):
            raise CrashpullError(ExitCode.CONFIG_INVALID, f"apps[{idx}].bundle_id is invalid.")
        if not isinstance(platform, str) or platform not in VALID_PLATFORMS:
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"apps[{idx}].platform must be one of {list(VALID_PLATFORMS)}.",
            )
        asc_app_id = entry.get("asc_app_id")
        if asc_app_id is not None and (not isinstance(asc_app_id, str) or not asc_app_id.strip()):
            raise CrashpullError(ExitCode.CONFIG_INVALID, f"apps[{idx}].asc_app_id must be a non-empty string or null.")
        versions = _parse_versions(entry["versions"]) if "versions" in entry else default_versions
        builds = _parse_str_list(entry.get("builds", list(default_builds)), f"apps[{idx}].builds")
        channels = (
            _parse_str_list(entry.get("channels", list(default_channels)), f"apps[{idx}].channels", allowed=VALID_CHANNELS)
            or default_channels
        )
        timeframe = parse_timeframe(entry["timeframe"]) if "timeframe" in entry else default_tf
        dsym_paths = tuple(dict.fromkeys([*default_dsyms, *_parse_str_list(entry.get("dsym_paths", []), f"apps[{idx}].dsym_paths")]))
        apps.append(
            AppConfig(
                id=app_id,
                bundle_id=bundle_id,
                platform=platform,
                asc_app_id=asc_app_id.strip() if isinstance(asc_app_id, str) else None,
                versions=versions,
                builds=builds,
                channels=channels,
                timeframe=timeframe,
                dsym_paths=dsym_paths,
            )
        )

    return CrashpullConfig(
        schema_version=schema_version,
        output_dir=output_dir,
        sources=sources,
        apps=tuple(apps),
        privacy=privacy,
        limits=limits,
    )


def _major_version(version: str) -> int | None:
    match = re.match(r"^(\d+)", version.strip())
    return int(match.group(1)) if match else None


def version_matches(
    version: str,
    selector: str | tuple[str, ...],
    *,
    all_candidate_versions: list[str] | None = None,
) -> bool:
    if selector == "all" or selector == ():
        return True
    if selector == "latest-major":
        majors = [_major_version(v) for v in (all_candidate_versions or [version])]
        numeric = [m for m in majors if m is not None]
        if not numeric:
            return True
        target_major = max(numeric)
        return _major_version(version) == target_major
    assert isinstance(selector, tuple)
    for pattern in selector:
        if version == pattern or fnmatch.fnmatch(version, pattern):
            return True
    return False


def build_matches(build: str, builds: tuple[str, ...]) -> bool:
    if not builds:
        return True
    return build in builds
