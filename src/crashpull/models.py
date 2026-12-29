"""Core data models for configuration, crash reports, symbolication, and coverage."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


VALID_SOURCES = ("organizer-cache", "asc-testflight")
VALID_PLATFORMS = ("iOS", "macOS", "tvOS", "visionOS", "watchOS")
VALID_CHANNELS = ("appstore", "testflight")

SYMBOLICATION_STATUSES = (
    "apple_symbolicated",
    "locally_symbolicated",
    "partial",
    "unsymbolicated_missing_dsym",
    "unsymbolicated_unsupported_host",
)


@dataclass(frozen=True)
class TimeframeSpec:
    last: str | None = None
    since: datetime | None = None
    until: datetime | None = None


@dataclass(frozen=True)
class AppConfig:
    id: str
    bundle_id: str
    platform: str
    asc_app_id: str | None = None
    versions: str | tuple[str, ...] = "latest-major"
    builds: tuple[str, ...] = ()
    channels: tuple[str, ...] = ("appstore", "testflight")
    timeframe: TimeframeSpec = field(default_factory=lambda: TimeframeSpec(last="14d"))
    dsym_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class LimitsConfig:
    max_reports_per_app: int | None = None
    max_bytes_per_report: int = 10_485_760
    timeout_seconds: int = 120


@dataclass(frozen=True)
class PrivacyConfig:
    include_tester_pii: bool = False


@dataclass(frozen=True)
class CrashpullConfig:
    schema_version: int
    output_dir: str
    sources: tuple[str, ...]
    apps: tuple[AppConfig, ...]
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)


@dataclass(frozen=True)
class MissingDsym:
    image: str
    uuid: str
    arch: str

    def to_dict(self) -> dict[str, str]:
        return {"image": self.image, "uuid": self.uuid, "arch": self.arch}


@dataclass
class SymbolicationOutcome:
    status: str
    system_frames_symbolicated: bool
    missing_dsyms: list[MissingDsym] = field(default_factory=list)
    resolved_frames: int = 0
    unresolved_app_frames: int = 0
    content: str = ""


@dataclass
class FetchedReport:
    app_id: str
    bundle_id: str
    platform: str
    source: str
    channel: str
    incident_id: str
    version: str
    build: str
    crash_date: datetime | None
    date_unparsed: bool
    report_format: str  # "crash" or "ips"
    raw_content: str
    os_version: str | None = None
    exception_type: str | None = None
    crash_shape: str = "Unknown"
    source_metadata: dict[str, Any] = field(default_factory=dict)
    symbolication: SymbolicationOutcome | None = None


@dataclass
class SourceFetchResult:
    source: str
    app_id: str
    reports: list[FetchedReport] = field(default_factory=list)
    freshness: str | None = None
    window_exposed: str | None = None
    channels_covered: list[str] = field(default_factory=list)
    unparsed_date_count: int = 0
    team_verification: str | None = None
    known_exclusions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: dict[str, Any] | None = None
