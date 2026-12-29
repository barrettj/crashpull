"""Source adapter protocol and registry."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from crashpull.models import AppConfig, CrashpullConfig, SourceFetchResult


class SourceAdapter(Protocol):
    name: str

    def fetch(
        self,
        app: AppConfig,
        config: CrashpullConfig,
        *,
        since: datetime | None,
        until: datetime | None,
        deadline: float | None = None,
    ) -> SourceFetchResult: ...
