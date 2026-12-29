"""Distinct exit codes and structured errors for crashpull's agentic contract."""

from __future__ import annotations

from enum import IntEnum
from typing import Any


class ExitCode(IntEnum):
    OK = 0
    CONFIG_INVALID = 2
    AUTH_REQUIRED = 3
    PERMISSION_DENIED = 4
    DEFERRED_ENVIRONMENT = 5
    SOURCE_UNAVAILABLE = 6
    SYMBOLICATION_INCOMPLETE = 7
    TIMEOUT = 8
    PARTIAL = 10


EXIT_CODE_TO_ERROR: dict[ExitCode, str] = {
    ExitCode.OK: "ok",
    ExitCode.PARTIAL: "partial",
    ExitCode.CONFIG_INVALID: "config_invalid",
    ExitCode.AUTH_REQUIRED: "auth_required",
    ExitCode.PERMISSION_DENIED: "permission_denied",
    ExitCode.DEFERRED_ENVIRONMENT: "deferred_environment",
    ExitCode.SOURCE_UNAVAILABLE: "source_unavailable",
    ExitCode.SYMBOLICATION_INCOMPLETE: "symbolication_incomplete",
    ExitCode.TIMEOUT: "timeout",
}


class CrashpullError(Exception):
    """Structured error mapped 1:1 to a CLI exit code and JSON result fields."""

    def __init__(
        self,
        exit_code: ExitCode,
        message: str,
        *,
        retryable: bool = False,
        next_action: str | None = None,
        retry_after_seconds: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.error_code = EXIT_CODE_TO_ERROR[exit_code]
        self.message = message
        self.retryable = retryable
        self.next_action = next_action
        self.retry_after_seconds = retry_after_seconds
        self.details = details or {}
