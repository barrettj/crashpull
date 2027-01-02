"""App Store Connect TestFlight feedback API adapter (asc-testflight)."""

from __future__ import annotations

import base64
import json
import os
import socket
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from crashpull import __version__
from crashpull.config import build_matches, parse_iso_datetime, version_matches
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.models import AppConfig, CrashpullConfig, FetchedReport, SourceFetchResult
from crashpull.parser import parse_crash_content

DEFAULT_ASC_BASE_URL = "https://api.appstoreconnect.apple.com"
# Before Python 3.10, socket.timeout was distinct from TimeoutError.
_HTTP_TIMEOUT_ERRORS = (TimeoutError, socket.timeout)
ASC_PLATFORM_MAP = {
    "iOS": "IOS",
    "macOS": "MAC_OS",
    "tvOS": "TV_OS",
    "visionOS": "VISION_OS",
    "watchOS": "IOS",
}
ASC_KNOWN_EXCLUSIONS = [
    "TestFlight tester-submitted crash feedback only (zero App Store production crashes and zero unsubmitted TestFlight crashes).",
    "Apple documents a 120-day download window and individual submissions may have missing crash logs.",
]


@dataclass(frozen=True)
class AscCredentials:
    key_id: str
    issuer_id: str
    private_key_path: Path


def _check_key_file_permissions(key_path: Path) -> None:
    if not key_path.exists():
        raise CrashpullError(
            ExitCode.AUTH_REQUIRED,
            f"ASC private key file not found: {key_path}",
            next_action="Set ASC_PRIVATE_KEY_PATH or --asc-key-file to an existing .p8 key file with chmod 600.",
        )
    if key_path.is_symlink():
        raise CrashpullError(
            ExitCode.AUTH_REQUIRED,
            f"Refusing to read ASC private key through symlink: {key_path}",
            next_action="Point ASC_PRIVATE_KEY_PATH directly to the .p8 file.",
        )
    if os.name == "posix":
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            raise CrashpullError(
                ExitCode.AUTH_REQUIRED,
                f"ASC private key file {key_path} has overly permissive mode {oct(mode)} (must be owner-only, e.g. 0600).",
                next_action=f"Run `chmod 600 {key_path}` and retry.",
            )


def load_asc_credentials(
    *,
    key_file_override: Path | None = None,
    env: dict[str, str] | None = None,
) -> AscCredentials:
    environ = env if env is not None else os.environ
    key_id = (environ.get("ASC_KEY_ID") or "").strip()
    issuer_id = (environ.get("ASC_ISSUER_ID") or "").strip()
    key_path_str = str(key_file_override) if key_file_override else (environ.get("ASC_PRIVATE_KEY_PATH") or "").strip()

    missing = []
    if not key_id:
        missing.append("ASC_KEY_ID")
    if not issuer_id:
        missing.append("ASC_ISSUER_ID")
    if not key_path_str:
        missing.append("ASC_PRIVATE_KEY_PATH (or --asc-key-file)")
    if missing:
        raise CrashpullError(
            ExitCode.AUTH_REQUIRED,
            f"Missing App Store Connect credentials: {', '.join(missing)}.",
            next_action="Set ASC_KEY_ID, ASC_ISSUER_ID, and ASC_PRIVATE_KEY_PATH in the environment.",
        )

    key_path = Path(key_path_str).expanduser()
    _check_key_file_permissions(key_path)
    return AscCredentials(key_id=key_id, issuer_id=issuer_id, private_key_path=key_path)


def inspect_asc_readiness(
    *,
    key_file_override: Path | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    has_cryptography = False
    try:
        import cryptography  # noqa: F401

        has_cryptography = True
    except ImportError:
        has_cryptography = False

    try:
        creds = load_asc_credentials(key_file_override=key_file_override, env=env)
        return {
            "credentials_ready": True,
            "key_file_permissions_ok": True,
            "cryptography_installed": has_cryptography,
            "key_id_present": bool(creds.key_id),
            "issuer_id_present": bool(creds.issuer_id),
            "error": None,
        }
    except CrashpullError as exc:
        return {
            "credentials_ready": False,
            "key_file_permissions_ok": False,
            "cryptography_installed": has_cryptography,
            "error": exc.message,
        }


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def build_es256_jwt(creds: AscCredentials, *, now: int | None = None) -> str:
    """Sign an App Store Connect ES256 JWT in memory using cryptography (never passes key bytes on argv)."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    except ImportError as exc:
        raise CrashpullError(
            ExitCode.AUTH_REQUIRED,
            "Optional 'cryptography' dependency is required to sign App Store Connect ES256 JWTs.",
            next_action="Install the optional extra: `pip install 'crashpull[asc]'`.",
        ) from exc

    try:
        pem_bytes = creds.private_key_path.read_bytes()
    except PermissionError as exc:
        raise CrashpullError(
            ExitCode.PERMISSION_DENIED,
            f"Cannot read ASC private key file: {creds.private_key_path}",
        ) from exc

    try:
        private_key = serialization.load_pem_private_key(pem_bytes, password=None)
    except Exception as exc:
        raise CrashpullError(
            ExitCode.AUTH_REQUIRED,
            f"Invalid .p8 private key format in {creds.private_key_path}.",
            next_action="Verify the file is a valid App Store Connect PKCS#8 EC private key (.p8).",
        ) from exc

    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
        private_key.curve, ec.SECP256R1
    ):
        raise CrashpullError(
            ExitCode.AUTH_REQUIRED,
            "ASC private key must be a P-256 (SECP256R1) EC key for ES256 signing.",
        )

    issued_at = int(now if now is not None else time.time())
    header = {"alg": "ES256", "kid": creds.key_id, "typ": "JWT"}
    payload = {
        "iss": creds.issuer_id,
        "iat": issued_at,
        "exp": issued_at + 600,
        "aud": "appstoreconnect-v1",
    }
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")

    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input.decode('ascii')}.{_b64url(raw_sig)}"


def _parse_retry_after(raw: str | None) -> int | None:
    if not raw:
        return None
    raw = raw.strip()
    if raw.isdigit():
        return int(raw)
    return None


def _validate_same_origin_url(url: str, base_url: str) -> str:
    """Prevent forwarding the signed ASC Bearer JWT to a different origin or non-HTTP(S) scheme."""
    target = urllib.parse.urlsplit(url)
    base = urllib.parse.urlsplit(base_url)
    if target.scheme not in ("http", "https") or target.scheme != base.scheme or target.netloc != base.netloc:
        raise CrashpullError(
            ExitCode.SOURCE_UNAVAILABLE,
            f"Refusing to send ASC credentials to non-matching origin URL: {url}",
            next_action="Verify the App Store Connect API endpoint and pagination links.",
        )
    return url


class AscTestFlightAdapter:
    name = "asc-testflight"

    def __init__(
        self,
        *,
        base_url: str | None = None,
        key_file_override: Path | None = None,
        jwt_builder: Callable[[AscCredentials], str] | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.base_url = (
            base_url
            or (env or os.environ).get("CRASHPULL_ASC_BASE_URL")
            or DEFAULT_ASC_BASE_URL
        ).rstrip("/")
        self.key_file_override = key_file_override
        self.jwt_builder = jwt_builder or build_es256_jwt
        self.env = env

    def _http_get_json(
        self,
        url: str,
        token: str,
        timeout_s: float,
        *,
        allow_404: bool = False,
    ) -> dict[str, Any] | None:
        safe_url = _validate_same_origin_url(url, self.base_url)
        req = urllib.request.Request(
            safe_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": f"crashpull/{__version__}",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=max(1.0, timeout_s)) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(body)
            if not isinstance(parsed, dict):
                raise CrashpullError(
                    ExitCode.SOURCE_UNAVAILABLE,
                    "App Store Connect API returned a non-object JSON payload.",
                    retryable=True,
                )
            return parsed
        except json.JSONDecodeError as exc:
            raise CrashpullError(
                ExitCode.SOURCE_UNAVAILABLE,
                f"App Store Connect API returned invalid JSON: {exc}",
                retryable=True,
            ) from exc
        except urllib.error.HTTPError as exc:
            if allow_404 and exc.code == 404:
                return None
            if exc.code in (401, 403):
                raise CrashpullError(
                    ExitCode.AUTH_REQUIRED,
                    f"App Store Connect API returned HTTP {exc.code}.",
                    next_action="Verify ASC_KEY_ID, ASC_ISSUER_ID, .p8 key, and API key role (Admin, App Manager, or Developer).",
                ) from exc
            if exc.code == 429:
                retry_after = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
                raise CrashpullError(
                    ExitCode.SOURCE_UNAVAILABLE,
                    "App Store Connect API rate limit exceeded (HTTP 429).",
                    retryable=True,
                    retry_after_seconds=retry_after,
                    next_action=f"Retry after {retry_after} seconds." if retry_after is not None else "Back off and retry later.",
                ) from exc
            raise CrashpullError(
                ExitCode.SOURCE_UNAVAILABLE,
                f"App Store Connect API request failed with HTTP {exc.code}.",
                retryable=exc.code >= 500,
                next_action="Check App Store Connect API status and app ID, then retry.",
            ) from exc
        except _HTTP_TIMEOUT_ERRORS as exc:
            raise CrashpullError(
                ExitCode.TIMEOUT,
                "App Store Connect API request timed out.",
                retryable=True,
                next_action="Increase limits.timeout_seconds or retry.",
            ) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, _HTTP_TIMEOUT_ERRORS):
                raise CrashpullError(
                    ExitCode.TIMEOUT,
                    "App Store Connect API request timed out.",
                    retryable=True,
                ) from exc
            raise CrashpullError(
                ExitCode.SOURCE_UNAVAILABLE,
                f"App Store Connect API unreachable: {exc.reason}",
                retryable=True,
                next_action="Check network connectivity and retry.",
            ) from exc

    def fetch(
        self,
        app: AppConfig,
        config: CrashpullConfig,
        *,
        since: datetime | None,
        until: datetime | None,
        deadline: float | None = None,
    ) -> SourceFetchResult:
        if "testflight" not in app.channels:
            return SourceFetchResult(
                source=self.name,
                app_id=app.id,
                freshness=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                window_exposed="120-day TestFlight feedback window",
                channels_covered=[],
                team_verification="app_store_connect_api_key",
                known_exclusions=list(ASC_KNOWN_EXCLUSIONS),
            )

        if not app.asc_app_id:
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"App '{app.id}' is missing asc_app_id required for asc-testflight source.",
                next_action="Add asc_app_id to the app entry in crashes.json or pass --source organizer-cache.",
            )

        creds = load_asc_credentials(key_file_override=self.key_file_override, env=self.env)
        token = self.jwt_builder(creds)

        params: dict[str, str] = {
            "sort": "-createdDate",
            "limit": "200",
            "include": "build",
        }
        asc_platform = ASC_PLATFORM_MAP.get(app.platform)
        if asc_platform:
            params["filter[appPlatform]"] = asc_platform

        next_url: str | None = (
            f"{self.base_url}/v1/apps/{urllib.parse.quote(app.asc_app_id, safe='')}"
            f"/betaFeedbackCrashSubmissions?{urllib.parse.urlencode(params)}"
        )

        result = SourceFetchResult(
            source=self.name,
            app_id=app.id,
            freshness=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            window_exposed="120-day TestFlight feedback window",
            channels_covered=["testflight"],
            team_verification="app_store_connect_api_key",
            known_exclusions=list(ASC_KNOWN_EXCLUSIONS),
        )

        candidates: list[FetchedReport] = []
        included_builds: dict[str, dict[str, Any]] = {}
        included_logs: dict[str, str] = {}
        seen_urls: set[str] = set()

        while next_url:
            if next_url in seen_urls:
                raise CrashpullError(
                    ExitCode.SOURCE_UNAVAILABLE,
                    f"Detected pagination cycle in App Store Connect links.next: {next_url}",
                )
            seen_urls.add(next_url)
            remaining = (deadline - time.monotonic()) if deadline is not None else float(config.limits.timeout_seconds)
            if remaining <= 0:
                raise CrashpullError(ExitCode.TIMEOUT, "Timed out paginating App Store Connect submissions.", retryable=True)

            payload = self._http_get_json(next_url, token, remaining)
            assert payload is not None
            for inc in payload.get("included") or []:
                if not isinstance(inc, dict):
                    continue
                inc_type = inc.get("type")
                inc_id = str(inc.get("id") or "")
                if inc_type == "builds":
                    included_builds[inc_id] = inc.get("attributes") or {}
                elif inc_type == "betaCrashLogs":
                    log_text = (inc.get("attributes") or {}).get("logText")
                    if isinstance(log_text, str):
                        included_logs[inc_id] = log_text

            items = payload.get("data") or []
            stop_paging = False
            for item in items:
                if not isinstance(item, dict):
                    continue
                sub_id = str(item.get("id") or "")
                attrs = item.get("attributes") or {}
                created_raw = attrs.get("createdDate")
                created_dt: datetime | None = None
                if isinstance(created_raw, str) and created_raw.strip():
                    try:
                        created_dt = parse_iso_datetime(created_raw)
                    except CrashpullError:
                        created_dt = None

                if created_dt is not None:
                    if since is not None and created_dt < since:
                        stop_paging = True
                        continue
                    if until is not None and created_dt > until:
                        continue

                rels = item.get("relationships") or {}
                build_rel = (rels.get("build") or {}).get("data") or {}
                build_attrs = included_builds.get(str(build_rel.get("id") or ""), {})
                version = str(
                    attrs.get("appVersion")
                    or build_attrs.get("preReleaseVersion")
                    or build_attrs.get("shortVersion")
                    or "unknown"
                )
                build = str(
                    attrs.get("buildNumber")
                    or build_attrs.get("version")
                    or "unknown"
                )

                log_rel = (rels.get("crashLog") or {}).get("data") or {}
                log_id = str(log_rel.get("id") or "")
                log_text = included_logs.get(log_id)
                if log_text is None:
                    log_url = (
                        (rels.get("crashLog") or {}).get("links", {}).get("related")
                        or f"{self.base_url}/v1/betaFeedbackCrashSubmissions/{urllib.parse.quote(sub_id, safe='')}/crashLog"
                    )
                    rem = (deadline - time.monotonic()) if deadline is not None else float(config.limits.timeout_seconds)
                    if rem <= 0:
                        raise CrashpullError(ExitCode.TIMEOUT, "Timed out fetching TestFlight crash log.", retryable=True)
                    log_resp = self._http_get_json(log_url, token, rem, allow_404=True)
                    if log_resp is None:
                        result.warnings.append(f"Submission {sub_id} crashLog returned HTTP 404 (missing log).")
                        continue
                    log_data = log_resp.get("data") or {}
                    if isinstance(log_data, dict):
                        log_text = (log_data.get("attributes") or {}).get("logText")

                if not isinstance(log_text, str) or not log_text.strip():
                    result.warnings.append(f"Submission {sub_id} has no available crash logText.")
                    continue

                if len(log_text.encode("utf-8")) > config.limits.max_bytes_per_report:
                    result.warnings.append(f"Skipped submission {sub_id}: exceeds max_bytes_per_report.")
                    continue

                parsed = parse_crash_content(log_text)
                if version == "unknown" and parsed.version:
                    version = parsed.version
                if build == "unknown" and parsed.build:
                    build = parsed.build

                resolved_dt = created_dt or parsed.crash_date
                if created_dt is None and resolved_dt is not None:
                    if since is not None and resolved_dt < since:
                        continue
                    if until is not None and resolved_dt > until:
                        continue

                meta: dict[str, Any] = {
                    "submission_id": sub_id,
                    "os_version": attrs.get("osVersion") or parsed.os_version,
                    "device_model": attrs.get("deviceModel"),
                    "pii_stripped": not config.privacy.include_tester_pii,
                }
                if config.privacy.include_tester_pii:
                    if "email" in attrs:
                        meta["tester_email"] = attrs["email"]
                    if "comment" in attrs:
                        meta["tester_comment"] = attrs["comment"]

                candidates.append(
                    FetchedReport(
                        app_id=app.id,
                        bundle_id=app.bundle_id,
                        platform=app.platform,
                        source=self.name,
                        channel="testflight",
                        incident_id=parsed.incident_id or sub_id,
                        version=version,
                        build=build,
                        crash_date=resolved_dt,
                        date_unparsed=(resolved_dt is None),
                        report_format=parsed.report_format,
                        raw_content=log_text,
                        os_version=attrs.get("osVersion") or parsed.os_version,
                        exception_type=parsed.exception_type,
                        crash_shape=parsed.crash_shape,
                        source_metadata=meta,
                    )
                )

            if stop_paging:
                break
            next_link = (payload.get("links") or {}).get("next")
            next_url = next_link if isinstance(next_link, str) and next_link.strip() else None

        all_versions = [r.version for r in candidates]
        filtered = [
            r
            for r in candidates
            if version_matches(r.version, app.versions, all_candidate_versions=all_versions)
            and build_matches(r.build, app.builds)
        ]
        result.unparsed_date_count = sum(1 for r in filtered if r.date_unparsed)
        result.reports = filtered
        return result
