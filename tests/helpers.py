"""Synthetic fixture builders and subprocess helpers for crashpull tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
SCHEMAS_DIR = REPO_ROOT / "schemas"


def make_isolated_env(temp_home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(temp_home),
        "TMPDIR": str(temp_home),
        "PYTHONPATH": str(SRC_DIR),
        "PYTHONUNBUFFERED": "1",
    }
    if extra:
        env.update(extra)
    return env


def run_cli(
    args: list[str],
    *,
    temp_home: Path,
    cwd: Path | None = None,
    env_extra: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "crashpull", *args],
        cwd=str(cwd or temp_home),
        env=make_isolated_env(temp_home, env_extra),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def assert_result_schema(payload: dict[str, Any]) -> None:
    schema = json.loads((SCHEMAS_DIR / "result.v1.json").read_text(encoding="utf-8"))
    for key in schema["required"]:
        if key not in payload:
            raise AssertionError(f"Result JSON missing required key '{key}': {payload}")
    if payload["schema_version"] != 1:
        raise AssertionError(f"Unexpected schema_version: {payload['schema_version']}")
    allowed_status = set(schema["properties"]["status"]["enum"])
    if payload["status"] not in allowed_status:
        raise AssertionError(f"Invalid status: {payload['status']}")
    allowed_err = set(schema["properties"]["error_code"]["enum"])
    if payload["error_code"] not in allowed_err:
        raise AssertionError(f"Invalid error_code: {payload['error_code']}")
    if not isinstance(payload["retryable"], bool):
        raise AssertionError("retryable must be bool")


def assert_manifest_schema(manifest: dict[str, Any]) -> None:
    schema = json.loads((SCHEMAS_DIR / "manifest.v1.json").read_text(encoding="utf-8"))
    for key in schema["required"]:
        if key not in manifest:
            raise AssertionError(f"Manifest JSON missing required key '{key}'")
    cov_req = schema["properties"]["coverage"]["required"]
    for key in cov_req:
        if key not in manifest["coverage"]:
            raise AssertionError(f"Manifest coverage missing required key '{key}'")
    rep_req = schema["properties"]["reports"]["items"]["required"]
    allowed_sym = set(schema["properties"]["reports"]["items"]["properties"]["symbolication_status"]["enum"])
    for rep in manifest["reports"]:
        for key in rep_req:
            if key not in rep:
                raise AssertionError(f"Manifest report missing required key '{key}'")
        if rep["symbolication_status"] not in allowed_sym:
            raise AssertionError(f"Invalid symbolication_status: {rep['symbolication_status']}")


def make_text_crash(
    *,
    incident_id: str = "INC-1001",
    bundle_id: str = "com.example.DemoApp",
    version_line: str = "142 (2.4.1)",
    date_line: str = "2026-12-27 14:22:10.1234 -0600",
    exception_type: str = "EXC_BAD_ACCESS (SIGSEGV)",
    app_name: str = "DemoApp",
    app_uuid: str = "11111111-2222-3333-4444-555555555555",
    app_arch: str = "arm64",
    load_addr: str = "0x100000000",
    end_addr: str = "0x100010000",
    frame_line: str = "0   DemoApp                       0x0000000100003f40 DemoViewController.tapButton() + 44",
) -> str:
    return (
        f"Incident Identifier: {incident_id}\n"
        f"Hardware Model:      iPhone16,1\n"
        f"Process:             {app_name} [1234]\n"
        f"Identifier:          {bundle_id}\n"
        f"Version:             {version_line}\n"
        f"Date/Time:           {date_line}\n"
        f"OS Version:          iPhone OS 18.2 (22C150)\n"
        f"Exception Type:      {exception_type}\n"
        f"Triggered by Thread: 0\n"
        f"\n"
        f"Thread 0 Crashed:\n"
        f"{frame_line}\n"
        f"1   UIKitCore                     0x0000000190001200 -[UIApplication sendAction:to:from:forEvent:] + 96\n"
        f"\n"
        f"Binary Images:\n"
        f"{load_addr} - {end_addr} {app_name} {app_arch} <{app_uuid}> /var/containers/Bundle/Application/DEMO/{app_name}.app/{app_name}\n"
        f"0x190000000 - 0x190100000 UIKitCore {app_arch} <AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE> /System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore\n"
    )


def make_ips_crash(
    *,
    incident_id: str = "IPS-2002",
    bundle_id: str = "com.example.DemoApp",
    version: str = "2.4.1",
    build: str = "142",
    timestamp: str = "2026-12-28 09:15:00.0000 +0000",
    app_name: str = "DemoApp",
    app_uuid: str = "11111111-2222-3333-4444-555555555555",
    symbol: str | None = "DemoStore.loadItems()",
) -> str:
    header = {
        "app_name": app_name,
        "timestamp": timestamp,
        "app_version": version,
        "build_version": build,
        "bundleID": bundle_id,
        "incident_id": incident_id,
        "bug_type": "309",
        "os_version": "iPhone OS 18.2 (22C150)",
    }
    frame: dict[str, Any] = {"imageOffset": 16192, "imageIndex": 0}
    if symbol is not None:
        frame["symbol"] = symbol
        frame["symbolLocation"] = 24
    payload = {
        "captureTime": timestamp,
        "incident": incident_id,
        "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
        "faultingThread": 0,
        "threads": [{"frames": [frame]}],
        "usedImages": [
            {
                "base": 4294967296,
                "name": app_name,
                "arch": "arm64",
                "uuid": app_uuid,
                "path": f"/var/containers/Bundle/Application/DEMO/{app_name}.app/{app_name}",
            }
        ],
    }
    return json.dumps(header, separators=(",", ":")) + "\n" + json.dumps(payload, indent=2) + "\n"


def create_organizer_fixture(
    root: Path,
    *,
    bundle_id: str = "com.example.DemoApp",
    refresh_date: str = "2026-12-28T12:00:00Z",
    points: dict[str, dict[str, Any]],
) -> Path:
    crashes_dir = root / bundle_id / "Crashes"
    points_dir = crashes_dir / "Points"
    points_dir.mkdir(parents=True, exist_ok=True)
    (crashes_dir / "ListablePoints.json").write_text(
        json.dumps({"refreshDate": refresh_date}), encoding="utf-8"
    )
    for point_name, spec in points.items():
        pdir = points_dir / f"{point_name}.xccrashpoint"
        logs_dir = pdir / "Logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        if "distribution" in spec:
            (pdir / "DistributionInfo.json").write_text(
                json.dumps(spec["distribution"]), encoding="utf-8"
            )
        if "point_info" in spec:
            (pdir / "PointInfo.json").write_text(
                json.dumps(spec["point_info"]), encoding="utf-8"
            )
        for fname, content in spec.get("logs", {}).items():
            (logs_dir / fname).write_text(content, encoding="utf-8")
    return crashes_dir
