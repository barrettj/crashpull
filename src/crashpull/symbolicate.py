"""UUID+arch-verified local dSYM discovery and symbolication via xcrun dwarfdump/atos."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.models import FetchedReport, MissingDsym, SymbolicationOutcome
from crashpull.parser import (
    BinaryImageInfo,
    _is_system_image,
    normalize_uuid,
    parse_crash_content,
    split_ips_document,
)

_DWARFDUMP_UUID_RE = re.compile(r"^UUID:\s*([0-9A-Fa-f-]+)\s+\(([^)]+)\)\s+(.+)$")
_RAW_FRAME_RE = re.compile(
    r"^(\s*\d+\s+)(\S+)(\s+)(0x[0-9a-fA-F]+)(\s+)(?:0x[0-9a-fA-F]+|\2)\s*\+\s*\d+(.*)$"
)


@dataclass(frozen=True)
class DsymEntry:
    uuid: str
    arch: str
    dwarf_path: Path
    bundle_path: Path


def check_symbolication_tools() -> dict[str, Any]:
    is_macos = platform.system() == "Darwin"
    if not is_macos:
        return {
            "supported_host": False,
            "xcrun_available": False,
            "atos_path": None,
            "dwarfdump_path": None,
        }
    xcrun = shutil.which("xcrun")
    atos_path = None
    dwarfdump_path = None
    if xcrun:
        for tool_name in ("atos", "dwarfdump"):
            try:
                proc = subprocess.run(
                    [xcrun, "--find", tool_name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    if tool_name == "atos":
                        atos_path = proc.stdout.strip()
                    else:
                        dwarfdump_path = proc.stdout.strip()
            except Exception:
                pass
    return {
        "supported_host": bool(atos_path and dwarfdump_path),
        "xcrun_available": bool(xcrun),
        "atos_path": atos_path,
        "dwarfdump_path": dwarfdump_path,
    }


def _run_subprocess_bounded(cmd: list[str], *, timeout_s: float) -> subprocess.CompletedProcess[str]:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=max(0.5, timeout_s))
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.communicate()
        raise CrashpullError(
            ExitCode.TIMEOUT,
            f"Subprocess timed out: {cmd[0]}",
            retryable=True,
            next_action="Increase limits.timeout_seconds and retry.",
        ) from exc
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def discover_dsym_bundles(search_paths: list[str] | tuple[str, ...]) -> list[Path]:
    bundles: list[Path] = []
    seen: set[Path] = set()
    for raw in search_paths:
        root = Path(raw).expanduser()
        if not root.exists():
            continue
        if root.is_dir() and root.name.endswith(".dSYM"):
            resolved = root.resolve()
            if resolved not in seen:
                seen.add(resolved)
                bundles.append(root)
            continue
        if root.is_dir():
            for dirpath, dirnames, _filenames in os.walk(root):
                current = Path(dirpath)
                if current.name.endswith(".dSYM"):
                    resolved = current.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        bundles.append(current)
                    dirnames[:] = []
    return sorted(bundles)


def index_dsyms(
    search_paths: list[str] | tuple[str, ...],
    *,
    deadline: float | None = None,
) -> dict[tuple[str, str], DsymEntry]:
    """Index local dSYMs strictly by (normalized_UUID, arch) via `xcrun dwarfdump --uuid`."""
    tools = check_symbolication_tools()
    if not tools["dwarfdump_path"]:
        return {}

    index: dict[tuple[str, str], DsymEntry] = {}
    for bundle in discover_dsym_bundles(search_paths):
        dwarf_dir = bundle / "Contents" / "Resources" / "DWARF"
        if not dwarf_dir.is_dir():
            continue
        for dwarf_file in sorted(dwarf_dir.iterdir()):
            if not dwarf_file.is_file():
                continue
            rem = (deadline - time.monotonic()) if deadline is not None else 30.0
            if rem <= 0:
                raise CrashpullError(ExitCode.TIMEOUT, "Timed out indexing local dSYMs.", retryable=True)
            proc = _run_subprocess_bounded(
                [tools["dwarfdump_path"], "--uuid", str(dwarf_file)],
                timeout_s=min(rem, 15.0),
            )
            if proc.returncode != 0:
                continue
            for line in proc.stdout.splitlines():
                m = _DWARFDUMP_UUID_RE.match(line.strip())
                if not m:
                    continue
                uid = normalize_uuid(m.group(1))
                arch = m.group(2).strip().lower()
                index[(uid, arch)] = DsymEntry(
                    uuid=uid,
                    arch=arch,
                    dwarf_path=dwarf_file,
                    bundle_path=bundle,
                )
    return index


def _atos_batch(
    atos_path: str,
    entry: DsymEntry,
    load_address: str,
    addresses: list[str],
    *,
    timeout_s: float,
) -> list[str]:
    if not addresses:
        return []
    cmd = [
        atos_path,
        "-arch",
        entry.arch,
        "-o",
        str(entry.dwarf_path),
        "-l",
        load_address,
        *addresses,
    ]
    proc = _run_subprocess_bounded(cmd, timeout_s=timeout_s)
    if proc.returncode != 0:
        return addresses
    lines = [ln.strip() for ln in proc.stdout.splitlines()]
    if len(lines) != len(addresses):
        return addresses
    return lines


def _symbolicate_text_crash(
    report: FetchedReport,
    dsym_index: dict[tuple[str, str], DsymEntry],
    tools: dict[str, Any],
    *,
    previous_status: str | None = None,
    deadline: float | None = None,
) -> SymbolicationOutcome:
    parsed = parse_crash_content(report.raw_content, format_hint="crash")
    image_by_name: dict[str, BinaryImageInfo] = {img.name: img for img in parsed.binary_images}

    lines = report.raw_content.splitlines()
    raw_app_lines: list[tuple[int, BinaryImageInfo, str]] = []
    raw_system_count = 0

    for idx, line in enumerate(lines):
        m = _RAW_FRAME_RE.match(line)
        if not m:
            continue
        img_name = m.group(2)
        frame_addr = m.group(4)
        is_sys = _is_system_image(img_name, parsed.binary_images, parsed.bundle_id or report.bundle_id)
        if is_sys:
            raw_system_count += 1
            continue
        img = image_by_name.get(img_name)
        if img is None:
            img = BinaryImageInfo(
                load_address="0x0",
                end_address=None,
                name=img_name,
                arch="unknown",
                uuid="UNKNOWN",
                path="",
            )
        raw_app_lines.append((idx, img, frame_addr))

    if not raw_app_lines:
        preserved = "locally_symbolicated" if previous_status == "locally_symbolicated" else "apple_symbolicated"
        return SymbolicationOutcome(
            status=preserved,
            system_frames_symbolicated=(raw_system_count == 0),
            missing_dsyms=[],
            resolved_frames=0,
            unresolved_app_frames=0,
            content=report.raw_content,
        )

    if not tools["supported_host"]:
        missing = _unique_missing(img for _, img, _ in raw_app_lines)
        return SymbolicationOutcome(
            status="unsymbolicated_unsupported_host",
            system_frames_symbolicated=(raw_system_count == 0),
            missing_dsyms=missing,
            resolved_frames=0,
            unresolved_app_frames=len(raw_app_lines),
            content=report.raw_content,
        )

    # Group frames by (uuid, arch, load_address) to invoke atos in batches.
    by_image: dict[tuple[str, str, str], list[tuple[int, BinaryImageInfo, str]]] = {}
    for item in raw_app_lines:
        _, img, _ = item
        key = (img.uuid, img.arch.lower(), img.load_address)
        by_image.setdefault(key, []).append(item)

    resolved_count = 0
    unresolved_count = 0
    missing_images: list[BinaryImageInfo] = []
    new_lines = list(lines)

    for (uid, arch, load_addr), group in by_image.items():
        entry = None if (uid == "UNKNOWN" or arch == "unknown") else dsym_index.get((uid, arch))
        if entry is None:
            missing_images.append(group[0][1])
            unresolved_count += len(group)
            continue

        rem = (deadline - time.monotonic()) if deadline is not None else 30.0
        if rem <= 0:
            raise CrashpullError(ExitCode.TIMEOUT, "Timed out running xcrun atos.", retryable=True)

        addrs = [addr for _, _, addr in group]
        symbols = _atos_batch(tools["atos_path"], entry, load_addr, addrs, timeout_s=min(rem, 15.0))
        for (line_idx, _img, orig_addr), sym in zip(group, symbols):
            if sym and not sym.startswith("0x") and sym != orig_addr:
                m = _RAW_FRAME_RE.match(new_lines[line_idx])
                if m:
                    new_lines[line_idx] = f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}{m.group(5)}{sym}"
                resolved_count += 1
            else:
                unresolved_count += 1

    if resolved_count > 0 and unresolved_count == 0:
        status = "locally_symbolicated"
    elif resolved_count > 0:
        status = "partial"
    else:
        status = "unsymbolicated_missing_dsym"

    new_content = "\n".join(new_lines) + ("\n" if report.raw_content.endswith("\n") else "")
    return SymbolicationOutcome(
        status=status,
        system_frames_symbolicated=(raw_system_count == 0),
        missing_dsyms=_unique_missing(missing_images),
        resolved_frames=resolved_count,
        unresolved_app_frames=unresolved_count,
        content=new_content,
    )


def _symbolicate_ips_crash(
    report: FetchedReport,
    dsym_index: dict[tuple[str, str], DsymEntry],
    tools: dict[str, Any],
    *,
    previous_status: str | None = None,
    deadline: float | None = None,
) -> SymbolicationOutcome:
    try:
        header, payload = split_ips_document(report.raw_content)
    except Exception:
        return SymbolicationOutcome(
            status="unsymbolicated_missing_dsym",
            system_frames_symbolicated=False,
            content=report.raw_content,
        )

    parsed = parse_crash_content(report.raw_content, format_hint="ips")
    used_images = payload.get("usedImages") or []
    threads = payload.get("threads") or []

    raw_app_frames: list[tuple[dict[str, Any], BinaryImageInfo, str]] = []
    raw_system_count = 0

    for thread in threads:
        if not isinstance(thread, dict):
            continue
        for fr in thread.get("frames") or []:
            if not isinstance(fr, dict):
                continue
            if fr.get("symbol"):
                continue
            img_idx = fr.get("imageIndex")
            offset = fr.get("imageOffset")
            if not isinstance(img_idx, int) or not (0 <= img_idx < len(used_images)):
                continue
            if not isinstance(offset, int):
                continue
            img_raw = used_images[img_idx]
            img_name = str(img_raw.get("name") or "unknown")
            is_sys = _is_system_image(img_name, parsed.binary_images, parsed.bundle_id or report.bundle_id)
            if is_sys:
                raw_system_count += 1
                continue
            base = img_raw.get("base")
            base_int = base if isinstance(base, int) else 0
            raw_arch = str(img_raw.get("arch") or "").strip()
            raw_uuid = str(img_raw.get("uuid") or "").strip()
            img_info = BinaryImageInfo(
                load_address=hex(base_int),
                end_address=None,
                name=img_name,
                arch=raw_arch or "unknown",
                uuid=normalize_uuid(raw_uuid) if raw_uuid else "UNKNOWN",
                path=str(img_raw.get("path") or ""),
            )
            raw_app_frames.append((fr, img_info, hex(base_int + offset)))

    if not raw_app_frames:
        preserved = "locally_symbolicated" if previous_status == "locally_symbolicated" else "apple_symbolicated"
        return SymbolicationOutcome(
            status=preserved,
            system_frames_symbolicated=(raw_system_count == 0),
            missing_dsyms=[],
            resolved_frames=0,
            unresolved_app_frames=0,
            content=report.raw_content,
        )

    if not tools["supported_host"]:
        return SymbolicationOutcome(
            status="unsymbolicated_unsupported_host",
            system_frames_symbolicated=(raw_system_count == 0),
            missing_dsyms=_unique_missing(img for _, img, _ in raw_app_frames),
            resolved_frames=0,
            unresolved_app_frames=len(raw_app_frames),
            content=report.raw_content,
        )

    by_image: dict[tuple[str, str, str], list[tuple[dict[str, Any], BinaryImageInfo, str]]] = {}
    for item in raw_app_frames:
        _, img, _ = item
        by_image.setdefault((img.uuid, img.arch.lower(), img.load_address), []).append(item)

    resolved_count = 0
    unresolved_count = 0
    missing_images: list[BinaryImageInfo] = []

    for (uid, arch, load_addr), group in by_image.items():
        entry = None if (uid == "UNKNOWN" or arch == "unknown") else dsym_index.get((uid, arch))
        if entry is None:
            missing_images.append(group[0][1])
            unresolved_count += len(group)
            continue

        rem = (deadline - time.monotonic()) if deadline is not None else 30.0
        if rem <= 0:
            raise CrashpullError(ExitCode.TIMEOUT, "Timed out running xcrun atos.", retryable=True)

        addrs = [addr for _, _, addr in group]
        symbols = _atos_batch(tools["atos_path"], entry, load_addr, addrs, timeout_s=min(rem, 15.0))
        for (frame_dict, _img, orig_addr), sym in zip(group, symbols):
            if sym and not sym.startswith("0x") and sym != orig_addr:
                frame_dict["symbol"] = sym
                resolved_count += 1
            else:
                unresolved_count += 1

    if resolved_count > 0 and unresolved_count == 0:
        status = "locally_symbolicated"
    elif resolved_count > 0:
        status = "partial"
    else:
        status = "unsymbolicated_missing_dsym"

    if header is payload:
        new_content = json.dumps(payload, indent=2) + "\n"
    else:
        new_content = json.dumps(header, separators=(",", ":")) + "\n" + json.dumps(payload, indent=2) + "\n"

    return SymbolicationOutcome(
        status=status,
        system_frames_symbolicated=(raw_system_count == 0),
        missing_dsyms=_unique_missing(missing_images),
        resolved_frames=resolved_count,
        unresolved_app_frames=unresolved_count,
        content=new_content,
    )


def _unique_missing(images: Any) -> list[MissingDsym]:
    seen: set[tuple[str, str, str]] = set()
    out: list[MissingDsym] = []
    for img in images:
        key = (img.name, img.uuid, img.arch)
        if key not in seen:
            seen.add(key)
            out.append(MissingDsym(image=img.name, uuid=img.uuid, arch=img.arch))
    return out


def symbolicate_report(
    report: FetchedReport,
    dsym_index: dict[tuple[str, str], DsymEntry],
    *,
    tools: dict[str, Any] | None = None,
    previous_status: str | None = None,
    deadline: float | None = None,
) -> SymbolicationOutcome:
    tool_info = tools if tools is not None else check_symbolication_tools()
    if report.report_format == "ips":
        outcome = _symbolicate_ips_crash(
            report, dsym_index, tool_info, previous_status=previous_status, deadline=deadline
        )
    else:
        outcome = _symbolicate_text_crash(
            report, dsym_index, tool_info, previous_status=previous_status, deadline=deadline
        )

    report.symbolication = outcome
    if outcome.resolved_frames > 0:
        reparsed = parse_crash_content(outcome.content, format_hint=report.report_format)
        if reparsed.crash_shape:
            report.crash_shape = reparsed.crash_shape
    return outcome
