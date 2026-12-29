"""Parsers for Apple .crash (text) and .ips (two-part JSON) crash reports."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class BinaryImageInfo:
    load_address: str
    end_address: str | None
    name: str
    arch: str
    uuid: str
    path: str


@dataclass
class ParsedCrash:
    report_format: str  # "crash" or "ips"
    incident_id: str | None = None
    bundle_id: str | None = None
    version: str | None = None
    build: str | None = None
    crash_date: datetime | None = None
    date_unparsed: bool = False
    os_version: str | None = None
    exception_type: str | None = None
    binary_images: list[BinaryImageInfo] = field(default_factory=list)
    crash_shape: str = "Unknown"


_VERSION_PARENS_RE = re.compile(r"^([^\s(]+)\s*\(([^)]+)\)$")
_BINARY_IMAGE_RE = re.compile(
    r"^\s*(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+\+?(\S+)\s+(\S+)\s+<([0-9a-fA-F-]+)>\s+(.+?)\s*$"
)
_FRAME_RE = re.compile(
    r"^\s*(\d+)\s+(\S+)\s+(0x[0-9a-fA-F]+)\s+(.+?)\s*$"
)
_TRIGGERED_THREAD_RE = re.compile(r"^(?:Triggered by Thread|Crashed Thread):\s*(\d+)", re.MULTILINE)


def normalize_uuid(raw: str) -> str:
    cleaned = raw.strip().replace("-", "").upper()
    if len(cleaned) == 32:
        return f"{cleaned[0:8]}-{cleaned[8:12]}-{cleaned[12:16]}-{cleaned[16:20]}-{cleaned[20:32]}"
    return raw.strip().upper()


def parse_version_line(raw: str) -> tuple[str | None, str | None]:
    """Parse both marketing-first `2.4.1 (142)` and build-first `142 (2.4.1)` headers."""
    text = raw.strip()
    if not text:
        return None, None
    match = _VERSION_PARENS_RE.match(text)
    if not match:
        return text, None
    outer, inner = match.group(1).strip(), match.group(2).strip()
    # Apple Organizer logs frequently emit build-first `Version: 142 (2.4.1)`.
    if outer.isdigit() and "." in inner:
        return inner, outer
    return outer, inner


def parse_apple_datetime(raw: str | None) -> tuple[datetime | None, bool]:
    if not raw or not raw.strip():
        return None, True
    text = raw.strip()
    # Strip trailing fractional digits beyond microseconds if present
    text_norm = re.sub(r"\.(\d{6})\d+", r".\1", text)
    if text_norm.endswith("Z"):
        text_norm = text_norm[:-1] + "+00:00"

    # Common Apple crash header formats:
    # 2026-12-20 14:22:10.1234 -0600
    # 2026-12-20 14:22:10 -0600
    # 2026-12-20T14:22:10Z
    formats = (
        "%Y-%m-%d %H:%M:%S.%f %z",
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    )
    for fmt in formats:
        try:
            dt = datetime.strptime(text_norm, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc), False
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text_norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc), False
    except ValueError:
        return None, True


def _is_system_image(image_name: str, binary_images: list[BinaryImageInfo], bundle_id: str | None) -> bool:
    if bundle_id and image_name == bundle_id:
        return False
    for img in binary_images:
        if img.name == image_name:
            if img.path.startswith(("/System/", "/usr/lib/", "/Developer/")):
                return True
            if ".app/" in img.path or "/Applications/" in img.path:
                return False
    return image_name.startswith(("libsystem_", "libobjc", "libdispatch", "CoreFoundation", "UIKit", "Foundation", "GraphicsServices", "dyld"))


def _extract_crash_shape_text(
    text: str,
    exception_type: str | None,
    binary_images: list[BinaryImageInfo],
    bundle_id: str | None,
) -> str:
    exc = (exception_type or "Unknown").split("(")[0].strip()
    crashed_thread_num = 0
    m_thr = _TRIGGERED_THREAD_RE.search(text)
    if m_thr:
        crashed_thread_num = int(m_thr.group(1))

    # Standard Apple logs place `Thread N name:` immediately above `Thread N Crashed:`; match the backtrace header.
    thread_header = re.search(rf"^Thread {crashed_thread_num}(?:\s+Crashed)?:\s*$", text, re.MULTILINE)
    if not thread_header:
        thread_header = re.search(rf"^Thread {crashed_thread_num}\b(?!\s+name:).*$", text, re.MULTILINE)
    if not thread_header:
        return exc

    lines = text[thread_header.end() :].splitlines()
    fallback_frame: str | None = None
    for line in lines:
        if not line.strip():
            if fallback_frame is not None:
                break
            continue
        if line.startswith("Thread ") or line.startswith("Binary Images:"):
            break
        m_frame = _FRAME_RE.match(line)
        if not m_frame:
            continue
        image_name = m_frame.group(2)
        symbol_part = m_frame.group(4).strip()
        frame_label = f"{image_name}: {symbol_part}"
        if fallback_frame is None:
            fallback_frame = frame_label
        if not _is_system_image(image_name, binary_images, bundle_id):
            return f"{exc} @ {frame_label}"

    return f"{exc} @ {fallback_frame}" if fallback_frame else exc


def parse_text_crash(text: str) -> ParsedCrash:
    parsed = ParsedCrash(report_format="crash")
    headers: dict[str, str] = {}
    for line in text.splitlines()[:80]:
        if ":" in line and not line.startswith((" ", "\t", "Thread ")):
            key, _, val = line.partition(":")
            k = key.strip()
            if k not in headers:
                headers[k] = val.strip()

    parsed.incident_id = headers.get("Incident Identifier")
    parsed.bundle_id = headers.get("Identifier")
    parsed.os_version = headers.get("OS Version")
    parsed.exception_type = headers.get("Exception Type")

    if "Version" in headers:
        parsed.version, parsed.build = parse_version_line(headers["Version"])

    if "Date/Time" in headers:
        parsed.crash_date, parsed.date_unparsed = parse_apple_datetime(headers["Date/Time"])
    else:
        parsed.date_unparsed = True

    in_images = False
    for line in text.splitlines():
        if line.strip().startswith("Binary Images:"):
            in_images = True
            continue
        if in_images:
            if not line.strip():
                if parsed.binary_images:
                    break
                continue
            m = _BINARY_IMAGE_RE.match(line)
            if m:
                parsed.binary_images.append(
                    BinaryImageInfo(
                        load_address=m.group(1),
                        end_address=m.group(2),
                        name=m.group(3),
                        arch=m.group(4),
                        uuid=normalize_uuid(m.group(5)),
                        path=m.group(6).strip(),
                    )
                )

    parsed.crash_shape = _extract_crash_shape_text(
        text, parsed.exception_type, parsed.binary_images, parsed.bundle_id
    )
    return parsed


def split_ips_document(text: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Parse Apple's two-part JSON .ips format (header object + payload object)."""
    decoder = json.JSONDecoder()
    stripped = text.lstrip()
    first, end_idx = decoder.raw_decode(stripped)
    rest = stripped[end_idx:].lstrip()
    if rest:
        second, _ = decoder.raw_decode(rest)
        if isinstance(first, dict) and isinstance(second, dict):
            return first, second
    if isinstance(first, dict):
        return first, first
    raise ValueError("IPS document does not contain JSON objects")


def parse_ips_crash(text: str) -> ParsedCrash:
    header, payload = split_ips_document(text)
    parsed = ParsedCrash(report_format="ips")
    bundle_info = payload.get("bundleInfo") if isinstance(payload.get("bundleInfo"), dict) else {}
    os_ver_info = payload.get("osVersion") if isinstance(payload.get("osVersion"), dict) else {}
    parsed.incident_id = header.get("incident_id") or payload.get("incident")
    parsed.bundle_id = header.get("bundleID") or bundle_info.get("CFBundleIdentifier")
    parsed.version = (
        header.get("app_version")
        or bundle_info.get("CFBundleShortVersionString")
    )
    parsed.build = (
        header.get("build_version")
        or bundle_info.get("CFBundleVersion")
    )
    parsed.os_version = header.get("os_version") or os_ver_info.get("train")
    exc = payload.get("exception") or {}
    if isinstance(exc, dict):
        exc_type = exc.get("type")
        exc_signal = exc.get("signal")
        if exc_type and exc_signal:
            parsed.exception_type = f"{exc_type} ({exc_signal})"
        elif exc_type:
            parsed.exception_type = str(exc_type)

    raw_ts = payload.get("captureTime") or header.get("timestamp")
    parsed.crash_date, parsed.date_unparsed = parse_apple_datetime(
        str(raw_ts) if raw_ts is not None else None
    )

    used_images = payload.get("usedImages") or []
    for img in used_images:
        if not isinstance(img, dict):
            continue
        base = img.get("base")
        load_addr = hex(base) if isinstance(base, int) else str(base or "0x0")
        name = str(img.get("name") or img.get("CFBundleIdentifier") or "unknown")
        arch = str(img.get("arch") or "").strip()
        uuid_raw = str(img.get("uuid") or "")
        path = str(img.get("path") or "")
        if uuid_raw:
            parsed.binary_images.append(
                BinaryImageInfo(
                    load_address=load_addr,
                    end_address=None,
                    name=name,
                    arch=arch,
                    uuid=normalize_uuid(uuid_raw),
                    path=path,
                )
            )

    exc_short = (parsed.exception_type or "Unknown").split("(")[0].strip()
    faulting_idx = payload.get("faultingThread", 0)
    threads = payload.get("threads") or []
    if isinstance(faulting_idx, int) and 0 <= faulting_idx < len(threads):
        frames = threads[faulting_idx].get("frames") or []
        fallback: str | None = None
        for fr in frames:
            if not isinstance(fr, dict):
                continue
            img_idx = fr.get("imageIndex")
            img_name = "unknown"
            if isinstance(img_idx, int) and 0 <= img_idx < len(used_images):
                img_name = str(used_images[img_idx].get("name") or "unknown")
            sym = fr.get("symbol")
            if sym:
                if "symbolLocation" in fr:
                    label = f"{img_name}: {sym} + {fr['symbolLocation']}"
                else:
                    label = f"{img_name}: {sym}"
            else:
                offset = fr.get("imageOffset", 0)
                label = f"{img_name}: +{offset}"
            if fallback is None:
                fallback = label
            if not _is_system_image(img_name, parsed.binary_images, parsed.bundle_id):
                parsed.crash_shape = f"{exc_short} @ {label}"
                break
        else:
            parsed.crash_shape = f"{exc_short} @ {fallback}" if fallback else exc_short
    else:
        parsed.crash_shape = exc_short

    return parsed


def parse_crash_content(text: str, *, format_hint: str | None = None) -> ParsedCrash:
    stripped = text.lstrip()
    if format_hint == "ips" or stripped.startswith("{"):
        try:
            return parse_ips_crash(text)
        except Exception:
            if format_hint == "ips":
                return ParsedCrash(report_format="ips", date_unparsed=True)
    return parse_text_crash(text)
