"""Safe output-dir validation, lockfile management, atomic staging, manifest and summary writing."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from crashpull import SCHEMA_VERSION
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.models import FetchedReport

_SAFE_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_MACOS_SYSTEM_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})


def sanitize_segment(value: str, fallback: str = "unknown") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value.strip()).strip("._-")
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned[:120]


def validate_output_dir(raw_path: str | Path) -> Path:
    """Reject symlinked or path-escaping output directories before any write."""
    raw_str = str(raw_path)
    if not raw_str.strip():
        raise CrashpullError(ExitCode.CONFIG_INVALID, "Output directory must be non-empty.")

    if ".." in Path(raw_str).parts:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Refusing path-escaping output directory containing '..': {raw_str}",
            next_action="Provide a clean directory path without '..' segments.",
        )

    path = Path(raw_str).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path

    # Walk from leaf up to root; reject any symlink component except macOS /var, /tmp, /etc aliases.
    cur = path
    checked: set[str] = set()
    while True:
        cur_str = str(cur)
        if cur_str in checked:
            break
        checked.add(cur_str)
        if cur_str not in _MACOS_SYSTEM_SYMLINKS and cur.is_symlink():
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"Refusing symlinked output path component: {cur}",
                next_action="Use a real, non-symlinked directory for --out.",
            )
        if cur.parent == cur:
            break
        cur = cur.parent

    if path.exists() and not path.is_dir():
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Output path exists and is not a directory: {path}",
            next_action="Choose a directory path for --out.",
        )

    return path


def confine_relative_path(root: Path, rel_path: str | Path) -> Path:
    """Verify a relative path has no traversal or symlinked components and stays inside root."""
    rel = Path(rel_path)
    if not str(rel_path).strip() or rel.is_absolute() or ".." in rel.parts:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Refusing escaping or absolute relative path inside output directory: {rel_path}",
        )
    cur = root
    for part in rel.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise CrashpullError(
                ExitCode.CONFIG_INVALID,
                f"Refusing symlinked path inside output directory: {cur}",
            )
    resolved_root = root.resolve()
    resolved_target = cur.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise CrashpullError(
            ExitCode.CONFIG_INVALID,
            f"Refusing path escaping output directory: {rel_path}",
        ) from exc
    return cur


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class OutputDirLock:
    """Per-output-dir PID lockfile with stale-PID recovery."""

    def __init__(self, out_dir: Path) -> None:
        self.out_dir = out_dir
        self.lock_path = out_dir / ".crashpull.lock"
        self._acquired = False

    def __enter__(self) -> OutputDirLock:
        try:
            self.out_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError as exc:
            raise CrashpullError(
                ExitCode.PERMISSION_DENIED,
                f"Cannot create output directory {self.out_dir}: {exc}",
                next_action="Check directory permissions for --out.",
            ) from exc

        for _attempt in range(2):
            tmp_lock = self.out_dir / f".crashpull.lock.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
            try:
                fd = os.open(str(tmp_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                payload = json.dumps(
                    {
                        "pid": os.getpid(),
                        "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    }
                )
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload + "\n")
                # Hard-link atomically so readers never observe an empty or half-written lockfile.
                os.link(str(tmp_lock), str(self.lock_path))
                self._acquired = True
                return self
            except FileExistsError:
                if self.lock_path.is_symlink():
                    raise CrashpullError(
                        ExitCode.CONFIG_INVALID,
                        f"Refusing symlinked lockfile: {self.lock_path}",
                    )
                pid = -1
                parse_failed = False
                try:
                    raw = json.loads(self.lock_path.read_text(encoding="utf-8"))
                    pid = int(raw.get("pid", -1))
                except Exception:
                    parse_failed = True
                if parse_failed:
                    try:
                        age_s = time.time() - self.lock_path.stat().st_mtime
                    except OSError:
                        age_s = 0.0
                    if age_s < 5.0:
                        raise CrashpullError(
                            ExitCode.DEFERRED_ENVIRONMENT,
                            f"Output directory lockfile is being initialized: {self.lock_path}",
                            retryable=True,
                            next_action="Wait briefly and retry.",
                        )
                if _pid_is_alive(pid):
                    raise CrashpullError(
                        ExitCode.DEFERRED_ENVIRONMENT,
                        f"Output directory is locked by active process PID {pid}: {self.lock_path}",
                        retryable=True,
                        next_action="Wait for the concurrent crashpull run to finish and retry.",
                    )
                try:
                    self.lock_path.unlink(missing_ok=True)
                except PermissionError as exc:
                    raise CrashpullError(
                        ExitCode.PERMISSION_DENIED,
                        f"Cannot remove stale lockfile {self.lock_path}: {exc}",
                    ) from exc
            except PermissionError as exc:
                raise CrashpullError(
                    ExitCode.PERMISSION_DENIED,
                    f"Cannot write lockfile in {self.out_dir}: {exc}",
                    next_action="Check write permissions on --out.",
                ) from exc
            finally:
                try:
                    tmp_lock.unlink(missing_ok=True)
                except OSError:
                    pass

        raise CrashpullError(
            ExitCode.DEFERRED_ENVIRONMENT,
            f"Could not acquire lockfile in {self.out_dir}.",
            retryable=True,
        )

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._acquired:
            try:
                self.lock_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._acquired = False


def render_summary_markdown(manifest: dict[str, Any]) -> str:
    lines: list[str] = [
        "# Crash Report Summary",
        "",
        f"- Generated: `{manifest['generated_at']}`",
        f"- Sources: `{', '.join(manifest['sources'])}`",
        f"- Total reports: **{len(manifest['reports'])}**",
        "",
    ]

    cov = manifest.get("coverage") or {}
    lines.append("## Coverage & Limits")
    lines.append("")
    lines.append(f"- Channels covered: `{', '.join(cov.get('channels_covered') or []) or 'none'}`")
    lines.append(f"- Unparsed dates: `{cov.get('unparsed_date_count', 0)}`")
    for src, fresh in (cov.get("freshness_per_source") or {}).items():
        lines.append(f"- Freshness (`{src}`): `{fresh}`")
    for src, tv in (cov.get("team_verification") or {}).items():
        lines.append(f"- Team verification (`{src}`): `{tv}`")
    exclusions = cov.get("known_exclusions") or []
    if exclusions:
        lines.append("- Known exclusions:")
        for ex in exclusions:
            lines.append(f"  - {ex}")
    lines.append("")

    groups = group_reports_by_shape(manifest.get("reports") or [])
    lines.append("## Top Crash Shapes")
    lines.append("")
    if not groups:
        lines.append("No matching crash reports.")
    else:
        for grp in groups:
            lines.append(
                f"### {grp['crash_shape']} ({grp['count']} report{'s' if grp['count'] != 1 else ''})"
            )
            lines.append("")
            lines.append(f"- Apps: `{', '.join(grp['apps'])}`")
            lines.append(f"- Latest: `{grp['latest_date'] or 'unknown'}`")
            lines.append(f"- Symbolication: `{', '.join(grp['symbolication_statuses'])}`")
            for p in grp["paths"][:5]:
                lines.append(f"- `{p}`")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def group_reports_by_shape(
    reports: list[dict[str, Any]], *, app_filter: str | None = None
) -> list[dict[str, Any]]:
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rep in reports:
        if app_filter and rep.get("app_id") != app_filter:
            continue
        shape = str(rep.get("crash_shape") or "Unknown")
        buckets[shape].append(rep)

    groups: list[dict[str, Any]] = []
    for shape, items in buckets.items():
        dates = [str(r["crash_date"]) for r in items if r.get("crash_date")]
        latest = max(dates) if dates else None
        groups.append(
            {
                "crash_shape": shape,
                "count": len(items),
                "latest_date": latest,
                "apps": sorted({str(r.get("app_id") or "") for r in items}),
                "versions": sorted({str(r.get("version") or "") for r in items}),
                "symbolication_statuses": sorted(
                    {str(r.get("symbolication_status") or "") for r in items}
                ),
                "paths": [str(r.get("path") or "") for r in items],
            }
        )

    groups.sort(key=lambda g: (g["count"], g["latest_date"] or ""), reverse=True)
    return groups


def summarize_symbolication(reports: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {
        "apple_symbolicated": 0,
        "locally_symbolicated": 0,
        "partial": 0,
        "unsymbolicated_missing_dsym": 0,
        "unsymbolicated_unsupported_host": 0,
    }
    missing_seen: set[tuple[str, str, str]] = set()
    missing_list: list[dict[str, str]] = []
    for rep in reports:
        st = rep.get("symbolication_status", "unsymbolicated_missing_dsym")
        counts[st] = counts.get(st, 0) + 1
        for m in rep.get("missing_dsyms") or []:
            key = (str(m["image"]), str(m["uuid"]), str(m["arch"]))
            if key not in missing_seen:
                missing_seen.add(key)
                missing_list.append({"image": key[0], "uuid": key[1], "arch": key[2]})
    return {"counts": counts, "missing_dsyms": missing_list}


def stage_and_promote(
    out_dir: Path,
    reports: list[FetchedReport],
    *,
    sources: list[str],
    apps_summary: list[dict[str, Any]],
    coverage: dict[str, Any],
    on_before_promote: Callable[[Path], None] | None = None,
) -> tuple[dict[str, Any], Path]:
    """Write all artifacts into .staging-<run-id> and atomically promote into out_dir."""
    run_id = uuid.uuid4().hex[:10]
    staging_dir = out_dir / f".staging-{run_id}"
    try:
        staging_dir.mkdir(parents=True, exist_ok=False)
        manifest_reports: list[dict[str, Any]] = []
        staged_files: list[tuple[Path, Path]] = []

        for rep in reports:
            content = rep.symbolication.content if rep.symbolication else rep.raw_content
            sha8 = hashlib.sha256(content.encode("utf-8")).hexdigest()[:8]
            app_seg = sanitize_segment(rep.app_id)
            bundle_seg = sanitize_segment(rep.bundle_id)
            ver_seg = f"{sanitize_segment(rep.version)}_build-{sanitize_segment(rep.build)}"
            ext = "ips" if rep.report_format == "ips" else "crash"
            stem = f"{sanitize_segment(rep.source)}__{sanitize_segment(rep.incident_id)}__{sha8}"

            rel_dir = Path(app_seg) / bundle_seg / ver_seg
            rel_report = rel_dir / f"{stem}.{ext}"
            rel_meta = rel_dir / f"{stem}.meta.json"

            stage_report = staging_dir / rel_report
            stage_meta = staging_dir / rel_meta
            stage_report.parent.mkdir(parents=True, exist_ok=True)
            stage_report.write_text(content, encoding="utf-8")

            sym = rep.symbolication
            sym_status = sym.status if sym else "unsymbolicated_missing_dsym"
            sys_sym = sym.system_frames_symbolicated if sym else False
            missing_dicts = [m.to_dict() for m in (sym.missing_dsyms if sym else [])]
            crash_date_iso = rep.crash_date.isoformat().replace("+00:00", "Z") if rep.crash_date else None

            entry = {
                "app_id": rep.app_id,
                "bundle_id": rep.bundle_id,
                "platform": rep.platform,
                "source": rep.source,
                "channel": rep.channel,
                "incident_id": rep.incident_id,
                "version": rep.version,
                "build": rep.build,
                "crash_date": crash_date_iso,
                "date_unparsed": rep.date_unparsed,
                "os_version": rep.os_version,
                "exception_type": rep.exception_type,
                "format": ext,
                "path": rel_report.as_posix(),
                "meta_path": rel_meta.as_posix(),
                "symbolication_status": sym_status,
                "system_frames_symbolicated": sys_sym,
                "missing_dsyms": missing_dicts,
                "crash_shape": rep.crash_shape,
                "source_metadata": rep.source_metadata,
            }
            stage_meta.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
            manifest_reports.append(entry)
            staged_files.append((stage_report, rel_report))
            staged_files.append((stage_meta, rel_meta))

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "output_dir": str(out_dir),
            "sources": sources,
            "coverage": coverage,
            "symbolication": summarize_symbolication(manifest_reports),
            "apps": apps_summary,
            "reports": manifest_reports,
        }

        stage_manifest = staging_dir / "manifest.json"
        stage_summary = staging_dir / "SUMMARY.md"
        stage_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        stage_summary.write_text(render_summary_markdown(manifest), encoding="utf-8")

        if on_before_promote is not None:
            on_before_promote(staging_dir)

        # Promote report files first, then atomically replace SUMMARY.md and manifest.json last.
        for src_path, rel_dst in staged_files:
            dst_path = confine_relative_path(out_dir, rel_dst)
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            os.replace(src_path, dst_path)

        final_summary = confine_relative_path(out_dir, "SUMMARY.md")
        final_manifest = confine_relative_path(out_dir, "manifest.json")
        os.replace(stage_summary, final_summary)
        os.replace(stage_manifest, final_manifest)
        return manifest, final_manifest
    except PermissionError as exc:
        raise CrashpullError(
            ExitCode.PERMISSION_DENIED,
            f"Permission denied writing output directory {out_dir}: {exc}",
            next_action="Check write permissions on --out and retry.",
        ) from exc
    except OSError as exc:
        raise CrashpullError(
            ExitCode.SOURCE_UNAVAILABLE,
            f"Filesystem error staging or promoting output in {out_dir}: {exc}",
            next_action="Verify disk space and directory accessibility, then retry.",
        ) from exc
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)
