"""Automated clean-room leak-audit gate over working tree and git history."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.helpers import REPO_ROOT

FORBIDDEN_FILENAMES = frozenset({"apps.json", "pipeline.json"})
FORBIDDEN_EXTENSIONS = frozenset({".p8", ".crash", ".ips", ".xccrashpoint", ".xcarchive"})
FORBIDDEN_DIR_SUFFIXES = (".xccrashpoint", ".dsym", ".xcarchive")

STRUCTURAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem-private-key", re.compile(r"-----BEGIN (?:EC |RSA )?PRIVATE KEY-----")),
    ("hardcoded-macos-home", re.compile(r"/Users/[a-zA-Z0-9._-]+/")),
    ("hardcoded-linux-home", re.compile(r"/home/[a-zA-Z0-9._-]+/")),
    ("non-example-email", re.compile(r"\b[a-zA-Z0-9][a-zA-Z0-9._%+-]*@(?!example\.com\b|localhost\b)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")),
    ("non-example-bundle-id", re.compile(r"\bcom\.(?!example\.)[a-z][a-z0-9_-]*\.[A-Za-z][A-Za-z0-9_.-]*")),
]


def _load_extra_denylist() -> list[tuple[str, re.Pattern[str]]]:
    path_str = os.environ.get("CRASHPULL_AUDIT_DENYLIST_FILE")
    if not path_str:
        return []
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for idx, line in enumerate(Path(path_str).read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        patterns.append((f"denylist-line-{idx}", re.compile(re.escape(stripped), re.IGNORECASE)))
    return patterns


def _check_rel_path_forbidden(rel_path: str) -> str | None:
    p = Path(rel_path)
    if p.name.lower() in FORBIDDEN_FILENAMES:
        return f"forbidden-file: {rel_path}"
    if p.suffix.lower() in FORBIDDEN_EXTENSIONS:
        return f"forbidden-extension: {rel_path}"
    for part in p.parts:
        if part.lower().endswith(FORBIDDEN_DIR_SUFFIXES):
            return f"forbidden-dir: {rel_path}"
    return None


def scan_tree_for_leaks(root: Path, *, extra_patterns: list[tuple[str, re.Pattern[str]]] | None = None) -> list[str]:
    findings: list[str] = []
    extras = extra_patterns or []
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "dist", "build"}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.endswith(".egg-info")]
        for d in list(dirnames):
            if d.lower().endswith(FORBIDDEN_DIR_SUFFIXES):
                findings.append(f"forbidden-dir: {(Path(dirpath) / d).relative_to(root).as_posix()}")
        for fname in filenames:
            if fname == ".git":
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            path_issue = _check_rel_path_forbidden(rel)
            if path_issue:
                findings.append(path_issue)
            try:
                text = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            active_patterns = extras if rel == "tests/test_leak_audit.py" else [*STRUCTURAL_PATTERNS, *extras]
            for label, pat in active_patterns:
                if pat.search(text):
                    findings.append(f"{label}: {rel}")
    return findings


def scan_git_history_for_leaks(repo_root: Path, *, extra_patterns: list[tuple[str, re.Pattern[str]]] | None = None) -> list[str]:
    findings: list[str] = []
    patterns = [*STRUCTURAL_PATTERNS, *(extra_patterns or [])]

    names_proc = subprocess.run(
        ["git", "-C", str(repo_root), "log", "--all", "--name-only", "--pretty=format:"],
        capture_output=True,
        text=True,
        check=False,
    )
    if names_proc.returncode != 0:
        return [f"git-log-failed: {names_proc.stderr.strip()}"]
    seen_paths: set[str] = set()
    for line in names_proc.stdout.splitlines():
        rel = line.strip()
        if not rel or rel in seen_paths:
            continue
        seen_paths.add(rel)
        issue = _check_rel_path_forbidden(rel)
        if issue:
            findings.append(f"git-history-path:{issue}")

    proc = subprocess.run(
        ["git", "-C", str(repo_root), "log", "--all", "--format=%B", "-p", "--", ".", ":!tests/test_leak_audit.py"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return [f"git-log-failed: {proc.stderr.strip()}"]
    for label, pat in patterns:
        if pat.search(proc.stdout):
            findings.append(f"git-history:{label}")

    if extra_patterns:
        meta = subprocess.run(
            ["git", "-C", str(repo_root), "log", "--all", "--format=%an <%ae> %cn <%ce>"],
            capture_output=True,
            text=True,
            check=False,
        )
        for label, pat in extra_patterns:
            if pat.search(meta.stdout):
                findings.append(f"git-author:{label}")
    return findings


class TestCleanRoomLeakAudit(unittest.TestCase):
    """Intent: CRC-13 Part 1 clean-room public boundary, MIT license, docs/schemas, and leak-audit gate."""

    def test_required_public_files_license_schemas_and_agent_workflow(self) -> None:
        license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)

        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("get recent crash reports and investigate fixes", readme_text.lower())

        skill_text = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("get recent crash reports and investigate fixes", skill_text.lower())
        self.assertIn("doctor --json", skill_text)
        self.assertIn("fetch", skill_text)

        limits_text = (REPO_ROOT / "docs" / "LIMITS.md").read_text(encoding="utf-8")
        self.assertIn("unverified_not_exposed_in_organizer_ui", limits_text)
        self.assertIn("betaFeedbackCrashSubmissions", limits_text)

        self.assertTrue((REPO_ROOT / "SECURITY.md").is_file())
        for name in ("config.v1.json", "manifest.v1.json", "result.v1.json"):
            data = json.loads((REPO_ROOT / "schemas" / name).read_text(encoding="utf-8"))
            self.assertEqual(data["type"], "object")

    def test_working_tree_and_git_history_have_zero_leaks(self) -> None:
        extra = _load_extra_denylist()
        tree_findings = scan_tree_for_leaks(REPO_ROOT, extra_patterns=extra)
        self.assertEqual(tree_findings, [], f"Working tree leak findings: {tree_findings}")
        hist_findings = scan_git_history_for_leaks(REPO_ROOT, extra_patterns=extra)
        self.assertEqual(hist_findings, [], f"Git history leak findings: {hist_findings}")

    def test_leak_audit_catches_injected_secret_local_path_and_deleted_git_history_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp)
            (sample / "bad.txt").write_text(
                "-----BEGIN PRIVATE KEY-----\n/Users/alice/secret\n",
                encoding="utf-8",
            )
            findings = scan_tree_for_leaks(sample)
            self.assertTrue(any("pem-private-key" in f for f in findings), findings)
            self.assertTrue(any("hardcoded-macos-home" in f for f in findings), findings)

            git_repo = sample / "hist_repo"
            git_repo.mkdir()
            git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(sample),
                "GIT_AUTHOR_NAME": "Test Author",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test Author",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "-C", str(git_repo), "init", "-q"], env=git_env, check=True)
            (git_repo / "apps.json").write_text('{"apps": []}\n', encoding="utf-8")
            (git_repo / "leaked.p8").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(git_repo), "add", "-A"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(git_repo), "commit", "-q", "-m", "add leak"], env=git_env, check=True)
            (git_repo / "apps.json").unlink()
            (git_repo / "leaked.p8").unlink()
            subprocess.run(["git", "-C", str(git_repo), "add", "-A"], env=git_env, check=True)
            subprocess.run(["git", "-C", str(git_repo), "commit", "-q", "-m", "delete leak"], env=git_env, check=True)

            # Tree is now clean, but git history audit must still catch the deleted forbidden files and PEM key.
            self.assertEqual(scan_tree_for_leaks(git_repo), [])
            hist_findings = scan_git_history_for_leaks(git_repo)
            self.assertTrue(any("forbidden-file: apps.json" in f for f in hist_findings), hist_findings)
            self.assertTrue(any("forbidden-extension: leaked.p8" in f for f in hist_findings), hist_findings)
            self.assertTrue(any("pem-private-key" in f for f in hist_findings), hist_findings)


if __name__ == "__main__":
    unittest.main()
