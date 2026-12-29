"""Agentic contract tests: all 9 exit codes, strict JSON stdout, safety, locking, atomic staging, dry-run."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from crashpull.cli import _cmd_fetch
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.symbolicate import _run_subprocess_bounded
from tests.helpers import SRC_DIR, assert_result_schema, create_organizer_fixture, make_text_crash, run_cli
from tests.test_asc_testflight import _create_crypto_stub


class TestAgenticContract(unittest.TestCase):
    """Intent: CRC-13 Part 1 noninteractive contract, all 9 exit codes, symlink/lock/atomic/dry-run safety."""

    def _write_basic_config(
        self,
        cfg: Path,
        out_dir: Path,
        *,
        sources: list[str] | None = None,
        apps: list[dict[str, Any]] | None = None,
        limits: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "schema_version": 1,
            "output_dir": str(out_dir),
            "sources": sources or ["organizer-cache"],
            "apps": apps
            or [
                {
                    "id": "demo-app",
                    "bundle_id": "com.example.DemoApp",
                    "platform": "iOS",
                    "versions": "all",
                    "timeframe": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
                }
            ],
        }
        if limits is not None:
            payload["limits"] = limits
        cfg.write_text(json.dumps(payload), encoding="utf-8")

    def test_symlink_intermediate_and_parent_traversal_paths_rejected_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            real_dir = home / "real_out"
            real_dir.mkdir()
            link_dir = home / "link_out"
            link_dir.symlink_to(real_dir)
            cfg = home / "crashes.json"
            self._write_basic_config(cfg, real_dir)

            p_link = run_cli(["fetch", "--config", str(cfg), "--out", str(link_dir), "--json"], temp_home=home)
            self.assertEqual(p_link.returncode, 2)
            assert_result_schema(json.loads(p_link.stdout))
            self.assertEqual(json.loads(p_link.stdout)["error_code"], "config_invalid")

            p_escape = run_cli(["fetch", "--config", str(cfg), "--out", f"{home}/../escape", "--json"], temp_home=home)
            self.assertEqual(p_escape.returncode, 2)
            assert_result_schema(json.loads(p_escape.stdout))

            # Intermediate symlink inside out_dir must be rejected during promotion.
            org_root = home / "OrganizerProducts"
            create_organizer_fixture(
                org_root,
                points={"p1": {"logs": {"a.crash": make_text_crash(incident_id="SYM-INTER")}}},
            )
            outside_target = home / "outside"
            outside_target.mkdir()
            nested_out = home / "nested_out"
            nested_out.mkdir()
            (nested_out / "demo-app").symlink_to(outside_target)
            p_inter = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--out", str(nested_out), "--json"],
                temp_home=home,
            )
            self.assertEqual(p_inter.returncode, 2)
            self.assertEqual(json.loads(p_inter.stdout)["error_code"], "config_invalid")
            self.assertEqual(list(outside_target.iterdir()), [])

            # Escaping report path in manifest.json must be rejected by symbolicate.
            tampered_out = home / "tampered_out"
            tampered_out.mkdir()
            (tampered_out / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "generated_at": "2026-12-28T00:00:00Z",
                        "output_dir": str(tampered_out),
                        "sources": ["organizer-cache"],
                        "coverage": {},
                        "symbolication": {"counts": {}, "missing_dsyms": []},
                        "apps": [],
                        "reports": [{"path": "../outside/secret.crash"}],
                    }
                ),
                encoding="utf-8",
            )
            p_tamp = run_cli(
                ["symbolicate", "--out", str(tampered_out), "--dsym", str(home), "--json"],
                temp_home=home,
            )
            self.assertEqual(p_tamp.returncode, 2)
            self.assertEqual(json.loads(p_tamp.stdout)["error_code"], "config_invalid")

    def test_dry_run_writes_zero_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            org_root = home / "OrganizerProducts"
            out_dir = home / "never-created-out"
            cfg = home / "crashes.json"
            create_organizer_fixture(
                org_root,
                points={"p1": {"logs": {"a.crash": make_text_crash(incident_id="DRY-1")}}},
            )
            self._write_basic_config(cfg, out_dir)

            proc = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--dry-run", "--json"],
                temp_home=home,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads(proc.stdout)
            assert_result_schema(res)
            self.assertTrue(res["details"]["dry_run"])
            self.assertEqual(res["details"]["report_count"], 1)
            self.assertIsNone(res["manifest_path"])
            self.assertFalse(out_dir.exists())

    def test_live_lockfile_returns_exit_5_and_stale_lockfile_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            org_root = home / "OrganizerProducts"
            out_dir = home / "out"
            out_dir.mkdir()
            cfg = home / "crashes.json"
            create_organizer_fixture(
                org_root,
                points={"p1": {"logs": {"a.crash": make_text_crash(incident_id="LOCK-1")}}},
            )
            self._write_basic_config(cfg, out_dir)

            (out_dir / ".crashpull.lock").write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
            p_locked = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(p_locked.returncode, 5)
            res_locked = json.loads(p_locked.stdout)
            assert_result_schema(res_locked)
            self.assertEqual(res_locked["error_code"], "deferred_environment")
            self.assertTrue(res_locked["retryable"])

            (out_dir / ".crashpull.lock").write_text(json.dumps({"pid": 999999}), encoding="utf-8")
            p_ok = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertFalse((out_dir / ".crashpull.lock").exists())

    def test_atomic_staging_preserves_previous_manifest_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            org_root = home / "OrganizerProducts"
            out_dir = home / "out"
            out_dir.mkdir()
            cfg = home / "crashes.json"
            create_organizer_fixture(
                org_root,
                points={"p1": {"logs": {"a.crash": make_text_crash(incident_id="STAGE-1")}}},
            )
            self._write_basic_config(cfg, out_dir)

            prev_manifest = out_dir / "manifest.json"
            prev_content = json.dumps({"schema_version": 1, "sentinel": "keep-previous-good"})
            prev_manifest.write_text(prev_content, encoding="utf-8")

            args = argparse.Namespace(
                config=str(cfg),
                out=str(out_dir),
                app=[],
                versions=[],
                builds=[],
                since=None,
                until=None,
                sources=[],
                dsyms=[],
                asc_key_file=None,
                organizer_root=str(org_root),
                require_symbolicated=False,
                dry_run=False,
                json=True,
            )

            def _explode(_staging_dir: Path) -> None:
                raise RuntimeError("simulated mid-run crash before promotion")

            with self.assertRaises(RuntimeError):
                _cmd_fetch(args, on_before_promote=_explode)

            self.assertEqual(prev_manifest.read_text(encoding="utf-8"), prev_content)
            self.assertEqual(list(out_dir.glob(".staging-*")), [])

    def test_exit_codes_4_6_10_partial_and_format_equals_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            org_root = home / "OrganizerProducts"
            cfg = home / "crashes.json"

            self._write_basic_config(cfg, home / "out6")
            p6 = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(p6.returncode, 6)
            r6 = json.loads(p6.stdout)
            assert_result_schema(r6)
            self.assertEqual(r6["error_code"], "source_unavailable")

            unreadable = org_root / "com.example.DemoApp" / "Crashes"
            unreadable.mkdir(parents=True, exist_ok=True)
            os.chmod(unreadable, 0o000)
            try:
                p4 = run_cli(
                    ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                    temp_home=home,
                )
                self.assertEqual(p4.returncode, 4)
                r4 = json.loads(p4.stdout)
                assert_result_schema(r4)
                self.assertEqual(r4["error_code"], "permission_denied")
            finally:
                os.chmod(unreadable, 0o755)

            create_organizer_fixture(
                org_root,
                bundle_id="com.example.GoodApp",
                points={"p1": {"logs": {"ok.crash": make_text_crash(incident_id="PART-1", bundle_id="com.example.GoodApp")}}},
            )
            cfg_partial = home / "crashes_partial.json"
            out_partial = home / "out_partial"
            self._write_basic_config(
                cfg_partial,
                out_partial,
                apps=[
                    {
                        "id": "good-app",
                        "bundle_id": "com.example.GoodApp",
                        "platform": "iOS",
                        "versions": "all",
                        "timeframe": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
                    },
                    {
                        "id": "missing-app",
                        "bundle_id": "com.example.MissingApp",
                        "platform": "iOS",
                        "versions": "all",
                        "timeframe": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
                    },
                ],
            )
            p10 = run_cli(
                ["fetch", "--config", str(cfg_partial), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(p10.returncode, 10)
            r10 = json.loads(p10.stdout)
            assert_result_schema(r10)
            self.assertEqual(r10["status"], "partial")
            self.assertEqual(r10["error_code"], "partial")
            apps_by_id = {a["id"]: a for a in r10["apps"]}
            self.assertEqual(apps_by_id["good-app"]["status"], "ok")
            self.assertEqual(apps_by_id["missing-app"]["status"], "error")
            self.assertTrue((out_partial / "manifest.json").is_file())
            self.assertIn("[crashpull error]", p10.stderr)

            p_fmt = run_cli(["list", "--out", str(home / "no-manifest"), "--format=json"], temp_home=home)
            self.assertEqual(p_fmt.returncode, 2)
            assert_result_schema(json.loads(p_fmt.stdout))

    def test_real_timeout_exit_8_and_subprocess_termination(self) -> None:
        # 1. Verify _run_subprocess_bounded kills a timed-out child process and raises ExitCode.TIMEOUT.
        t0 = time.monotonic()
        with self.assertRaises(CrashpullError) as ctx:
            _run_subprocess_bounded([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=0.5)
        elapsed = time.monotonic() - t0
        self.assertEqual(ctx.exception.exit_code, ExitCode.TIMEOUT)
        self.assertLess(elapsed, 5.0)

        # 2. Verify CLI subprocess exits 8 with schema-valid JSON stdout on a slow ASC server.
        release_server = threading.Event()

        class _SlowHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                release_server.wait(timeout=4.0)
                try:
                    self.send_response(200)
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, format: str, *args: Any) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                stub_dir = home / "stub_site"
                _create_crypto_stub(stub_dir)
                key_file = home / "key.p8"
                key_file.write_text("SYNTHETIC\n", encoding="utf-8")
                os.chmod(key_file, 0o600)
                cfg = home / "crashes.json"
                self._write_basic_config(
                    cfg,
                    home / "out",
                    sources=["asc-testflight"],
                    apps=[
                        {
                            "id": "demo-app",
                            "bundle_id": "com.example.DemoApp",
                            "platform": "iOS",
                            "asc_app_id": "123456789",
                            "versions": "all",
                        }
                    ],
                    limits={"timeout_seconds": 1},
                )
                p8 = run_cli(
                    ["fetch", "--config", str(cfg), "--json"],
                    temp_home=home,
                    env_extra={
                        "PYTHONPATH": f"{SRC_DIR}:{stub_dir}",
                        "CRASHPULL_ASC_BASE_URL": f"http://127.0.0.1:{port}",
                        "ASC_KEY_ID": "KEY1234567",
                        "ASC_ISSUER_ID": "11111111-2222-3333-4444-555555555555",
                        "ASC_PRIVATE_KEY_PATH": str(key_file),
                    },
                )
                self.assertEqual(p8.returncode, 8, p8.stderr)
                r8 = json.loads(p8.stdout)
                assert_result_schema(r8)
                self.assertEqual(r8["error_code"], "timeout")
                self.assertTrue(r8["retryable"])
        finally:
            release_server.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
