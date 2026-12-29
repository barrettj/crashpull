"""Tests for init, doctor, organizer-cache fetch, strict config, parser, and list."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from crashpull.parser import parse_crash_content, parse_version_line
from tests.helpers import (
    assert_manifest_schema,
    assert_result_schema,
    create_organizer_fixture,
    make_ips_crash,
    make_text_crash,
    run_cli,
)


class TestOrganizerAndCli(unittest.TestCase):
    """Intent: CRC-13 Part 1 init/doctor/fetch/list, strict config, parser, and organizer-cache provenance."""

    def test_parse_version_line_build_first_and_marketing_first(self) -> None:
        self.assertEqual(parse_version_line("142 (2.4.1)"), ("2.4.1", "142"))
        self.assertEqual(parse_version_line("2.4.1 (142)"), ("2.4.1", "142"))
        self.assertEqual(parse_version_line("3.0"), ("3.0", None))

    def test_parser_handles_thread_name_header_and_null_ips_fields(self) -> None:
        crash_with_thread_name = (
            "Incident Identifier: INC-TNAME\n"
            "Identifier:          com.example.DemoApp\n"
            "Version:             142 (2.4.1)\n"
            "Date/Time:           2026-12-27 14:22:10.1234 -0600\n"
            "Exception Type:      EXC_BAD_ACCESS (SIGSEGV)\n"
            "Triggered by Thread: 0\n\n"
            "Thread 0 name:  Dispatch queue: com.example.main-thread\n"
            "Thread 0 Crashed:\n"
            "0   DemoApp                       0x0000000100003f40 DemoViewController.tapButton() + 44\n"
            "1   UIKitCore                     0x0000000190001200 -[UIApplication sendAction:to:from:forEvent:] + 96\n\n"
            "Binary Images:\n"
            "0x100000000 - 0x100010000 DemoApp arm64 <11111111-2222-3333-4444-555555555555> /var/containers/Bundle/Application/DEMO/DemoApp.app/DemoApp\n"
        )
        parsed = parse_crash_content(crash_with_thread_name, format_hint="crash")
        self.assertIn("DemoViewController.tapButton()", parsed.crash_shape)

        null_ips = (
            json.dumps({"app_name": "DemoApp", "incident_id": "IPS-NULL", "timestamp": "2026-12-28 09:00:00 +0000"})
            + "\n"
            + json.dumps(
                {
                    "bundleInfo": None,
                    "osVersion": None,
                    "exception": {"type": "EXC_CRASH"},
                    "faultingThread": 0,
                    "threads": [{"frames": [{"imageIndex": 0, "imageOffset": 128, "symbol": "Demo.run()"}]}],
                    "usedImages": [{"base": 4096, "name": "DemoApp", "uuid": "11111111-2222-3333-4444-555555555555"}],
                }
            )
        )
        parsed_ips = parse_crash_content(null_ips, format_hint="ips")
        self.assertEqual(parsed_ips.incident_id, "IPS-NULL")
        self.assertEqual(parsed_ips.crash_shape, "EXC_CRASH @ DemoApp: Demo.run()")

    def test_init_creates_template_and_refuses_overwrite_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = home / "crashes.json"

            p1 = run_cli(["init", "--config", str(cfg), "--json"], temp_home=home)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            res1 = json.loads(p1.stdout)
            assert_result_schema(res1)
            self.assertEqual(res1["status"], "ok")
            self.assertTrue(cfg.is_file())
            data = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], 1)
            self.assertFalse(data["privacy"]["include_tester_pii"])

            p2 = run_cli(["init", "--config", str(cfg), "--json"], temp_home=home)
            self.assertEqual(p2.returncode, 2)
            res2 = json.loads(p2.stdout)
            assert_result_schema(res2)
            self.assertEqual(res2["error_code"], "config_invalid")

            p3 = run_cli(["init", "--config", str(cfg), "--force", "--json"], temp_home=home)
            self.assertEqual(p3.returncode, 0, p3.stderr)

    def test_config_strict_validation_secrets_unknown_keys_booleans_and_defaults_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)

            cfg_secret = home / "secret.json"
            cfg_secret.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "sources": ["organizer-cache"],
                        "api_key": "should-never-be-in-config",
                        "apps": [{"id": "demo", "bundle_id": "com.example.Demo", "platform": "iOS"}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(run_cli(["doctor", "--config", str(cfg_secret), "--json"], temp_home=home).returncode, 2)

            cfg_unknown = home / "unknown.json"
            cfg_unknown.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "sources": ["organizer-cache"],
                        "unexpected_key": 123,
                        "apps": [{"id": "demo", "bundle_id": "com.example.Demo", "platform": "iOS"}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(run_cli(["doctor", "--config", str(cfg_unknown), "--json"], temp_home=home).returncode, 2)

            cfg_bool_int = home / "bool_int.json"
            cfg_bool_int.write_text(
                json.dumps(
                    {
                        "schema_version": True,
                        "sources": ["organizer-cache"],
                        "apps": [{"id": "demo", "bundle_id": "com.example.Demo", "platform": "iOS"}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(run_cli(["doctor", "--config", str(cfg_bool_int), "--json"], temp_home=home).returncode, 2)

            cfg_dot_id = home / "dot_id.json"
            cfg_dot_id.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "sources": ["organizer-cache"],
                        "apps": [{"id": "demo", "bundle_id": "..", "platform": "iOS"}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(run_cli(["doctor", "--config", str(cfg_dot_id), "--json"], temp_home=home).returncode, 2)

            cfg_inherit = home / "inherit_list.json"
            cfg_inherit.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "output_dir": str(home / "out"),
                        "sources": ["organizer-cache"],
                        "defaults": {"versions": ["2.4.*"]},
                        "apps": [{"id": "demo", "bundle_id": "com.example.Demo", "platform": "iOS"}],
                    }
                ),
                encoding="utf-8",
            )
            proc_ok = run_cli(["doctor", "--config", str(cfg_inherit), "--json"], temp_home=home)
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

    def test_doctor_fetch_and_list_organizer_cache_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            org_root = home / "OrganizerProducts"
            out_dir = home / "out-crashes"
            cfg = home / "crashes.json"

            create_organizer_fixture(
                org_root,
                bundle_id="com.example.DemoApp",
                refresh_date="2026-12-28T18:30:00Z",
                points={
                    "point-appstore": {
                        "distribution": {"distribution": "AppStore"},
                        "logs": {
                            "recent_build_first.crash": make_text_crash(
                                incident_id="INC-RECENT-1",
                                version_line="142 (2.4.1)",
                                date_line="2026-12-27 14:22:10.1234 -0600",
                            ),
                            "old_outside_window.crash": make_text_crash(
                                incident_id="INC-OLD-2",
                                version_line="142 (2.4.1)",
                                date_line="2025-01-10 10:00:00 -0600",
                            ),
                            "unparsed_date.crash": make_text_crash(
                                incident_id="INC-NODATE-3",
                                version_line="142 (2.4.1)",
                                date_line="not-a-valid-date",
                            ),
                            "other_version_unparsed.crash": make_text_crash(
                                incident_id="INC-OTHERVER-9",
                                version_line="99 (1.0.0)",
                                date_line="not-a-valid-date",
                            ),
                        },
                    },
                    "point-testflight": {
                        "distribution": {"distribution": "TestFlight", "isBeta": True},
                        "logs": {
                            "beta_crash.ips": make_ips_crash(
                                incident_id="IPS-BETA-4",
                                version="2.4.1",
                                build="142",
                                timestamp="2026-12-28 09:15:00.0000 +0000",
                            )
                        },
                    },
                },
            )

            cfg.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "output_dir": str(out_dir),
                        "sources": ["organizer-cache"],
                        "apps": [
                            {
                                "id": "demo-app",
                                "bundle_id": "com.example.DemoApp",
                                "platform": "iOS",
                                "versions": ["2.4.*"],
                                "builds": ["142"],
                                "timeframe": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            doc = run_cli(
                ["doctor", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(doc.returncode, 0, doc.stderr)
            doc_json = json.loads(doc.stdout)
            assert_result_schema(doc_json)
            self.assertEqual(doc_json["apps"][0]["organizer_cache"]["refresh_date"], "2026-12-28T18:30:00Z")
            self.assertEqual(
                doc_json["apps"][0]["organizer_cache"]["team_verification"],
                "unverified_not_exposed_in_organizer_ui",
            )

            fetched = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(fetched.returncode, 0, fetched.stderr)
            fetch_json = json.loads(fetched.stdout)
            assert_result_schema(fetch_json)
            self.assertEqual(fetch_json["status"], "ok")

            manifest_path = Path(fetch_json["manifest_path"])
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            assert_manifest_schema(manifest)

            ids = {r["incident_id"] for r in manifest["reports"]}
            self.assertEqual(ids, {"INC-RECENT-1", "INC-NODATE-3", "IPS-BETA-4"})
            # Only the matching-version unparsed date counts (filtered-out 1.0.0 is excluded).
            self.assertEqual(manifest["coverage"]["unparsed_date_count"], 1)
            self.assertEqual(
                manifest["coverage"]["team_verification"]["organizer-cache"],
                "unverified_not_exposed_in_organizer_ui",
            )
            self.assertEqual(
                manifest["coverage"]["freshness_per_source"]["organizer-cache"],
                "2026-12-28T18:30:00Z",
            )

            self.assertTrue((out_dir / "SUMMARY.md").is_file())
            for rep in manifest["reports"]:
                self.assertTrue((out_dir / rep["path"]).is_file())
                self.assertTrue((out_dir / rep["meta_path"]).is_file())
                self.assertIn("demo-app/com.example.DemoApp/2.4.1_build-142/", rep["path"])

            listed = run_cli(["list", "--out", str(out_dir), "--json"], temp_home=home)
            self.assertEqual(listed.returncode, 0, listed.stderr)
            list_json = json.loads(listed.stdout)
            assert_result_schema(list_json)
            self.assertEqual(len(list_json["details"]["groups"]), 2)

            listed_md = run_cli(["list", "--out", str(out_dir), "--format", "markdown"], temp_home=home)
            self.assertEqual(listed_md.returncode, 0)
            self.assertIn("# Crash Shapes", listed_md.stdout)

            empty_out = home / "empty-out"
            empty_run = run_cli(
                [
                    "fetch",
                    "--config",
                    str(cfg),
                    "--organizer-root",
                    str(org_root),
                    "--out",
                    str(empty_out),
                    "--version",
                    "9.9.9",
                    "--json",
                ],
                temp_home=home,
            )
            self.assertEqual(empty_run.returncode, 0, empty_run.stderr)
            empty_json = json.loads(empty_run.stdout)
            assert_result_schema(empty_json)
            self.assertEqual(empty_json["status"], "ok_empty")
            self.assertEqual(empty_json["error_code"], "ok_empty")

            inv_run = run_cli(
                [
                    "fetch",
                    "--config",
                    str(cfg),
                    "--organizer-root",
                    str(org_root),
                    "--until",
                    "2026-11-01T00:00:00Z",
                    "--json",
                ],
                temp_home=home,
            )
            self.assertEqual(inv_run.returncode, 2)


if __name__ == "__main__":
    unittest.main()
