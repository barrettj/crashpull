"""Regression checks for nested Organizer cache views."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

from crashpull.models import AppConfig, CrashpullConfig
from crashpull.sources import organizer_cache
from tests.helpers import run_cli


def _fetch_incidents(products: Path, bundle_id: str) -> set[str]:
    app = AppConfig(id="demo", bundle_id=bundle_id, platform="iOS", versions="all")
    config = CrashpullConfig(schema_version=1, output_dir="", sources=("organizer-cache",), apps=(app,))
    result = organizer_cache.OrganizerCacheAdapter(products).fetch(app, config, since=None, until=None)
    return {report.incident_id for report in result.reports}


def _write_crash(path: Path, incident: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"Incident Identifier: {incident}\n", encoding="utf-8")


class TestOrganizerFilters(unittest.TestCase):
    def test_fetch_exports_one_incident_from_multiple_filter_views(self) -> None:
        """Intent: Organizer cache reading counts one crash across filter views."""
        # Header excerpt: https://developer.apple.com/documentation/xcode/examining-the-fields-in-a-crash-report
        crash = (
            "Incident Identifier: 6156848E-344E-4D9E-84E0-87AFD0D0AE7B\n"
            "Identifier:          com.example.apple-samplecode.TouchCanvas\n"
            "Version:             1 (3.0)\n"
            "Date/Time:           2020-03-27 18:06:51.4969 -0700\n"
        )
        bundle_id = "com.example.apple-samplecode.TouchCanvas"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            products = home / "Products"
            filters = products / bundle_id / "Crashes/Points/TouchCanvas.xccrashpoint/Filters"
            raw = filters / "All/Logs/TouchCanvas.crash"
            local = filters / "Versions/3.0/LocallySymbolicated/TouchCanvas-1.crash"
            raw.parent.mkdir(parents=True)
            local.parent.mkdir(parents=True)
            raw.write_text(crash, encoding="utf-8")
            local.write_text(crash + "OS Version:          iPhone OS 13.3.1 (17D50)\n", encoding="utf-8")

            config = home / "crashes.json"
            config.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "sources": ["organizer-cache"],
                        "apps": [
                            {
                                "id": "touch-canvas",
                                "bundle_id": bundle_id,
                                "platform": "iOS",
                                "versions": ["3.0"],
                                "builds": ["1"],
                                "timeframe": {"since": "2020-03-27T00:00:00Z", "until": "2020-03-29T00:00:00Z"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            proc = run_cli(
                [
                    "fetch",
                    "--config", str(config),
                    "--organizer-root", str(products),
                    "--out", str(home / "reports"),
                    "--json",
                ],
                temp_home=home,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            result = json.loads(proc.stdout)
            self.assertEqual(result["details"]["report_count"], 1)
            manifest = json.loads(Path(result["manifest_path"]).read_text(encoding="utf-8"))
            self.assertEqual(
                [(r["incident_id"], r["source_metadata"]["origin_file"]) for r in manifest["reports"]],
                [("6156848E-344E-4D9E-84E0-87AFD0D0AE7B", "TouchCanvas-1.crash")],
            )

    def test_fetch_uses_metadata_from_the_report_view(self) -> None:
        bundle_id = "com.example.DemoApp"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            products = home / "Products"
            points = products / bundle_id / "Crashes/Points"
            mixed = points / "Mixed.xccrashpoint"
            beta = mixed / "Filters/FirstView"
            store = mixed / "Filters/SecondView"
            legacy = points / "Legacy.xccrashpoint/DistributionInfos/ThirdView"
            for view, filename, log_dir, incident in (
                (beta, "beta.crash", "Logs/LocallySymbolicated", "BETA"),
                (store, "store.crash", "Logs", "STORE"),
                (legacy, "legacy.crash", "Logs", "LEGACY"),
            ):
                (view / log_dir).mkdir(parents=True)
                (view / log_dir / filename).write_text(f"Incident Identifier: {incident}\n", encoding="utf-8")

            for path, metadata in (
                (mixed / "PointInfo.json", {"distribution": "AppStore", "version": "3.0", "build": "90"}),
                (beta / "PointInfo.json", {"build": "40"}),
                (beta / "DistributionInfo.json", {"distribution": "TestFlight", "version": "4.0"}),
                (store / "DistributionInfo.json", {"channel": "AppStore", "build": "31"}),
                (legacy / "DistributionInfo.json", {"isBeta": True, "version": "5.0", "build": "50"}),
            ):
                path.write_text(json.dumps(metadata), encoding="utf-8")

            config = home / "crashes.json"
            for selector, expected in (
                (
                    {"versions": "all"},
                    {
                        ("BETA", "testflight", "4.0", "40"),
                        ("STORE", "appstore", "3.0", "31"),
                        ("LEGACY", "testflight", "5.0", "50"),
                    },
                ),
                (
                    {"channels": ["testflight"], "versions": ["4.0"], "builds": ["40"]},
                    {("BETA", "testflight", "4.0", "40")},
                ),
            ):
                with self.subTest(selector=selector):
                    config.write_text(
                        json.dumps({
                            "schema_version": 1,
                            "sources": ["organizer-cache"],
                            "apps": [{"id": "demo", "bundle_id": bundle_id, "platform": "iOS", **selector}],
                        }),
                        encoding="utf-8",
                    )
                    proc = run_cli(
                        ["fetch", "--config", str(config), "--organizer-root", str(products),
                         "--out", str(home / "reports"), "--json"],
                        temp_home=home,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    result = json.loads(proc.stdout)
                    manifest = json.loads(Path(result["manifest_path"]).read_text(encoding="utf-8"))
                    self.assertCountEqual(
                        [(r["incident_id"], r["channel"], r["version"], r["build"]) for r in manifest["reports"]],
                        expected,
                    )

    def test_fetch_does_not_follow_links_at_the_point_root(self) -> None:
        bundle_id = "com.example.DemoApp"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            products = home / "Products"
            points = products / bundle_id / "Crashes/Points"
            outside = home / "Outside"
            _write_crash(outside / "linked-file.crash", "LINKED_FILE")
            _write_crash(outside / "Folder/linked-folder.crash", "LINKED_FOLDER")
            _write_crash(outside / "Point.xccrashpoint/Logs/linked-point.crash", "LINKED_POINT")

            point = points / "Real.xccrashpoint"
            _write_crash(point / "Logs/real.crash", "REAL")
            os.symlink(outside / "linked-file.crash", point / "Logs/linked-file.crash")
            os.symlink(outside / "Folder", point / "LocallySymbolicated")
            os.symlink(outside / "Point.xccrashpoint", points / "Linked.xccrashpoint")

            self.assertEqual(_fetch_incidents(products, bundle_id), {"REAL"})

    def test_fetch_skips_folders_and_reports_removed_while_reading(self) -> None:
        bundle_id = "com.example.DemoApp"
        with tempfile.TemporaryDirectory() as tmp:
            products = Path(tmp) / "Products"
            filters = products / bundle_id / "Crashes/Points/Demo.xccrashpoint/Filters"
            _write_crash(filters / "A/Logs/a.crash", "A")
            _write_crash(filters / "A/Logs/gone.crash", "GONE")
            _write_crash(filters / "B/Logs/b.crash", "B")
            _write_crash(filters / "C/Logs/c.crash", "C")
            real_iter_log_paths = organizer_cache._iter_log_paths

            def iter_while_cache_changes(point_dir: Path) -> Iterator[Path]:
                # Remove a view the walk has listed but not entered, and a report after its listing.
                for path in real_iter_log_paths(point_dir):
                    if path.name == "a.crash":
                        shutil.rmtree(filters / "B")
                    if path.name == "gone.crash":
                        path.unlink()
                    yield path

            with mock.patch.object(organizer_cache, "_iter_log_paths", iter_while_cache_changes):
                self.assertEqual(_fetch_incidents(products, bundle_id), {"A", "C"})
