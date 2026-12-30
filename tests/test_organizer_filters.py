"""Regression checks for the Organizer cache's Filters layout."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests.helpers import run_cli


class TestOrganizerFilters(unittest.TestCase):
    def test_fetch_exports_one_incident_from_multiple_filter_views(self) -> None:
        """Intent: the Organizer cache repair must count one crash across filter views."""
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
