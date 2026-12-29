"""Tests for UUID+arch-verified local dSYM symbolication with a compiled synthetic binary."""

from __future__ import annotations

import json
import platform
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from crashpull.models import FetchedReport
from crashpull.symbolicate import check_symbolication_tools, symbolicate_report
from tests.helpers import assert_manifest_schema, create_organizer_fixture, make_text_crash, run_cli


def _compile_synthetic_dsym(work_dir: Path) -> dict[str, Any]:
    """Compile a tiny synthetic C binary and extract its .dSYM, UUID, arch, and symbol address."""
    src = work_dir / "demo_crash.c"
    binary = work_dir / "DemoApp"
    dsym_dir = work_dir / "dsyms"
    dsym_dir.mkdir(parents=True, exist_ok=True)
    dsym_bundle = dsym_dir / "DemoApp.dSYM"

    src.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int demo_trigger_crash(int x) {\n"
        "    return x * 3 + 7;\n"
        "}\n"
        "int main(void) {\n"
        "    return demo_trigger_crash(1) == 0 ? 1 : 0;\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["xcrun", "clang", "-g", "-O0", str(src), "-o", str(binary)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["xcrun", "dsymutil", str(binary), "-o", str(dsym_bundle)],
        check=True,
        capture_output=True,
        text=True,
    )

    dd = subprocess.run(
        ["xcrun", "dwarfdump", "--uuid", str(dsym_bundle)],
        check=True,
        capture_output=True,
        text=True,
    )
    m_uuid = re.search(r"UUID:\s*([0-9A-Fa-f-]+)\s+\(([^)]+)\)", dd.stdout)
    assert m_uuid is not None, f"Failed to parse dwarfdump output: {dd.stdout}"
    uid = m_uuid.group(1).upper()
    arch = m_uuid.group(2).strip().lower()

    nm = subprocess.run(
        ["xcrun", "nm", "-n", str(binary)],
        check=True,
        capture_output=True,
        text=True,
    )
    sym_addr = None
    text_base = None
    for line in nm.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "__mh_execute_header":
            text_base = int(parts[0], 16)
        if len(parts) >= 3 and parts[2] == "_demo_trigger_crash":
            sym_addr = int(parts[0], 16)
    assert text_base is not None and sym_addr is not None, f"Failed to locate symbols in nm: {nm.stdout}"
    offset = sym_addr - text_base
    return {
        "dsym_dir": dsym_dir,
        "uuid": uid,
        "arch": arch,
        "load_addr": hex(text_base),
        "end_addr": hex(text_base + 0x10000),
        "frame_addr": hex(text_base + offset),
        "offset": offset,
    }


@unittest.skipUnless(
    platform.system() == "Darwin" and check_symbolication_tools()["supported_host"],
    "Compiled dSYM symbolication tests require macOS with xcrun atos/dwarfdump",
)
class TestCompiledDsymSymbolication(unittest.TestCase):
    """Intent: CRC-13 Part 1 UUID+arch-verified local symbolication, ImageName+offset frames, and resymbolicate."""

    def test_matching_dsym_symbolicates_both_raw_formats_and_rejects_wrong_uuid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            compiled = _compile_synthetic_dsym(home / "build")
            org_root = home / "OrganizerProducts"
            out_dir = home / "out"
            cfg = home / "crashes.json"

            hex_frame = (
                f"0   DemoApp                       {compiled['frame_addr']} "
                f"{compiled['load_addr']} + {compiled['offset']}"
            )
            image_offset_frame = (
                f"0   DemoApp                       {compiled['frame_addr']} "
                f"DemoApp + {compiled['offset']}"
            )
            matching_crash = make_text_crash(
                incident_id="SYM-MATCH-1",
                app_uuid=compiled["uuid"],
                app_arch=compiled["arch"],
                load_addr=compiled["load_addr"],
                end_addr=compiled["end_addr"],
                frame_line=hex_frame,
            )
            image_offset_crash = make_text_crash(
                incident_id="SYM-IMGOFF-4",
                app_uuid=compiled["uuid"],
                app_arch=compiled["arch"],
                load_addr=compiled["load_addr"],
                end_addr=compiled["end_addr"],
                frame_line=image_offset_frame,
            )
            wrong_uuid_crash = make_text_crash(
                incident_id="SYM-WRONG-2",
                app_uuid="99999999-8888-7777-6666-555555555555",
                app_arch=compiled["arch"],
                load_addr=compiled["load_addr"],
                end_addr=compiled["end_addr"],
                frame_line=hex_frame,
            )
            partial_crash = (
                make_text_crash(
                    incident_id="SYM-PARTIAL-3",
                    app_uuid=compiled["uuid"],
                    app_arch=compiled["arch"],
                    load_addr=compiled["load_addr"],
                    end_addr=compiled["end_addr"],
                    frame_line=(
                        f"{hex_frame}\n"
                        f"1   OtherAppKit                   0x0000000200001040 0x200000000 + 4160"
                    ),
                )
                + f"0x200000000 - 0x200010000 OtherAppKit {compiled['arch']} "
                + "<77777777-6666-5555-4444-333333333333> /var/containers/Bundle/Application/DEMO/DemoApp.app/Frameworks/OtherAppKit.framework/OtherAppKit\n"
            )

            create_organizer_fixture(
                org_root,
                bundle_id="com.example.DemoApp",
                points={
                    "p1": {
                        "distribution": {"distribution": "AppStore"},
                        "logs": {
                            "match.crash": matching_crash,
                            "imgoff.crash": image_offset_crash,
                            "wrong.crash": wrong_uuid_crash,
                            "partial.crash": partial_crash,
                        },
                    }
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
                                "versions": "all",
                                "timeframe": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
                                "dsym_paths": [str(compiled["dsym_dir"])],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            proc = run_cli(
                [
                    "fetch",
                    "--config",
                    str(cfg),
                    "--organizer-root",
                    str(org_root),
                    "--require-symbolicated",
                    "--json",
                ],
                temp_home=home,
            )
            self.assertEqual(proc.returncode, 7, proc.stderr)
            res = json.loads(proc.stdout)
            self.assertEqual(res["error_code"], "symbolication_incomplete")

            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            assert_manifest_schema(manifest)
            by_id = {r["incident_id"]: r for r in manifest["reports"]}

            self.assertEqual(by_id["SYM-MATCH-1"]["symbolication_status"], "locally_symbolicated")
            self.assertIn("demo_trigger_crash", (out_dir / by_id["SYM-MATCH-1"]["path"]).read_text(encoding="utf-8"))

            self.assertEqual(by_id["SYM-IMGOFF-4"]["symbolication_status"], "locally_symbolicated")
            self.assertIn("demo_trigger_crash", (out_dir / by_id["SYM-IMGOFF-4"]["path"]).read_text(encoding="utf-8"))

            self.assertEqual(by_id["SYM-WRONG-2"]["symbolication_status"], "unsymbolicated_missing_dsym")
            self.assertNotIn("demo_trigger_crash", (out_dir / by_id["SYM-WRONG-2"]["path"]).read_text(encoding="utf-8"))
            self.assertEqual(
                by_id["SYM-WRONG-2"]["missing_dsyms"][0]["uuid"],
                "99999999-8888-7777-6666-555555555555",
            )

            self.assertEqual(by_id["SYM-PARTIAL-3"]["symbolication_status"], "partial")

    def test_ips_missing_arch_fails_closed_without_guessing_arm64(self) -> None:
        ips_no_arch = (
            json.dumps({"app_name": "DemoApp", "incident_id": "IPS-NOARCH", "timestamp": "2026-12-28 09:00:00 +0000"})
            + "\n"
            + json.dumps(
                {
                    "exception": {"type": "EXC_CRASH"},
                    "faultingThread": 0,
                    "threads": [{"frames": [{"imageIndex": 0, "imageOffset": 128}]}],
                    "usedImages": [
                        {
                            "base": 4096,
                            "name": "DemoApp",
                            "uuid": "11111111-2222-3333-4444-555555555555",
                            "path": "/var/containers/Bundle/Application/DEMO/DemoApp.app/DemoApp",
                        }
                    ],
                }
            )
        )
        rep = FetchedReport(
            app_id="demo-app",
            bundle_id="com.example.DemoApp",
            platform="iOS",
            source="organizer-cache",
            channel="appstore",
            incident_id="IPS-NOARCH",
            version="2.4.1",
            build="142",
            crash_date=None,
            date_unparsed=False,
            report_format="ips",
            raw_content=ips_no_arch,
        )
        outcome = symbolicate_report(rep, {})
        self.assertEqual(outcome.status, "unsymbolicated_missing_dsym")
        self.assertEqual(outcome.missing_dsyms[0].arch, "unknown")

    def test_symbolicate_command_upgrades_cleans_orphans_and_preserves_local_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            compiled = _compile_synthetic_dsym(home / "build")
            org_root = home / "OrganizerProducts"
            out_dir = home / "out"
            cfg = home / "crashes.json"

            raw_frame = (
                f"0   DemoApp                       {compiled['frame_addr']} "
                f"{compiled['load_addr']} + {compiled['offset']}"
            )
            create_organizer_fixture(
                org_root,
                bundle_id="com.example.DemoApp",
                points={
                    "p1": {
                        "distribution": {"distribution": "AppStore"},
                        "logs": {
                            "raw.crash": make_text_crash(
                                incident_id="SYM-LATER-1",
                                app_uuid=compiled["uuid"],
                                app_arch=compiled["arch"],
                                load_addr=compiled["load_addr"],
                                end_addr=compiled["end_addr"],
                                frame_line=raw_frame,
                            )
                        },
                    }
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
                                "versions": "all",
                                "timeframe": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-31T23:59:59Z"},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            p_fetch = run_cli(
                ["fetch", "--config", str(cfg), "--organizer-root", str(org_root), "--json"],
                temp_home=home,
            )
            self.assertEqual(p_fetch.returncode, 0, p_fetch.stderr)
            m1 = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            old_crash_path = out_dir / m1["reports"][0]["path"]
            old_meta_path = out_dir / m1["reports"][0]["meta_path"]
            self.assertEqual(m1["reports"][0]["symbolication_status"], "unsymbolicated_missing_dsym")

            p_sym = run_cli(
                [
                    "symbolicate",
                    "--out",
                    str(out_dir),
                    "--dsym",
                    str(compiled["dsym_dir"]),
                    "--require-symbolicated",
                    "--json",
                ],
                temp_home=home,
            )
            self.assertEqual(p_sym.returncode, 0, p_sym.stderr)
            m2 = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m2["reports"][0]["symbolication_status"], "locally_symbolicated")
            new_crash_path = out_dir / m2["reports"][0]["path"]
            self.assertIn("demo_trigger_crash", new_crash_path.read_text(encoding="utf-8"))
            self.assertNotEqual(old_crash_path, new_crash_path)
            self.assertFalse(old_crash_path.exists())
            self.assertFalse(old_meta_path.exists())

            # Re-running symbolicate again must preserve locally_symbolicated (never downgrade to apple_symbolicated).
            p_sym2 = run_cli(
                [
                    "symbolicate",
                    "--out",
                    str(out_dir),
                    "--dsym",
                    str(compiled["dsym_dir"]),
                    "--json",
                ],
                temp_home=home,
            )
            self.assertEqual(p_sym2.returncode, 0, p_sym2.stderr)
            m3 = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m3["reports"][0]["symbolication_status"], "locally_symbolicated")


if __name__ == "__main__":
    unittest.main()
