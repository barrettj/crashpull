"""End-to-end CLI and unit tests for App Store Connect TestFlight API adapter."""

from __future__ import annotations

import base64
import json
import os
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from crashpull import __version__
from crashpull.exit_codes import CrashpullError, ExitCode
from crashpull.sources.asc_testflight import AscCredentials, AscTestFlightAdapter, build_es256_jwt
from tests.helpers import (
    SRC_DIR,
    assert_manifest_schema,
    assert_result_schema,
    make_text_crash,
    run_cli,
)


def _create_crypto_stub(stub_root: Path, *, curve_name: str = "SECP256R1") -> None:
    """Create a minimal cryptography package stub in a temp PYTHONPATH dir for offline CLI JWT tests."""
    pkg = stub_root / "cryptography" / "hazmat" / "primitives" / "asymmetric"
    pkg.mkdir(parents=True, exist_ok=True)
    for parent in (
        stub_root / "cryptography",
        stub_root / "cryptography" / "hazmat",
        stub_root / "cryptography" / "hazmat" / "primitives",
        pkg,
    ):
        (parent / "__init__.py").write_text("", encoding="utf-8")

    (stub_root / "cryptography" / "hazmat" / "primitives" / "hashes.py").write_text(
        "class SHA256: pass\n", encoding="utf-8"
    )
    (pkg / "ec.py").write_text(
        "class SECP256R1: pass\n"
        "class SECP384R1: pass\n"
        "class ECDSA:\n"
        "    def __init__(self, algo): self.algo = algo\n"
        "class EllipticCurvePrivateKey:\n"
        f"    def __init__(self): self.curve = {curve_name}()\n"
        "    def sign(self, data, sig_algo): return b'der-sig'\n",
        encoding="utf-8",
    )
    (pkg / "utils.py").write_text(
        "def decode_dss_signature(sig): return (123456789, 987654321)\n",
        encoding="utf-8",
    )
    (stub_root / "cryptography" / "hazmat" / "primitives" / "serialization.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey\n"
        "def load_pem_private_key(pem_bytes, password=None):\n"
        "    if b'INVALID' in pem_bytes: raise ValueError('bad pem')\n"
        "    return EllipticCurvePrivateKey()\n",
        encoding="utf-8",
    )


class _MockAscServer:
    def __init__(self, handler_fn: Any) -> None:
        self.handler_fn = handler_fn
        self.requests: list[tuple[str, dict[str, str]]] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer.requests.append((self.path, dict(self.headers.items())))
                status, headers, body = outer.handler_fn(self.path, self.headers)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                raw = body.encode("utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class TestAscTestFlight(unittest.TestCase):
    """Intent: CRC-13 Part 1 ASC TestFlight CLI pagination, timeframe, 404/401/403/429, JWT, origin check, PII."""

    def _write_config(
        self,
        path: Path,
        out_dir: Path,
        *,
        include_pii: bool = False,
        builds: list[str] | None = None,
    ) -> None:
        app_entry: dict[str, Any] = {
            "id": "demo-app",
            "bundle_id": "com.example.DemoApp",
            "platform": "iOS",
            "asc_app_id": "123456789",
            "versions": "all",
            "timeframe": {
                "since": "2026-12-20T00:00:00Z",
                "until": "2026-12-31T23:59:59Z",
            },
        }
        if builds is not None:
            app_entry["builds"] = builds
        path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "output_dir": str(out_dir),
                    "sources": ["asc-testflight"],
                    "privacy": {"include_tester_pii": include_pii},
                    "apps": [app_entry],
                }
            ),
            encoding="utf-8",
        )

    def test_user_agent_names_the_package_version_without_repeating_it(self) -> None:
        base_url = "https://api.appstoreconnect.apple.com"
        with mock.patch("urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
            AscTestFlightAdapter(base_url=base_url)._http_get_json(f"{base_url}/v1/apps", "token", 5.0)
        self.assertEqual(urlopen.call_args.args[0].get_header("User-agent"), f"crashpull/{__version__}")

        version_text = re.compile(rf"(?<![\d.]){re.escape(__version__)}(?![\d.])")
        package = SRC_DIR / "crashpull"
        repeats = [
            str(path.relative_to(package))
            for path in sorted(package.rglob("*.py"))
            if path != package / "__init__.py" and version_text.search(path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(repeats, [])

    def test_world_readable_key_file_is_rejected_with_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = home / "crashes.json"
            out_dir = home / "out"
            key_file = home / "synthetic_key.p8"
            key_file.write_text("SYNTHETIC-TEST-KEY-NOT-REAL\n", encoding="utf-8")
            os.chmod(key_file, 0o644)
            self._write_config(cfg, out_dir)

            proc = run_cli(
                ["fetch", "--config", str(cfg), "--asc-key-file", str(key_file), "--json"],
                temp_home=home,
                env_extra={
                    "ASC_KEY_ID": "TESTKEY123",
                    "ASC_ISSUER_ID": "00000000-0000-0000-0000-000000000000",
                },
            )
            self.assertEqual(proc.returncode, 3)
            res = json.loads(proc.stdout)
            assert_result_schema(res)
            self.assertEqual(res["error_code"], "auth_required")
            self.assertIn("overly permissive mode", res["message"])
            self.assertNotIn("SYNTHETIC-TEST-KEY-NOT-REAL", proc.stdout + proc.stderr)

    def test_cli_fetch_pagination_timeframe_404_missing_log_and_on_disk_pii_stripping(self) -> None:
        crash_1 = make_text_crash(incident_id="TF-INC-1", version_line="2.4.1 (142)")
        crash_2 = make_text_crash(incident_id="TF-INC-2", version_line="2.4.1 (143)")
        crash_old = make_text_crash(incident_id="TF-INC-OLD", version_line="2.4.1 (140)")
        server_holder: list[_MockAscServer] = []

        def handler(path: str, headers: Any) -> tuple[int, dict[str, str], str]:
            base = server_holder[0].base_url
            auth = headers.get("Authorization", "")
            if not auth.startswith("Bearer ") or auth.count(".") != 2:
                return 401, {"Content-Type": "application/json"}, "{}"
            if "page=2" in path:
                body = {
                    "data": [
                        {
                            "id": "sub-missing-404",
                            "type": "betaFeedbackCrashSubmissions",
                            "attributes": {"createdDate": "2026-12-26T12:00:00Z", "osVersion": "18.2"},
                            "relationships": {
                                "build": {"data": {"id": "b-2", "type": "builds"}},
                                "crashLog": {
                                    "links": {"related": f"{base}/v1/betaFeedbackCrashSubmissions/sub-missing-404/crashLog"}
                                },
                            },
                        },
                        {
                            "id": "sub-2",
                            "type": "betaFeedbackCrashSubmissions",
                            "attributes": {
                                "createdDate": "2026-12-26T10:00:00Z",
                                "email": "tester2@example.com",
                                "comment": "Crashed on settings screen",
                                "osVersion": "18.2",
                            },
                            "relationships": {
                                "build": {"data": {"id": "b-2", "type": "builds"}},
                                "crashLog": {"links": {"related": f"{base}/v1/betaFeedbackCrashSubmissions/sub-2/crashLog"}},
                            },
                        },
                        {
                            "id": "sub-old",
                            "type": "betaFeedbackCrashSubmissions",
                            "attributes": {
                                "createdDate": "2026-11-01T10:00:00Z",
                                "email": "old@example.com",
                                "osVersion": "18.1",
                            },
                            "relationships": {
                                "build": {"data": {"id": "b-2", "type": "builds"}},
                                "crashLog": {"data": {"id": "log-old", "type": "betaCrashLogs"}},
                            },
                        },
                    ],
                    "included": [
                        {"id": "b-2", "type": "builds", "attributes": {"preReleaseVersion": "2.4.1", "version": "143"}},
                        {"id": "log-old", "type": "betaCrashLogs", "attributes": {"logText": crash_old}},
                    ],
                    "links": {},
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(body)
            if "/v1/apps/123456789/betaFeedbackCrashSubmissions" in path:
                body = {
                    "data": [
                        {
                            "id": "sub-1",
                            "type": "betaFeedbackCrashSubmissions",
                            "attributes": {
                                "createdDate": "2026-12-27T10:00:00Z",
                                "email": "tester1@example.com",
                                "comment": "Secret tester comment",
                                "osVersion": "18.2",
                            },
                            "relationships": {
                                "build": {"data": {"id": "b-1", "type": "builds"}},
                                "crashLog": {"data": {"id": "log-1", "type": "betaCrashLogs"}},
                            },
                        }
                    ],
                    "included": [
                        {"id": "b-1", "type": "builds", "attributes": {"preReleaseVersion": "2.4.1", "version": "142"}},
                        {"id": "log-1", "type": "betaCrashLogs", "attributes": {"logText": crash_1}},
                    ],
                    "links": {"next": f"{base}/v1/apps/123456789/betaFeedbackCrashSubmissions?page=2"},
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(body)
            if path.endswith("/sub-2/crashLog"):
                body = {"data": {"id": "log-2", "type": "betaCrashLogs", "attributes": {"logText": crash_2}}}
                return 200, {"Content-Type": "application/json"}, json.dumps(body)
            return 404, {"Content-Type": "application/json"}, json.dumps({"errors": [{"detail": "not found"}]})

        srv = _MockAscServer(handler)
        server_holder.append(srv)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                stub_dir = home / "stub_site"
                _create_crypto_stub(stub_dir)
                key_file = home / "synthetic_key.p8"
                key_file.write_text("SYNTHETIC-TEST-KEY\n", encoding="utf-8")
                os.chmod(key_file, 0o600)

                env_extra = {
                    "PYTHONPATH": f"{SRC_DIR}:{stub_dir}",
                    "CRASHPULL_ASC_BASE_URL": srv.base_url,
                    "ASC_KEY_ID": "KEY1234567",
                    "ASC_ISSUER_ID": "11111111-2222-3333-4444-555555555555",
                    "ASC_PRIVATE_KEY_PATH": str(key_file),
                }

                cfg_default = home / "crashes_default.json"
                out_default = home / "out_default"
                self._write_config(cfg_default, out_default, include_pii=False)

                p_def = run_cli(
                    ["fetch", "--config", str(cfg_default), "--source", "asc-testflight", "--json"],
                    temp_home=home,
                    env_extra=env_extra,
                )
                self.assertEqual(p_def.returncode, 0, p_def.stderr)
                res_def = json.loads(p_def.stdout)
                assert_result_schema(res_def)

                # Inspect JWT claims sent to mock server
                auth_header = srv.requests[0][1]["Authorization"]
                jwt_parts = auth_header.split(" ", 1)[1].split(".")
                hdr = json.loads(base64.urlsafe_b64decode(jwt_parts[0] + "=="))
                claims = json.loads(base64.urlsafe_b64decode(jwt_parts[1] + "=="))
                self.assertEqual(hdr, {"alg": "ES256", "kid": "KEY1234567", "typ": "JWT"})
                self.assertEqual(claims["iss"], "11111111-2222-3333-4444-555555555555")
                self.assertEqual(claims["aud"], "appstoreconnect-v1")

                manifest = json.loads((out_default / "manifest.json").read_text(encoding="utf-8"))
                assert_manifest_schema(manifest)
                self.assertEqual({r["incident_id"] for r in manifest["reports"]}, {"TF-INC-1", "TF-INC-2"})
                self.assertIn("404", p_def.stderr)

                # On-disk PII check across manifest.json, SUMMARY.md, and every .meta.json
                all_disk_text = (
                    (out_default / "manifest.json").read_text(encoding="utf-8")
                    + (out_default / "SUMMARY.md").read_text(encoding="utf-8")
                    + "".join((out_default / r["meta_path"]).read_text(encoding="utf-8") for r in manifest["reports"])
                )
                self.assertNotIn("tester1@example.com", all_disk_text)
                self.assertNotIn("tester2@example.com", all_disk_text)
                self.assertNotIn("Secret tester comment", all_disk_text)
                self.assertNotIn("Crashed on settings screen", all_disk_text)

                cfg_pii = home / "crashes_pii.json"
                out_pii = home / "out_pii"
                self._write_config(cfg_pii, out_pii, include_pii=True)
                p_pii = run_cli(
                    ["fetch", "--config", str(cfg_pii), "--source", "asc-testflight", "--json"],
                    temp_home=home,
                    env_extra=env_extra,
                )
                self.assertEqual(p_pii.returncode, 0, p_pii.stderr)
                manifest_pii = json.loads((out_pii / "manifest.json").read_text(encoding="utf-8"))
                emails = {r["source_metadata"].get("tester_email") for r in manifest_pii["reports"]}
                self.assertEqual(emails, {"tester1@example.com", "tester2@example.com"})
        finally:
            srv.close()

    def test_cli_http_429_401_403_and_cross_origin_link_rejection(self) -> None:
        mode = {"case": "429"}

        def handler(_path: str, _headers: Any) -> tuple[int, dict[str, str], str]:
            if mode["case"] == "429":
                return 429, {"Content-Type": "application/json", "Retry-After": "45"}, "{}"
            if mode["case"] == "401":
                return 401, {"Content-Type": "application/json"}, "{}"
            if mode["case"] == "403":
                return 403, {"Content-Type": "application/json"}, "{}"
            if mode["case"] == "cross-origin":
                body = {
                    "data": [],
                    "links": {"next": "https://evil.example.com/steal-jwt"},
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(body)
            return 500, {"Content-Type": "application/json"}, "{}"

        srv = _MockAscServer(handler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                stub_dir = home / "stub_site"
                _create_crypto_stub(stub_dir)
                key_file = home / "synthetic_key.p8"
                key_file.write_text("SYNTHETIC-TEST-KEY\n", encoding="utf-8")
                os.chmod(key_file, 0o600)
                cfg = home / "crashes.json"
                self._write_config(cfg, home / "out")

                env_extra = {
                    "PYTHONPATH": f"{SRC_DIR}:{stub_dir}",
                    "CRASHPULL_ASC_BASE_URL": srv.base_url,
                    "ASC_KEY_ID": "KEY1234567",
                    "ASC_ISSUER_ID": "11111111-2222-3333-4444-555555555555",
                    "ASC_PRIVATE_KEY_PATH": str(key_file),
                }

                p429 = run_cli(["fetch", "--config", str(cfg), "--json"], temp_home=home, env_extra=env_extra)
                self.assertEqual(p429.returncode, 6)
                r429 = json.loads(p429.stdout)
                assert_result_schema(r429)
                self.assertEqual(r429["error_code"], "source_unavailable")
                self.assertTrue(r429["retryable"])
                self.assertEqual(r429["retry_after_seconds"], 45)

                mode["case"] = "401"
                p401 = run_cli(["fetch", "--config", str(cfg), "--json"], temp_home=home, env_extra=env_extra)
                self.assertEqual(p401.returncode, 3)
                self.assertEqual(json.loads(p401.stdout)["error_code"], "auth_required")

                mode["case"] = "403"
                p403 = run_cli(["fetch", "--config", str(cfg), "--json"], temp_home=home, env_extra=env_extra)
                self.assertEqual(p403.returncode, 3)
                self.assertEqual(json.loads(p403.stdout)["error_code"], "auth_required")

                mode["case"] = "cross-origin"
                p_cross = run_cli(["fetch", "--config", str(cfg), "--json"], temp_home=home, env_extra=env_extra)
                self.assertEqual(p_cross.returncode, 6)
                self.assertIn("non-matching origin", json.loads(p_cross.stdout)["message"])

                # Non-P256 curve must fail closed with exit 3
                bad_curve_dir = home / "bad_curve_site"
                _create_crypto_stub(bad_curve_dir, curve_name="SECP384R1")
                env_bad_curve = dict(env_extra)
                env_bad_curve["PYTHONPATH"] = f"{SRC_DIR}:{bad_curve_dir}"
                p_curve = run_cli(["fetch", "--config", str(cfg), "--json"], temp_home=home, env_extra=env_bad_curve)
                self.assertEqual(p_curve.returncode, 3)
                self.assertIn("SECP256R1", json.loads(p_curve.stdout)["message"])
        finally:
            srv.close()

    def test_build_es256_jwt_without_cryptography_raises_auth_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "key.p8"
            key_file.write_text("SYNTHETIC\n", encoding="utf-8")
            os.chmod(key_file, 0o600)
            creds = AscCredentials("K", "I", key_file)
            try:
                import cryptography  # noqa: F401
            except ImportError:
                with self.assertRaises(CrashpullError) as ctx:
                    build_es256_jwt(creds)
                self.assertEqual(ctx.exception.exit_code, ExitCode.AUTH_REQUIRED)


if __name__ == "__main__":
    unittest.main()
