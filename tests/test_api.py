from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
import zipfile
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from forensic_tool.server import SentinelApp, SentinelHandler


class ApiWorkflowTests(unittest.TestCase):
    def setUp(self):
        self._previous_auto_models = os.environ.get("SENTINEL_AUTO_DOWNLOAD_MODELS")
        os.environ["SENTINEL_AUTO_DOWNLOAD_MODELS"] = "0"
        self.temp = tempfile.TemporaryDirectory()
        self.app = SentinelApp(
            Path(self.temp.name) / "data",
            static_dir=Path(__file__).parents[1] / "static",
            auth_token="unit-test-token-0123456789abcdef0123456789abcdef",
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), SentinelHandler)
        self.server.sentinel_app = self.app
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        if self._previous_auto_models is None:
            os.environ.pop("SENTINEL_AUTO_DOWNLOAD_MODELS", None)
        else:
            os.environ["SENTINEL_AUTO_DOWNLOAD_MODELS"] = self._previous_auto_models
        self.temp.cleanup()

    def request(self, path: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
        request_headers = dict(headers or {})
        request_headers.setdefault("Authorization", f"Bearer {self.app.auth_token}")
        request = urllib.request.Request(self.base + path, data=body, method=method, headers=request_headers)
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.headers, response.read()

    def test_api_requires_authentication_and_sets_security_headers(self):
        request = urllib.request.Request(self.base + "/api/cases", method="GET")
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(request, timeout=10)
        self.assertEqual(context.exception.code, 401)
        self.assertEqual(context.exception.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("Bearer", context.exception.headers["WWW-Authenticate"])
        database_request = urllib.request.Request(self.base + "/api/database/overview", method="GET")
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(database_request, timeout=10)
        self.assertEqual(context.exception.code, 401)

        status, headers, _body = self.request("/", "GET")
        self.assertEqual(status, 200)
        self.assertTrue(any("sentinel_auth=" in item for item in (headers.get_all("Set-Cookie") or [])))
        self.assertIn("Content-Security-Policy", headers)

        cookie_request = urllib.request.Request(
            self.base + "/api/cases",
            method="POST",
            data=b"{}",
            headers={
                "Cookie": f"sentinel_auth={self.app.auth_token}",
                "Content-Type": "application/json",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(cookie_request, timeout=10)
        self.assertEqual(context.exception.code, 403)

    def test_browser_workflow_acquire_identify_recover_and_export(self):
        status, _headers, body = self.request(
            "/api/cases",
            "POST",
            json.dumps({"title": "API workflow"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        case_id = json.loads(body)["id"]
        source = (
            b"HIKVISION@HANGZHOU"
            b"\x00\x00\x01\x67sps"
            b"\x00\x00\x01\x68pps"
            b"\x00\x00\x01\x65idr"
        )
        status, _headers, body = self.request(
            f"/api/cases/{case_id}/evidence",
            "POST",
            source,
            {"Content-Type": "application/octet-stream", "X-Filename": "camera.img"},
        )
        self.assertEqual(status, 201)
        evidence_response = json.loads(body)
        self.assertNotIn("absolute_path", evidence_response)
        evidence_id = evidence_response["id"]

        status, _headers, body = self.request(f"/api/evidence/{evidence_id}/identify", "POST", b"")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["primary_vendor"], "hikvision")

        status, _headers, body = self.request(
            f"/api/evidence/{evidence_id}/recover",
            "POST",
            json.dumps({"mode": "normal"}).encode(),
            {"Content-Type": "application/json"},
        )
        recovery = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(recovery["segment_count"], 1)
        segment_id = recovery["segments"][0]["id"]

        status, headers, body = self.request(f"/api/segments/{segment_id}/export?format=native")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "video/h264")
        self.assertEqual(body, source[source.index(b"\x00\x00\x01\x67"):])

        status, _headers, body = self.request(f"/api/cases/{case_id}")
        bundle = json.loads(body)
        self.assertEqual(status, 200)
        self.assertTrue(bundle["chain"]["valid"])
        self.assertEqual(len(bundle["evidence"][0]["segments"]), 1)

    def test_database_access_routes_are_authenticated_and_read_only(self):
        status, _headers, body = self.request(
            "/api/cases", "POST", json.dumps({"title": "Database API"}).encode(), {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 201)
        case_id = json.loads(body)["id"]
        status, _headers, body = self.request(
            f"/api/cases/{case_id}/evidence", "POST", b"database-visible-source", {"Content-Type": "application/octet-stream", "X-Filename": "visible.bin"}
        )
        self.assertEqual(status, 201)
        status, _headers, body = self.request("/api/database/overview")
        overview = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(overview["integrity_check"], "ok")
        status, _headers, body = self.request(f"/api/database/records?table=cases&case_id={case_id}")
        records = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(records["total"], 1)
        self.assertEqual(records["rows"][0]["id"], case_id)
        status, _headers, body = self.request(f"/api/database/records?table=evidence&case_id={case_id}")
        evidence_rows = json.loads(body)["rows"]
        self.assertEqual(status, 200)
        self.assertNotIn("storage_path", evidence_rows[0])
        self.assertNotIn("absolute_path", evidence_rows[0])
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.request("/api/database/records?table=sqlite_master")
        self.assertEqual(context.exception.code, 400)
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.request("/api/database/query?sql=DELETE%20FROM%20cases")
        self.assertEqual(context.exception.code, 404)
        status, headers, body = self.request(f"/api/database/export?case_id={case_id}&limit=10")
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        exported = json.loads(body)
        self.assertEqual(len(exported["tables"]["cases"]), 1)
        self.assertNotIn("storage_path", exported["tables"]["evidence"][0])
        status, headers, body = self.request("/api/database/snapshot")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/vnd.sqlite3")
        self.assertGreater(len(body), 100)

    def test_case_verification_and_handoff_package_are_bounded_and_path_safe(self):
        status, _headers, body = self.request(
            "/api/cases", "POST", json.dumps({"title": "Handoff package"}).encode(), {"Content-Type": "application/json"}
        )
        case_id = json.loads(body)["id"]
        status, _headers, body = self.request(
            f"/api/cases/{case_id}/evidence", "POST", b"handoff-source", {"Content-Type": "application/octet-stream", "X-Filename": "handoff.img"}
        )
        self.assertEqual(status, 201)
        status, _headers, body = self.request(f"/api/cases/{case_id}/verify", "POST", b"")
        verification = json.loads(body)
        self.assertTrue(verification["valid"])
        self.assertTrue(verification["chain"]["valid"])
        status, _headers, body = self.request(f"/api/cases/{case_id}/package", "POST", b"")
        package = json.loads(body)
        self.assertEqual(status, 200)
        self.assertFalse(package["source_bytes_included"])
        self.assertNotIn("path", package)
        status, headers, body = self.request(f"/api/cases/{case_id}/package.zip")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/zip")
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            names = set(archive.namelist())
            self.assertEqual(names, {"MANIFEST.json", "SHA256SUMS", "reports/forensic-report.json", "reports/forensic-report.html", "reports/forensic-report.pdf"})
            manifest = json.loads(archive.read("MANIFEST.json"))
            self.assertEqual(manifest["case"]["id"], case_id)
            self.assertFalse(manifest["artifact_policy"]["source_bytes_included"])
            report = archive.read("reports/forensic-report.json")
            self.assertNotIn(b"storage_path", report)
            self.assertNotIn(b"absolute_path", report)

    def test_expansion_endpoints_expose_integrity_timeline_and_analytics_status(self):
        status, _headers, body = self.request(
            "/api/cases", "POST", json.dumps({"title": "Expansion API"}).encode(), {"Content-Type": "application/json"}
        )
        case_id = json.loads(body)["id"]
        source = b"HIKVISION@HANGZHOU\x00\x00\x01\x67sps\x00\x00\x01\x65idr"
        status, _headers, body = self.request(
            f"/api/cases/{case_id}/evidence?source_kind=partition&sector_size=4096&acquisition_method=sector-copy",
            "POST", source, {"Content-Type": "application/octet-stream", "X-Filename": "partition.dd"}
        )
        self.assertEqual(status, 201)
        evidence = json.loads(body)
        self.assertEqual(evidence["source_kind"], "partition")
        self.assertEqual(evidence["sector_size"], 4096)
        self.request(f"/api/evidence/{evidence['id']}/identify", "POST", b"")
        _status, _headers, body = self.request(
            f"/api/evidence/{evidence['id']}/recover", "POST", b'{"mode":"unallocated"}', {"Content-Type": "application/json"}
        )
        segment = json.loads(body)["segments"][0]
        _status, _headers, body = self.request(f"/api/evidence/{evidence['id']}/verify", "POST", b"")
        self.assertTrue(json.loads(body)["valid"])
        _status, _headers, body = self.request(f"/api/cases/{case_id}/timeline?tolerance=3")
        timeline = json.loads(body)
        self.assertIn("events", timeline)
        _status, _headers, body = self.request(
            f"/api/segments/{segment['id']}/analytics", "POST", b'{"kind":"object"}', {"Content-Type": "application/json"}
        )
        analytics = json.loads(body)
        self.assertIn(analytics["status"], {"not_configured", "unsupported"})


if __name__ == "__main__":
    unittest.main()
