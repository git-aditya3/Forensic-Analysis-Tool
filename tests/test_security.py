from __future__ import annotations

import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forensic_tool.server import SentinelApp, serve


class SecurityBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "data"
        self.static = Path(__file__).parents[1] / "static"

    def tearDown(self):
        self.temp.cleanup()

    def test_api_token_persists_in_private_storage_without_being_printed(self):
        with patch.dict(os.environ, {"SENTINEL_API_TOKEN": ""}):
            first = SentinelApp(self.root, static_dir=self.static)
            second = SentinelApp(self.root, static_dir=self.static)
        token_path = self.root / ".sentinel-auth-token"
        self.assertEqual(first.auth_token, second.auth_token)
        self.assertEqual(first.auth_token_source, "private-token-file")
        self.assertEqual(token_path.read_text(encoding="ascii").strip(), first.auth_token)
        if os.name != "nt":
            self.assertEqual(token_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual((self.root / ".audit-key").stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks are unavailable")
    def test_token_symlink_is_rejected(self):
        self.root.mkdir(parents=True)
        outside = Path(self.temp.name) / "outside-token"
        outside.write_text("T" * 48, encoding="ascii")
        (self.root / ".sentinel-auth-token").symlink_to(outside)
        with self.assertRaises(ValueError):
            SentinelApp(self.root, static_dir=self.static)

    def test_network_http_bind_requires_explicit_operator_opt_in(self):
        with self.assertRaises(ValueError):
            serve("0.0.0.0", 0, self.root / "not-started")

    def test_database_browser_and_consistent_snapshot_are_read_only(self):
        app = SentinelApp(self.root, static_dir=self.static)
        case = app.store.create_case("database browser")
        evidence = app.store.ingest_stream(case["id"], io.BytesIO(b"\x00\x00\x01\x65sample"), "sample.bin")
        overview = app.store.database_overview()
        self.assertEqual(overview["integrity_check"], "ok")
        self.assertEqual(overview["tables"]["cases"], 1)
        rows = app.store.database_records("evidence", case_id=case["id"], search="sample")
        self.assertEqual(rows["total"], 1)
        self.assertEqual(rows["rows"][0]["id"], evidence["id"])
        self.assertNotIn("storage_path", rows["rows"][0])
        self.assertNotIn("absolute_path", rows["rows"][0])
        with self.assertRaises(ValueError):
            app.store.database_records("sqlite_master")
        export = app.store.database_export(case_id=case["id"], limit=10)
        self.assertEqual(len(export["tables"]["cases"]), 1)
        snapshot = app.store.database_snapshot()
        self.assertTrue(snapshot.is_file())
        with sqlite3.connect(snapshot) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
