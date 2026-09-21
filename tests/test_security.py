from __future__ import annotations

import os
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


if __name__ == "__main__":
    unittest.main()
