#!/usr/bin/env python3
"""Mocked tests for updater.py — no network, no real signatures."""
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import updater  # noqa: E402


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def fake_opener(payloads):
    def _open(url, timeout=None):
        key = url.full_url if hasattr(url, "full_url") else url
        for frag, body in payloads.items():
            if frag in key:
                return FakeResp(body if isinstance(body, bytes)
                                else body.encode())
        raise OSError("404")
    return _open


RELEASE = {
    "tag_name": "v9.9.9",
    "body": "notes",
    "assets": [
        {"name": updater.ASSET_NAME,
         "browser_download_url": "https://github.com/example/releases/app.exe"},
        {"name": updater.CHECKSUM_ASSET,
         "browser_download_url": "https://github.com/example/releases/SHA256SUMS.txt"},
    ],
}


class TestUpdater(unittest.TestCase):
    def test_not_configured_no_update(self):
        with patch.object(updater, "GITHUB_OWNER", "YOUR_GITHUB_USERNAME"):
            self.assertIsNone(updater.check_for_update())

    def test_newer_version_detected(self):
        opener = fake_opener({"releases/latest": json.dumps(RELEASE)})
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            info = updater.check_for_update(opener=opener)
        self.assertIsNotNone(info)
        self.assertEqual(info.version, "9.9.9")

    def test_older_or_same_not_offered(self):
        old = dict(RELEASE, tag_name="v0.1.0")
        opener = fake_opener({"releases/latest": json.dumps(old)})
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            self.assertIsNone(updater.check_for_update(opener=opener))

    def test_release_without_checksums_refused(self):
        bad = dict(RELEASE, assets=RELEASE["assets"][:1])
        opener = fake_opener({"releases/latest": json.dumps(bad)})
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            self.assertIsNone(updater.check_for_update(opener=opener))

    def test_network_failure_fails_closed(self):
        def boom(url, timeout=None):
            raise OSError("offline")
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            self.assertIsNone(updater.check_for_update(opener=boom))

    def _download(self, exe_bytes, sums, sig_stdout):
        info = updater.UpdateInfo(
            "0.2.0", "https://github.com/example/releases/app.exe",
            "https://github.com/example/releases/SHA256SUMS.txt")
        opener = fake_opener({"app.exe": exe_bytes,
                              "SHA256SUMS.txt": sums})

        class R:
            stdout = sig_stdout
        tmp = tempfile.mkdtemp()
        return updater.download_and_verify(
            info, Path(tmp), opener=opener, runner=lambda cmd: R())

    def test_verified_update_accepted(self):
        exe = b"MZ-fake-signed-exe"
        sums = f"{hashlib.sha256(exe).hexdigest()}  {updater.ASSET_NAME}\n"
        path = self._download(exe, sums, "Valid\nCN=Someone, O=Someone\n")
        self.assertIsNotNone(path)
        self.assertTrue(path.exists())

    def test_checksum_mismatch_deleted(self):
        exe = b"MZ-tampered"
        sums = f"{'0' * 64}  {updater.ASSET_NAME}\n"
        self.assertIsNone(self._download(exe, sums, "Valid\nCN=X\n"))

    def test_unsigned_deleted_never_offered(self):
        exe = b"MZ-unsigned"
        sums = f"{hashlib.sha256(exe).hexdigest()}  {updater.ASSET_NAME}\n"
        with patch.object(updater, "REQUIRE_AUTHENTICODE", True):  # Stage 2
            self.assertIsNone(
                self._download(exe, sums, "NotSigned\n"))

    def test_wrong_publisher_refused(self):
        exe = b"MZ-wrong-signer"
        sums = f"{hashlib.sha256(exe).hexdigest()}  {updater.ASSET_NAME}\n"
        with patch.object(updater, "REQUIRE_AUTHENTICODE", True), \
                patch.object(updater, "EXPECTED_PUBLISHER_SUBJECT", "CN=Percy Trujillo"):
            self.assertIsNone(
                self._download(exe, sums, "Valid\nCN=Someone Else\n"))

    def test_launch_refuses_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / updater.ASSET_NAME
            p.write_bytes(b"MZ")
            self.assertFalse(updater.launch_verified_update(p))


if __name__ == "__main__":
    unittest.main()
