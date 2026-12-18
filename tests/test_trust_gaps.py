"""ChatGPT gaps: admin transparency, quarantine recovery view,
update transparency hard-stop, Trust & Safety onboarding."""
import hashlib, io, json, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import antivirus, trust, updater
from test_updater import fake_opener, RELEASE

class TestPrivilegeTransparency(unittest.TestCase):
    def test_standard_elevated_unknown(self):
        st = trust.privilege_status(elevated=False)
        self.assertEqual(st["level"], "standard")
        self.assertIn("standard user (recommended)", st["headline"])
        st = trust.privilege_status(elevated=True)
        self.assertEqual(st["level"], "elevated-unnecessary")
        self.assertIn("not required", st["headline"])
        st = trust.privilege_status(elevated=None) if False else None
        # unknown path: force is_elevated to None
        with patch.object(trust, "is_elevated", return_value=None):
            st = trust.privilege_status()
        self.assertEqual(st["level"], "unknown")
        txt = trust.privilege_status_text(trust.privilege_status(elevated=False))
        self.assertIn("Never asks for your password", txt)
        self.assertIn("Create restore point", txt)

class TestOnboarding(unittest.TestCase):
    def test_first_run_then_seen_and_corrupt_reshows(self):
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "onboarding.json"
            self.assertTrue(trust.should_show_onboarding(state))
            trust.mark_onboarding_seen(state)
            self.assertFalse(trust.should_show_onboarding(state))
            state.write_text("{corrupt")
            self.assertTrue(trust.should_show_onboarding(state))
            state.write_text(json.dumps({"version": 0}))
            self.assertTrue(trust.should_show_onboarding(state))
    def test_copy_honest(self):
        txt = trust.onboarding_text()
        for phrase in ("Not a replacement for Microsoft Defender",
                       "never auto-deleted", "standard user",
                       "hard stop", "No telemetry", "Protection unavailable"):
            self.assertIn(phrase, txt)

class TestQuarantineRecovery(unittest.TestCase):
    def test_list_reason_timestamp_restore_persistent(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td); src = td / "evil.exe"; src.write_bytes(b"MZ-bad")
            qdir = td / "quarantine"
            dest = antivirus.quarantine(src, qdir=qdir,
                                        reason="EICAR test signature")
            self.assertFalse(src.exists())
            entries = antivirus.list_quarantine(qdir)
            self.assertEqual(len(entries), 1)
            e = entries[0]
            self.assertTrue(e["valid"])
            self.assertEqual(e["original"], str(src))
            self.assertEqual(e["reason"], "EICAR test signature")
            self.assertRegex(e["quarantined_at"], r"\d{4}-\d{2}-\d{2}T")
            # persistent across "restart": re-list from disk only
            self.assertEqual(antivirus.list_quarantine(qdir)[0]["id"], e["id"])
            restored = antivirus.restore_quarantined(dest)
            self.assertEqual(restored.read_bytes(), b"MZ-bad")
            self.assertEqual(antivirus.list_quarantine(qdir), [])
    def test_corrupt_entry_listed_invalid_not_hidden(self):
        with tempfile.TemporaryDirectory() as td:
            qdir = Path(td)
            (qdir / ("a" * 32 + ".quar")).write_bytes(b"junk")
            (qdir / ("a" * 32 + ".json")).write_text("{bad")
            entries = antivirus.list_quarantine(qdir)
            self.assertEqual(len(entries), 1)
            self.assertFalse(entries[0]["valid"])
            self.assertIn("metadata", entries[0]["problem"])
    def test_empty(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(antivirus.list_quarantine(Path(td) / "nope"), [])

class TestUpdateTransparency(unittest.TestCase):
    def test_status_states(self):
        opener = fake_opener({"releases/latest": json.dumps(RELEASE)})
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            st = updater.update_status(opener=opener)
        self.assertEqual(st["state"], "update_available")
        self.assertEqual(st["installed_version"], updater.APP_VERSION)
        self.assertEqual(st["latest_version"], "0.2.0")
        self.assertIn("Installed version:", updater.update_status_text(st))
        old = dict(RELEASE, tag_name="v0.1.0")
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            st = updater.update_status(opener=fake_opener(
                {"releases/latest": json.dumps(old)}))
        self.assertEqual(st["state"], "up_to_date")
        def boom(url, timeout=None): raise OSError("offline")
        with patch.object(updater, "GITHUB_OWNER", "someone"):
            st = updater.update_status(opener=boom)
        self.assertEqual(st["state"], "check_failed")  # never fake up-to-date
        self.assertIsNone(st["latest_version"])
    def test_hard_stop_failed_verification(self):
        exe = b"MZ-unsigned"
        sums = f"{hashlib.sha256(exe).hexdigest()}  {updater.ASSET_NAME}\n"
        info = updater.UpdateInfo(
            "0.2.0", "https://github.com/x/app.exe",
            "https://github.com/x/SHA256SUMS.txt")
        opener = fake_opener({"app.exe": exe, "SHA256SUMS.txt": sums})
        class R: stdout = "NotSigned\n"
        with tempfile.TemporaryDirectory() as td, \
                patch.object(updater, "REQUIRE_AUTHENTICODE", True):  # Stage 2
            path, report = updater.download_and_verify_report(
                info, Path(td), opener=opener, runner=lambda c: R())
            self.assertIsNone(path)
            self.assertEqual(report["state"], "verification_failed")
            self.assertIn("BLOCKED", report["message"])
            self.assertIn("will NOT be run", report["message"])
            self.assertFalse((Path(td) / updater.ASSET_NAME).exists())
    def test_verified_report_and_bad_host(self):
        exe = b"MZ-signed"
        sums = f"{hashlib.sha256(exe).hexdigest()}  {updater.ASSET_NAME}\n"
        info = updater.UpdateInfo(
            "0.2.0", "https://github.com/x/app.exe",
            "https://github.com/x/SHA256SUMS.txt")
        opener = fake_opener({"app.exe": exe, "SHA256SUMS.txt": sums})
        class R: stdout = "Valid\nCN=Someone\n"
        with tempfile.TemporaryDirectory() as td, \
                patch.object(updater, "REQUIRE_AUTHENTICODE", True):  # Stage 2
            path, report = updater.download_and_verify_report(
                info, Path(td), opener=opener, runner=lambda c: R())
            self.assertIsNotNone(path)
            self.assertEqual(report["state"], "verified")
            self.assertEqual(report["signature_status"], "Valid")
        bad = updater.UpdateInfo("0.2.0", "https://evil.example/app.exe",
                                 "https://github.com/x/SHA256SUMS.txt")
        with tempfile.TemporaryDirectory() as td, \
                patch.object(updater, "REQUIRE_AUTHENTICODE", True):  # Stage 2
            path, report = updater.download_and_verify_report(bad, Path(td))
            self.assertIsNone(path)
            self.assertIn("not an official GitHub", report["message"])
    def test_authenticode_detailed(self):
        class R: stdout = "HashMismatch\nCN=X\n"
        sig = updater.verify_authenticode_detailed(Path("x.exe"),
                                                   runner=lambda c: R())
        self.assertFalse(sig["valid"]); self.assertEqual(sig["status"], "HashMismatch")

if __name__ == "__main__":
    unittest.main()
