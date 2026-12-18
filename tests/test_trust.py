import hashlib, json, sys, time, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ed25519, trust, updater

class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector(self):
        seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        pk = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        sig = bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
        self.assertEqual(ed25519.public_key(seed), pk)
        self.assertTrue(ed25519.verify(pk, b'', sig))
        self.assertFalse(ed25519.verify(pk, b'x', sig))
        self.assertFalse(ed25519.verify(pk, b'', sig[:-1] + b'\x00'))

class TestManifest(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))
        self.pk = ed25519.public_key(self.seed).hex()
        self.m = {"version": "9.9.9", "asset": updater.ASSET_NAME,
                  "sha256": "a"*64, "size": 12345, "released": "2026-12-17"}
        self.data = json.dumps(self.m).encode()
        self.sig = ed25519.sign(self.seed, self.data).hex()
    def test_valid(self):
        with patch.object(updater, "MANIFEST_PUBLIC_KEY_HEX", self.pk):
            self.assertEqual(updater.verify_manifest(self.data, self.sig, "9.9.9")["size"], 12345)
    def test_tamper_rollback_oversize_wrong_asset(self):
        with patch.object(updater, "MANIFEST_PUBLIC_KEY_HEX", self.pk):
            self.assertIsNone(updater.verify_manifest(self.data+b" ", self.sig))
            for bad in ({"version":"0.0.1"}, {"size":10**12}, {"asset":"evil.exe"}, {"sha256":"zz"}):
                m = {**self.m, **bad}; d = json.dumps(m).encode()
                self.assertIsNone(updater.verify_manifest(d, ed25519.sign(self.seed, d).hex()))
    def test_no_key_inactive(self):
        with patch.object(updater, "MANIFEST_PUBLIC_KEY_HEX", ""):
            self.assertIsNone(updater.verify_manifest(self.data, self.sig))
    def test_owner_set(self):
        self.assertEqual(updater.GITHUB_OWNER, "andresgastelo")
        self.assertTrue(updater.is_configured())

class TestProtectionStatus(unittest.TestCase):
    def _st(self, age, installed=True, avail=True):
        db = {"files":[{"name":"daily.cvd","version":"1","signatures":10}],
              "age_hours":age,"total_signatures":10,"stale":age is None or age>24,
              "protection_available":avail}
        with patch("antivirus.db_status", return_value=db), \
             patch("antivirus.find_clamav_tools",
                   return_value={"installed":installed,"clamscan":"x","source":"bundled"}):
            return trust.protection_status(runner=lambda c: type("R",(),{"stdout":"ClamAV 1.5.5","stderr":""})())
    def test_states_never_fully_protected(self):
        self.assertEqual(self._st(1)["status"], "operational")
        self.assertEqual(self._st(30)["status"], "stale")
        self.assertEqual(self._st(100)["status"], "critical")
        self.assertEqual(self._st(1, installed=False)["status"], "unavailable")
        self.assertEqual(self._st(1, avail=False)["status"], "unavailable")
        for age in (1,30,100):
            st = self._st(age)
            self.assertFalse(st["fully_protected"])
            self.assertNotIn("fully protected", trust.protection_status_text(st).lower())
            self.assertIn("Not a replacement for Microsoft Defender", st["positioning"])
    def test_privilege_audit_no_blanket_admin(self):
        self.assertTrue(any("never" in p for _,p in trust.PRIVILEGE_AUDIT))
        self.assertFalse(any(p == "admin" for _,p in trust.PRIVILEGE_AUDIT))

if __name__ == "__main__":
    unittest.main()
