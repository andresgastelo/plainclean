import json, sys, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bloatware, ed25519, updater

DB = bloatware.load_db()
class T(unittest.TestCase):
    def test_db_valid(self):
        self.assertGreaterEqual(len(DB["entries"]), 40)
    def test_appx_known_ambiguous_protected_system(self):
        rows = json.dumps([
            {"Name":"king.com.CandyCrushSaga","PackageFullName":"king.com.CandyCrushSaga_1.0_x64__abc"},
            {"Name":"NortonSecurity","PackageFullName":"NortonSecurity_1_x64__x"},
            {"Name":"Microsoft.WindowsStore","PackageFullName":"Microsoft.WindowsStore_1_x64__x"},
            {"Name":"Microsoft.VCLibs.140.00","PackageFullName":"x","IsFramework":True},
            {"Name":"SomeRandomApp","PackageFullName":"y"}])
        items = bloatware.parse_appx_json(rows, DB)
        by = {i.display: i for i in items}
        self.assertTrue(by["Candy Crush Saga"].tickable)
        self.assertTrue(by["Norton (trial)"].report_only)
        self.assertEqual(len(items), 2)
    def test_programs_and_uninstall_safety(self):
        rows = [
            {"DisplayName":"WildTangent Games","UninstallString":'"C:\\Program Files\\WT\\unins.exe" /S'},
            {"DisplayName":"McAfee LiveSafe","UninstallString":"msiexec /X {11111111-2222-3333-4444-555555555555}"},
            {"DisplayName":"HP JumpStart","UninstallString":"C:\\HP\\setup.exe"},
            {"DisplayName":"Microsoft Visual C++ 2015 Redistributable","UninstallString":"msiexec /X {x}"},
            {"DisplayName":"Candy Crush","SystemComponent":1}]
        items = bloatware.parse_programs(rows, DB)
        self.assertEqual(len(items), 3)
        cmds = {i.display: bloatware.uninstall_command(i) for i in items}
        self.assertEqual(cmds["WildTangent games"][1], "/S")
        self.assertIsNone(cmds["McAfee (trial)"])       # ambiguous: never
        self.assertIsNone(cmds["HP JumpStart"])          # no quiet string: manual
    def test_appx_command_injection_refused(self):
        it = bloatware.BloatItem("x","x","appx","game","known",package="a';evil")
        self.assertIsNone(bloatware.uninstall_command(it))
    def test_erase_mock(self):
        it = bloatware.BloatItem("x","Candy","appx","game","known",package="Pkg_1_x64__a")
        amb = bloatware.BloatItem("y","Norton","appx","trial","ambiguous",package="N_1")
        removed, skipped = bloatware.erase([it, amb],
            runner=lambda c: type("R",(),{"returncode":0})())
        self.assertEqual(removed, ["Candy"]); self.assertEqual(len(skipped), 1)
    def test_db_update_signed_and_rollback(self):
        import tempfile
        seed = bytes(range(32)); pk = ed25519.public_key(seed).hex()
        new = json.dumps({"version": 99, "entries": DB["entries"]}).encode()
        sig = ed25519.sign(seed, new).hex().encode()
        class Resp:
            def __init__(s,d): s.d=d
            def read(s,n=-1): return s.d
            def __enter__(s): return s
            def __exit__(s,*a): pass
        def opener(url, timeout=0):
            return Resp(sig if url.endswith(".sig") else new)
        with tempfile.TemporaryDirectory() as td, \
             patch.object(updater, "MANIFEST_PUBLIC_KEY_HEX", pk):
            dest = Path(td)/"bloatware_db.json"
            self.assertEqual(bloatware.update_db(opener, dest, force=True)["status"], "updated")
            # tampered sig refused
            bad = lambda url, timeout=0: Resp(b"00"*64 if url.endswith(".sig") else new)
            self.assertEqual(bloatware.update_db(bad, dest, force=True)["status"],
                             "refused-bad-signature")
if __name__ == "__main__":
    unittest.main()
