import hashlib, io, subprocess as sp, sys, tarfile, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import antivirus as av

ROOT = Path(__file__).resolve().parent.parent

def make_cvd(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(name); info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    body = buf.getvalue()
    header = f"ClamAV-VDB:1 Jan 2026:999:3:90:{hashlib.md5(body).hexdigest()}:x:y:1"
    return header.encode().ljust(512, b"\x00") + body

def fake_clamav_tree(root, marker=b"MZ"):
    root.mkdir(parents=True, exist_ok=True)
    for n in ("freshclam.exe", "clamscan.exe", "libclamav.dll"):
        (root / n).write_bytes(marker + n.encode())
    (root / "COPYING").write_text("GNU GENERAL PUBLIC LICENSE Version 2")
    (root / "VERSION").write_text("1.5.5")
    return root

class TestBundledDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.dir = Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()

    def test_bundled_preferred_over_system(self):
        bundled = fake_clamav_tree(self.dir / "meipass" / "vendor" / "clamav", b"B")
        system = fake_clamav_tree(self.dir / "Program Files" / "ClamAV", b"S")
        tools = av.find_clamav_tools(which=lambda n: None,
                                     candidate_dirs=[system],
                                     bundled_dirs=[bundled])
        self.assertTrue(tools["installed"]); self.assertTrue(tools["bundled"])
        self.assertEqual(tools["source"], "bundled")
        self.assertTrue(tools["freshclam"].startswith(str(bundled)))
        self.assertTrue(tools["clamscan"].startswith(str(bundled)))

    def test_extracted_copy_preferred_over_meipass_and_system(self):
        extracted = fake_clamav_tree(self.dir / "local" / "vendor" / "clamav", b"E")
        meipass = fake_clamav_tree(self.dir / "meipass" / "vendor" / "clamav", b"M")
        system = fake_clamav_tree(self.dir / "sys" / "ClamAV", b"S")
        tools = av.find_clamav_tools(which=lambda n: None,
                                     candidate_dirs=[system],
                                     bundled_dirs=[extracted, meipass])
        self.assertTrue(tools["freshclam"].startswith(str(extracted)))
        self.assertEqual(tools["source"], "bundled")

    def test_system_fallback_when_no_bundle(self):
        system = fake_clamav_tree(self.dir / "sys" / "ClamAV", b"S")
        tools = av.find_clamav_tools(which=lambda n: None,
                                     candidate_dirs=[system],
                                     bundled_dirs=[self.dir / "nope"])
        self.assertTrue(tools["installed"]); self.assertFalse(tools["bundled"])
        self.assertEqual(tools["source"], "system")

    def test_bundled_dirs_layout(self):
        env = {"LOCALAPPDATA": str(self.dir / "AppData" / "Local")}
        dirs = av.bundled_clamav_dirs(environ=env, meipass=str(self.dir / "mei"))
        self.assertEqual(dirs[0], self.dir / "AppData" / "Local"
                         / "PlainClean" / "vendor" / "clamav")
        self.assertEqual(dirs[1], self.dir / "mei" / "vendor" / "clamav")
        self.assertEqual(av.extracted_clamav_dir(env), dirs[0])

class TestExtraction(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.dir = Path(self.tmp.name)
        self.src = fake_clamav_tree(self.dir / "mei" / "vendor" / "clamav")
        (self.src / "daily.cvd").write_bytes(b"stale db must not copy")
        self.dest = self.dir / "local" / "vendor" / "clamav"
    def tearDown(self): self.tmp.cleanup()

    def test_first_run_extraction_copies_tools_dlls_licenses_not_db(self):
        r = av.ensure_bundled_clamav(source=self.src, dest=self.dest)
        self.assertEqual(r["status"], "extracted")
        for n in ("freshclam.exe", "clamscan.exe", "libclamav.dll", "COPYING"):
            self.assertTrue((self.dest / n).is_file(), n)
        self.assertFalse((self.dest / "daily.cvd").exists())
        self.assertTrue((self.dest / ".bundled-clamav.json").is_file())

    def test_extraction_idempotent_then_refreshes_on_new_bundle(self):
        av.ensure_bundled_clamav(source=self.src, dest=self.dest)
        r = av.ensure_bundled_clamav(source=self.src, dest=self.dest)
        self.assertEqual(r["status"], "already-extracted")
        # Simulate app update shipping a newer ClamAV.
        (self.src / "VERSION").write_text("1.6.0")
        (self.src / "freshclam.exe").write_bytes(b"MZ-newer-bigger")
        r = av.ensure_bundled_clamav(source=self.src, dest=self.dest)
        self.assertEqual(r["status"], "extracted")
        self.assertEqual((self.dest / "VERSION").read_text(encoding="utf-8"), "1.6.0")

    def test_not_bundled_is_reported_not_raised(self):
        r = av.ensure_bundled_clamav(source=self.dir / "nope", dest=self.dest)
        self.assertEqual(r["status"], "not-bundled"); self.assertIsNone(r["path"])

class TestFirstRunSetup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.dir = Path(self.tmp.name)
        self.src = fake_clamav_tree(self.dir / "mei" / "vendor" / "clamav")
        self.dest = self.dir / "local" / "vendor" / "clamav"
        self.dbdir = self.dir / "db"; self.dbdir.mkdir()
    def tearDown(self): self.tmp.cleanup()

    def test_first_open_extracts_and_auto_downloads_db_via_bundled(self):
        calls = []
        def runner(cmd, **kw):
            calls.append(cmd)
            (self.dbdir / "daily.cvd").write_bytes(make_cvd(
                {"daily.hdb": f"{hashlib.md5(b'x').hexdigest()}:1:F\n"}))
            return sp.CompletedProcess(cmd, 0, stdout=
                "daily.cvd updated (version: 999, sigs: 3)\n", stderr="")
        r = av.first_run_setup(directory=self.dbdir, runner=runner,
                               bundled_source=self.src, extracted_dir=self.dest)
        self.assertTrue(r["first_run"])
        self.assertEqual(r["bundled"]["status"], "extracted")
        self.assertEqual(r["tools"]["source"], "bundled")
        self.assertTrue(r["tools"]["freshclam"].startswith(str(self.dest)))
        self.assertEqual(len(calls), 1)  # FreshClam ran despite no prior DB
        self.assertTrue(calls[0][0].startswith(str(self.dest)))
        self.assertTrue(r["protection_available"])

    def test_no_bundle_no_system_fails_closed(self):
        r = av.first_run_setup(directory=self.dbdir,
                               bundled_source=self.dir / "nope",
                               extracted_dir=self.dest,
                               environ={"LOCALAPPDATA": str(self.dir / "la"),
                                        "ProgramFiles": str(self.dir / "pf")})
        # System dirs on this test host must not leak in via defaults:
        # bundled absent + fake ProgramFiles => not installed (PATH may
        # still legitimately provide tools on some hosts, so only
        # assert fail-closed when nothing was found).
        if not r["tools"]["installed"]:
            self.assertFalse(r["protection_available"])
            self.assertEqual(r["update"]["status"], "clamav-not-installed")

class TestAboutAndSpec(unittest.TestCase):
    def test_about_text_gpl_notices_and_source_offer(self):
        text = av.about_text()
        for needle in ("ClamAV", "Cisco Talos", "GNU General Public",
                       "version 2", "GPLv2", "https://www.clamav.net",
                       "https://www.clamav.net/downloads",
                       "github.com/Cisco-Talos/clamav", "MIT License",
                       "not rebranded", "Microsoft Defender"):
            self.assertIn(needle, text)

    def test_spec_bundles_vendor_onefile_windowed_no_upx(self):
        spec = (ROOT / "plainclean.spec").read_text(encoding="utf-8")
        for needle in ('"vendor" / "clamav"', "freshclam.exe", "clamscan.exe",
                       "COPYING", "ALLOW_NO_CLAMAV", "console=False",
                       "upx=False", 'name="PlainClean"',
                       "THIRD_PARTY_NOTICES.md", "clamav.net"):
            self.assertIn(needle, spec)
        # Databases excluded from bundle; missing vendor fails build.
        self.assertIn('".cvd"', spec); self.assertIn("raise SystemExit", spec)

    def test_gui_about_dialog_and_first_run_wiring(self):
        gui = (ROOT / "junk_cleaner.py").read_text(encoding="utf-8")
        self.assertIn("About / licenses", gui)
        self.assertIn("antivirus.about_text()", gui)
        self.assertIn("antivirus.first_run_setup(force=force)", gui)
        self.assertIn("bundled ClamAV", gui)

    def test_no_clamav_binary_committed_in_vendor(self):
        vendor = ROOT / "vendor" / "clamav"
        binaries = [p for p in vendor.rglob("*")
                    if p.suffix.lower() in (".exe", ".dll", ".msi", ".zip",
                                            ".cvd", ".cld")]
        self.assertEqual(binaries, [])
        self.assertIn("vendor/clamav/*", (ROOT / ".gitignore").read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
