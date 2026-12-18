import hashlib, io, json, sys, tarfile, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import antivirus as av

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

class TestAntivirus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.dir = Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()

    def test_eicar_detected(self):
        f = self.dir / "eicar.txt"; f.write_bytes(av.EICAR)
        v = av.scan_file(f, db=av.load_databases(self.dir))
        self.assertEqual(v.verdict, "malicious")

    def test_clean_file(self):
        f = self.dir / "notes.txt"; f.write_text("hello world, grocery list")
        self.assertEqual(av.scan_file(f, db=av.SignatureDB()).verdict, "clean")

    def test_fake_signature_and_pattern(self):
        f = self.dir / "evil.bin"; f.write_bytes(b"\x00" * 10 + b"BADPATTERN1234")
        db = av.SignatureDB()
        db.add_hash(hashlib.sha256(f.read_bytes()).hexdigest(), "Fake.Trojan")
        db.patterns.append((b"BADPATTERN1234", "Fake.Pattern"))
        v = av.scan_file(f, db=db)
        self.assertEqual(v.verdict, "malicious"); self.assertGreaterEqual(len(v.findings), 2)

    def test_cvd_load_and_checksum(self):
        h = hashlib.md5(b"x").hexdigest()
        cvd = make_cvd({"daily.hdb": f"{h}:1:Fake.MD5\n",
                        "daily.ndb": "Fake.Ndb:0:*:4241445041545445524e31323334\n"})
        p = self.dir / "daily.cvd"; p.write_bytes(cvd)
        db = av.SignatureDB(); av.load_cvd(p, db)
        self.assertIn(h, db.hashes); self.assertEqual(len(db.patterns), 1)
        bad = self.dir / "bad.cvd"; bad.write_bytes(cvd[:-10] + b"0123456789")
        with self.assertRaises(ValueError): av.load_cvd(bad, av.SignatureDB())

    def test_update_offline_graceful_and_verified(self):
        def boom(url): raise OSError("offline")
        r = av.update_databases(self.dir, opener=boom, force=True)
        self.assertEqual(r["status"], "failed-no-db")
        cvd = make_cvd({"daily.hdb": f"{hashlib.md5(b'x').hexdigest()}:1:F\n"})
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return cvd
        r = av.update_databases(self.dir, opener=lambda url: Resp(), force=True)
        self.assertEqual(r["status"], "updated"); self.assertTrue((self.dir / "daily.cvd").exists())
        r2 = av.update_databases(self.dir, opener=boom)  # fresh DB: no download
        self.assertEqual(r2["status"], "current")

    def test_heuristics(self):
        f = self.dir / "Invoice.pdf.exe"; f.write_bytes(b"MZ" + b"\x00" * 100)
        v = av.scan_file(f, db=av.SignatureDB())
        self.assertEqual(v.verdict, "suspicious")
        self.assertTrue(any("Double extension" in x for x in v.findings))
        self.assertGreater(av.entropy(bytes(range(256)) * 4), 7.9)

    def test_quarantine_and_restore(self):
        f = self.dir / "eicar.txt"; f.write_bytes(av.EICAR)
        q = av.quarantine(f, self.dir / "quar")
        self.assertFalse(f.exists()); self.assertTrue(q.exists())
        back = av.restore_quarantined(q)
        self.assertTrue(back.exists())

if __name__ == "__main__":
    unittest.main()

class TestClaudeAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.dir = Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def test_claude_db_dir_unsigned_refused_and_fail_closed(self):
        (self.dir / "evil.hdb").write_text("x:1:Evil\n")
        db = av.load_databases(self.dir)
        self.assertFalse(db.protection_available); self.assertTrue(db.errors)
    def test_claude_quarantine_toctou_and_xor(self):
        f = self.dir / "eicar.txt"; f.write_bytes(av.EICAR)
        with self.assertRaises(ValueError):
            av.quarantine(f, self.dir/"q", expected_sha256="0"*64)
        self.assertTrue(f.exists())
        q = av.quarantine(f, self.dir/"q", expected_sha256=hashlib.sha256(av.EICAR).hexdigest())
        self.assertRegex(q.name, r"^[0-9a-f]{32}\.quar$")
        self.assertNotIn(av.EICAR, q.read_bytes())
        back = av.restore_quarantined(q); self.assertEqual(back.read_bytes(), av.EICAR)
    def test_claude_restore_refuses_overwrite_and_bad_id(self):
        f = self.dir / "a.txt"; f.write_bytes(b"hello")
        q = av.quarantine(f, self.dir/"q")
        (self.dir / "a.txt").write_bytes(b"other")
        with self.assertRaises(FileExistsError): av.restore_quarantined(q)
        with self.assertRaises(ValueError): av.restore_quarantined(self.dir/".._evil.quar")
    def test_claude_not_scanned_states(self):
        big = self.dir / "big.bin"; big.write_bytes(b"x" * 10)
        import unittest.mock as mock
        with mock.patch.object(av, "MAX_SCAN_BYTES", 5):
            self.assertEqual(av.scan_file(big, db=av.SignatureDB()).verdict, "not_scanned")
        missing = av.scan_file(self.dir/"nope.bin", db=av.SignatureDB())
        self.assertEqual(missing.verdict, "not_scanned")
    def test_claude_rollback_refused(self):
        cvd_new = make_cvd({"daily.hdb": f"{hashlib.md5(b'x').hexdigest()}:1:F\n"})
        (self.dir/"daily.cvd").write_bytes(cvd_new)  # version 999
        old = cvd_new[:512].replace(b":999:", b":001:") + cvd_new[512:]
        class Resp:
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def read(self): return old
        r = av.update_databases(self.dir, opener=lambda url: Resp(), force=True)
        self.assertTrue(any("rollback" in e for e in r["errors"]))

class TestFreshClam(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.dir = Path(self.tmp.name)
        self.dbdir = self.dir / "db"; self.dbdir.mkdir()
    def tearDown(self): self.tmp.cleanup()
    def _fake_tools(self):
        bindir = self.dir / "ClamAV"; bindir.mkdir(exist_ok=True)
        for n in ("freshclam.exe", "clamscan.exe"):
            (bindir / n).write_bytes(b"MZ")
        return bindir
    def test_find_tools_install_path_then_path(self):
        bindir = self._fake_tools()
        tools = av.find_clamav_tools(which=lambda n: None, candidate_dirs=[bindir])
        self.assertTrue(tools["installed"])
        self.assertTrue(tools["freshclam"].endswith("freshclam.exe"))
        none = av.find_clamav_tools(which=lambda n: None, candidate_dirs=[self.dir/"nope"])
        self.assertFalse(none["installed"]); self.assertIsNone(none["freshclam"])
        self.assertEqual(none["install_url"], "https://www.clamav.net/downloads")
    def test_config_per_user_official_mirror_only(self):
        conf = av.write_freshclam_config(self.dbdir)
        text = conf.read_text()
        self.assertIn("DatabaseMirror database.clamav.net", text)
        self.assertIn(str(self.dbdir.resolve()), text)
        self.assertNotIn("\nExample", text)
        self.assertEqual(conf.parent, self.dbdir.parent)
    def test_parse_freshclam_output(self):
        out = ("main.cvd database is up to date (version: 62, sigs: 100)\n"
               "daily.cld updated (version: 27000, sigs: 200)\n"
               "ERROR: download failed\n")
        p = av.parse_freshclam_output(out)
        self.assertEqual(p["databases"]["daily.cld"]["version"], 27000)
        self.assertTrue(p["databases"]["daily.cld"]["updated"])
        self.assertEqual(len(p["errors"]), 1)
    def test_run_freshclam_absent_fail_closed(self):
        r = av.run_freshclam(self.dbdir, tools={"freshclam": None, "clamscan": None})
        self.assertEqual(r["status"], "clamav-not-installed")
        self.assertFalse(r["protection_available"])
        self.assertIn("clamav.net", r["guidance"])
    def test_run_freshclam_mocked_success_and_error(self):
        import subprocess as sp
        bindir = self._fake_tools()
        tools = av.find_clamav_tools(which=lambda n: None, candidate_dirs=[bindir])
        def ok_runner(cmd, **kw):
            self.assertEqual(kw.get("shell"), False)
            self.assertTrue(any(a.startswith("--config-file=") for a in cmd))
            self.assertTrue(any(a.startswith("--datadir=") for a in cmd))
            (self.dbdir / "daily.cvd").write_bytes(
                make_cvd({"daily.hdb": f"{hashlib.md5(b'x').hexdigest()}:1:F\n"}))
            return sp.CompletedProcess(cmd, 0, stdout=
                "daily.cvd updated (version: 999, sigs: 3)\n", stderr="")
        r = av.run_freshclam(self.dbdir, runner=ok_runner, tools=tools)
        self.assertEqual(r["status"], "updated"); self.assertTrue(r["protection_available"])
        self.assertEqual(r["db"]["files"][0]["version"], "999")
        def bad_runner(cmd, **kw):
            return sp.CompletedProcess(cmd, 52, stdout="", stderr="ERROR: mirror down")
        r2 = av.run_freshclam(self.dbdir, runner=bad_runner, tools=tools)
        self.assertEqual(r2["status"], "freshclam-error")
        self.assertFalse(r2["protection_available"])
        def slow_runner(cmd, **kw):
            raise sp.TimeoutExpired(cmd, kw.get("timeout", 1))
        r3 = av.run_freshclam(self.dbdir, runner=slow_runner, tools=tools)
        self.assertEqual(r3["status"], "freshclam-timeout")
        self.assertFalse(r3["protection_available"])
    def test_update_databases_uses_freshclam_not_direct(self):
        r = av.update_databases(self.dbdir, force=True,
                                tools={"freshclam": None, "clamscan": None})
        self.assertEqual(r["status"], "clamav-not-installed")
    def test_clamscan_rc_handling(self):
        import subprocess as sp
        bindir = self._fake_tools()
        tools = av.find_clamav_tools(which=lambda n: None, candidate_dirs=[bindir])
        (self.dbdir / "daily.cvd").write_bytes(
            make_cvd({"daily.hdb": f"{hashlib.md5(b'x').hexdigest()}:1:F\n"}))
        target = self.dir / "eicar.txt"; target.write_bytes(av.EICAR)
        def infected(cmd, **kw):
            self.assertIn("--", cmd)
            return sp.CompletedProcess(cmd, 1, stdout=(
                f"{target}: Eicar-Test-Signature FOUND\n"
                "----------- SCAN SUMMARY -----------\n"
                "Scanned files: 1\nInfected files: 1\nTotal errors: 0\n"), stderr="")
        results, meta = av.clamscan_paths([target], directory=self.dbdir,
                                          runner=infected, tools=tools)
        self.assertEqual(meta["status"], "infected")
        self.assertEqual(results[0].verdict, "malicious")
        self.assertEqual(results[0].sha256, hashlib.sha256(av.EICAR).hexdigest())
        def clean(cmd, **kw):
            return sp.CompletedProcess(cmd, 0, stdout=
                "Scanned files: 5\nInfected files: 0\nTotal errors: 0\n", stderr="")
        results, meta = av.clamscan_paths([self.dir], directory=self.dbdir,
                                          runner=clean, tools=tools)
        self.assertEqual(meta["status"], "clean"); self.assertTrue(meta["protection_available"])
        def error(cmd, **kw):
            return sp.CompletedProcess(cmd, 2, stdout=
                "Scanned files: 0\nTotal errors: 1\n", stderr="ERROR: DB corrupt")
        results, meta = av.clamscan_paths([self.dir], directory=self.dbdir,
                                          runner=error, tools=tools)
        self.assertEqual(meta["status"], "error")
        self.assertFalse(meta["protection_available"])  # never "clean"
        results, meta = av.clamscan_paths([self.dir], directory=self.dbdir,
            tools={"freshclam": None, "clamscan": None})
        self.assertEqual(meta["status"], "clamav-not-installed")
        self.assertFalse(meta["protection_available"])
    def test_cld_preferred_and_loaded(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:  # uncompressed = .cld
            data = f"{hashlib.md5(b'x').hexdigest()}:1:Fake.CLD\n".encode()
            info = tarfile.TarInfo("daily.hdb"); info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        body = buf.getvalue()
        # Real FreshClam .cld: MD5 field is "x", not a checksum.
        header = "ClamAV-VDB:1 Jan 2026:1000:1:90:x:x:y:1"
        (self.dbdir / "daily.cld").write_bytes(header.encode().ljust(512, b"\x00") + body)
        db = av.load_databases(self.dbdir)
        self.assertEqual(db.cvd_loaded, 1); self.assertTrue(db.protection_available)
        self.assertEqual(av.db_status(self.dbdir)["files"][0]["name"], "daily.cld")
    def test_unsigned_db_blocks_clamscan_and_freshclam(self):
        # Claude: clamscan --database=<dir> loads unsigned .hdb/.ndb, so
        # presence must fail closed for the real engine too, not just loader.
        bindir = self._fake_tools()
        tools = av.find_clamav_tools(which=lambda n: None, candidate_dirs=[bindir])
        (self.dbdir / "daily.cvd").write_bytes(
            make_cvd({"daily.hdb": f"{hashlib.md5(b'x').hexdigest()}:1:F\n"}))
        (self.dbdir / "evil.ndb").write_text("Evil:0:*:4141\n")
        self.assertFalse(av.db_status(self.dbdir)["protection_available"])
        self.assertEqual(av.db_status(self.dbdir)["unsigned_files"], ["evil.ndb"])
        def must_not_run(cmd, **kw): raise AssertionError("engine must not run")
        results, meta = av.clamscan_paths([self.dir], directory=self.dbdir,
                                          runner=must_not_run, tools=tools)
        self.assertFalse(meta["protection_available"])
        r = av.run_freshclam(self.dbdir, runner=must_not_run, tools=tools)
        self.assertEqual(r["status"], "unsigned-db-refused")
        self.assertFalse(r["protection_available"])
    def test_freshclam_rate_limited_rc0_not_success(self):
        # Gemini / ClamAV #965: freshclam exits 0 on CDN 429/403.
        import subprocess as sp
        bindir = self._fake_tools()
        tools = av.find_clamav_tools(which=lambda n: None, candidate_dirs=[bindir])
        def limited(cmd, **kw):
            return sp.CompletedProcess(cmd, 0, stdout="",
                stderr="WARNING: Your IP address is blocked (429 rate limit)")
        r = av.run_freshclam(self.dbdir, runner=limited, tools=tools)
        self.assertEqual(r["status"], "freshclam-rate-limited")
        self.assertFalse(r["protection_available"])  # no DB on disk
    def test_path_hit_planted_in_cwd_rejected(self):
        # Claude: a clamscan.exe planted in CWD/next to exe must not run.
        from unittest import mock
        planted = self.dir / "clamscan.exe"; planted.write_bytes(b"MZ")
        with mock.patch("os.getcwd", return_value=str(self.dir)):
            tools = av.find_clamav_tools(
                which=lambda n: str(planted) if "clamscan" in n else None,
                candidate_dirs=[self.dir / "nope"])
        self.assertIsNone(tools["clamscan"])
    def test_parse_freshclam_1x_output(self):
        p = av.parse_freshclam_output(
            "daily.cld is up-to-date (version: 27001, sigs: 123, "
            "f-level: 90, builder: clamav)\n"
            "main.cvd updated (version: 62, sigs: 456, f-level: 90)\n")
        self.assertEqual(p["databases"]["daily.cld"]["version"], 27001)
        self.assertFalse(p["databases"]["daily.cld"]["updated"])
        self.assertTrue(p["databases"]["main.cvd"]["updated"])
    def test_bundled_clamav_extraction_idempotent(self):
        src = self.dir / "vendor" / "clamav"
        (src / "certs").mkdir(parents=True)
        (src / "freshclam.exe").write_bytes(b"MZ-FC")
        (src / "clamscan.exe").write_bytes(b"MZ-CS")
        (src / "COPYING.txt").write_text("GPLv2")
        (src / "certs" / "clamav.crt").write_text("CERT")
        dst = self.dir / "extracted"
        out1 = av.ensure_bundled_clamav(src=src, dst=dst)
        self.assertEqual(out1, dst)
        self.assertTrue((dst / "freshclam.exe").is_file())
        self.assertTrue((dst / "COPYING.txt").is_file())
        self.assertTrue((dst / "certs" / "clamav.crt").is_file())
        self.assertTrue((dst / ".bundle-manifest.json").is_file())
        m1 = (dst / ".bundle-manifest.json").stat().st_mtime_ns
        out2 = av.ensure_bundled_clamav(src=src, dst=dst)
        self.assertEqual(out2, dst)
        self.assertEqual((dst / ".bundle-manifest.json").stat().st_mtime_ns, m1)
        (dst / "clamscan.exe").unlink()
        av.ensure_bundled_clamav(src=src, dst=dst)
        self.assertTrue((dst / "clamscan.exe").is_file())
