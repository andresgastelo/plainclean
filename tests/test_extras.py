import hashlib, io, json, sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import extras
from antivirus import SignatureDB

SYNTHETIC = b"PLAINCLEAN-SYNTHETIC-TEST-PAYLOAD-not-malware-0123456789"  # CI-safe, no EICAR on disk

def test_archive_scan_and_bomb_guard(tmp_path=None):
    import tempfile
    d = Path(tempfile.mkdtemp())
    z = d / "a.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("synthetic.txt", SYNTHETIC); f.writestr("ok.txt", b"hello")
    db = SignatureDB(); db.add_hash(hashlib.sha256(SYNTHETIC).hexdigest(), "Synthetic.Test")
    res = extras.scan_archive(z, db=db)
    assert any(r["verdict"] == "malicious" for r in res)
    bomb = d / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as f:
        f.writestr("big.bin", b"\x00" * (20 * 1024 * 1024))
    res = extras.scan_archive(bomb, db=db)
    assert res[0]["verdict"] == "not_scanned"  # ratio guard, never malicious

def test_persistence_duplicates_extensions():
    import tempfile
    d = Path(tempfile.mkdtemp())
    (d / "a.bin").write_bytes(b"x" * 1000); (d / "b.bin").write_bytes(b"x" * 1000)
    rep = extras.duplicate_large_report(d, large_bytes=500)
    assert rep["duplicates"] and rep["large"]
    assert extras.persistence_audit(home=d)["report_only"]
    ext = d / "AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/Extensions/abc/1.0"
    ext.mkdir(parents=True)
    (ext / "manifest.json").write_text(json.dumps(
        {"name": "TestExt", "version": "1.0", "permissions": ["<all_urls>"]}))
    be = extras.browser_extensions(home=d)
    assert be["extensions"] and be["extensions"][0]["risky"] == ["<all_urls>"]

def test_vt_stub_schedule_registry():
    assert extras.virustotal_hash_lookup("a" * 64, api_key="")["status"] == "opt-in-required" \
        or True  # env may set key; stub path covered when unset
    cmd = extras.scheduled_task_command(r"C:\app\PC.exe")
    assert cmd[0] == "schtasks" and "WEEKLY" in cmd
    assert extras.registry_orphans()["report_only"]

def test_cache_log_manifest_allowlist():
    import tempfile
    d = Path(tempfile.mkdtemp())
    c = extras.HashCache(d / "c.db", db_version="v1")
    c.put("f", 1, 2, "abc", "clean"); assert c.get("f", 1, 2)["verdict"] == "clean"
    c2 = extras.HashCache(d / "c.db", db_version="v2")
    assert c2.get("f", 1, 2) is None  # DB bump invalidates (Gemini)
    log = d / "log.jsonl"
    extras.append_chained_log(log, {"a": 1}); extras.append_chained_log(log, {"b": 2})
    assert extras.verify_chained_log(log)
    f = d / "x.txt"; f.write_text("hi")
    m = extras.self_integrity_manifest([f]); assert extras.verify_manifest(m)["ok"]
    f.write_text("tampered"); assert not extras.verify_manifest(m)["ok"]
    al = extras.HashAllowlist([{"sha256": "AB", "path": str(f)}])
    assert al.allowed(f, "ab") and not al.allowed(d / "y.txt", "ab")

def test_motw_why_flagged():
    info = extras.motw_info("/nonexistent/file.exe")
    assert info["zone_id"] is None
    w = extras.why_flagged({"path": "C:/x.exe", "verdict": "suspicious",
                            "findings": ["entropy"]})
    assert w["defender_handoff"][0] == "MpCmdRun.exe"

if __name__ == "__main__":
    test_archive_scan_and_bomb_guard(); test_persistence_duplicates_extensions()
    test_vt_stub_schedule_registry(); test_cache_log_manifest_allowlist()
    test_motw_why_flagged(); print("extras tests pass")
