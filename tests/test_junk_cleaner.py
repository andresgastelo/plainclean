import os, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from junk_cleaner import Category, scan_category, apply_category, is_protected, fmt

NOW = time.time()
OLD = NOW - 200 * 86400

def make(p, data=b"x" * 100, mtime=OLD):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    os.utime(p, (mtime, mtime))
    return p

def test_scan_age_and_patterns(tmp_path):
    make(tmp_path / "Temp/old.tmp")
    make(tmp_path / "Temp/new.tmp", mtime=NOW)
    make(tmp_path / "CrashDumps/a.dmp")
    make(tmp_path / "CrashDumps/b.txt")
    c1 = scan_category(Category("user_temp", "t", [tmp_path / "Temp"], min_age_days=1), tmp_path, now=NOW)
    assert [p.name for p, _ in c1.files] == ["old.tmp"] and c1.total_bytes == 100
    c2 = scan_category(Category("crash_dumps", "c", [tmp_path / "CrashDumps"], patterns=(".dmp",)), tmp_path, now=NOW)
    assert [p.name for p, _ in c2.files] == ["a.dmp"]

def test_protected_never_scanned(tmp_path):
    make(tmp_path / "Documents/keep.txt")
    make(tmp_path / "Desktop/keep2.txt")
    c = scan_category(Category("x", "x", [tmp_path]), tmp_path, now=NOW)
    assert c.files == []
    assert is_protected(tmp_path / "Pictures/a.jpg", tmp_path)

def test_old_downloads(tmp_path):
    make(tmp_path / "Downloads/ancient.iso")
    make(tmp_path / "Downloads/fresh.iso", mtime=NOW - 10 * 86400)
    c = scan_category(Category("old_downloads", "d", [tmp_path / "Downloads"], min_age_days=90), tmp_path, now=NOW)
    assert [p.name for p, _ in c.files] == ["ancient.iso"]

def test_apply_requires_exact_confirmation(tmp_path):
    f = make(tmp_path / "Temp/old.tmp")
    c = scan_category(Category("user_temp", "t", [tmp_path / "Temp"]), tmp_path, now=NOW)
    log = tmp_path / "log.txt"
    assert apply_category(c, log, confirm=lambda _p: "yes") == (0, 0)
    assert f.exists()
    assert apply_category(c, log, confirm=lambda _p: "user_temp") == (1, 100)
    assert not f.exists() and "DELETED" in log.read_text(encoding="utf-8")

def test_thumb_cache_filter(tmp_path):
    make(tmp_path / "Explorer/thumbcache_32.db")
    make(tmp_path / "Explorer/other.db")
    c = scan_category(Category("thumb_cache", "t", [tmp_path / "Explorer"], patterns=(".db",)), tmp_path, now=NOW)
    assert [p.name for p, _ in c.files] == ["thumbcache_32.db"]

def test_fmt():
    assert fmt(500) == "500 B" and fmt(2048) == "2.0 KB"

def test_min_size_and_reparse_and_allowlist(tmp_path=None):
    import tempfile, os, time
    from pathlib import Path
    import junk_cleaner as jc
    with tempfile.TemporaryDirectory() as d:
        home = Path(d); root = home/"Temp"; root.mkdir()
        small = root/"a.tmp"; small.write_bytes(b"x"*10)
        big = root/"b.tmp"; big.write_bytes(b"x"*5000)
        old = time.time()-2*86400
        os.utime(small,(old,old)); os.utime(big,(old,old))
        link = root/"linkdir"
        try: link.symlink_to(home, target_is_directory=True)
        except OSError: pass
        cat = jc.Category("user_temp","t",[root],min_age_days=1)
        cat.min_size = 1000
        jc.scan_category(cat, home)
        names=[p.name for p,s in cat.files]
        assert names==["b.tmp"], names
        assert jc._inside(root/"b.tmp", root)
        assert not jc._inside(home/"Documents"/"x", root)
        # apply revalidation: file outside roots is skipped
        outside = home/"outside.tmp"; outside.write_bytes(b"x")
        cat2 = jc.Category("user_temp","t",[root]); cat2.files=[(outside,1)]; cat2.total_bytes=1
        deleted,_ = jc.apply_category(cat2, home/"log.txt", confirm=lambda _p:"user_temp", home=home)
        assert deleted==0 and outside.exists()

def test_chatgpt_skip_logic(tmp_path):
    import junk_cleaner as jc
    # unicode + long-ish name preserved
    f = make(tmp_path / "Temp/ünïcodé_ファイル.tmp")
    link = tmp_path / "Temp/link.tmp"
    try: link.symlink_to(f)
    except OSError: link = None
    c = scan_category(Category("user_temp","t",[tmp_path/"Temp"],min_age_days=1), tmp_path, now=NOW)
    assert [p.name for p,_ in c.files] == [f.name]
    if link: assert any(r == jc.SKIP_LINK for _,r in c.skipped)
    # changed since scan -> skipped, not deleted
    f.write_bytes(b"y"*200)
    log = tmp_path/"log.txt"
    assert apply_category(c, log, confirm=lambda _p:"user_temp", home=tmp_path) == (0,0)
    assert f.exists() and any(r == jc.SKIP_CHANGED for _,r in c.skipped)
    # cloud placeholder attribute detection
    assert jc._is_cloud_placeholder(0x400000) and jc._is_cloud_placeholder(0x1000)
    assert not jc._is_cloud_placeholder(0x20)
    # multi-user: root outside home skipped unless system category
    other = tmp_path.parent / "otheruser_temp"; other.mkdir(exist_ok=True)
    make(other/"x.tmp")
    c2 = scan_category(Category("user_temp","t",[other],min_age_days=1), tmp_path, now=NOW)
    assert c2.files == [] and any(r == jc.SKIP_OTHER_USER for _,r in c2.skipped)
    # huge flagging
    big = make(tmp_path/"Temp2/big.tmp", data=b"z"*1024)
    import junk_cleaner as jc2; old_huge = jc2.HUGE_BYTES; jc2.HUGE_BYTES = 512
    try:
        c3 = scan_category(Category("user_temp","t",[tmp_path/"Temp2"],min_age_days=1), tmp_path, now=NOW)
        assert c3.huge and c3.huge[0][0].name == "big.tmp"
    finally: jc2.HUGE_BYTES = old_huge
    # uncertain thumbcache item reported
    make(tmp_path/"Explorer/other.db")
    c4 = scan_category(Category("thumb_cache","t",[tmp_path/"Explorer"],patterns=(".db",)), tmp_path, now=NOW)
    assert any(r == jc.SKIP_UNCERTAIN for _,r in c4.skipped)

def test_checkbox_gui_logic(tmp_path):
    import junk_cleaner as jc
    f1 = make(tmp_path/"Temp/a.tmp"); f2 = make(tmp_path/"Downloads/old.iso")
    cats = [jc.scan_category(jc.Category("user_temp","User temp files",[tmp_path/"Temp"],min_age_days=1), tmp_path, now=NOW),
            jc.scan_category(jc.Category("old_downloads","Old Downloads (>90 days)",[tmp_path/"Downloads"],min_age_days=90), tmp_path, now=NOW),
            jc.Category("recycle_bin","Recycle Bin",[])]
    cats[2].total_bytes = 9999
    # safe pre-ticked; downloads + recycle bin never pre-ticked
    assert jc.default_ticked(cats) == {"user_temp"}
    chosen, items, total = jc.selection_summary(cats, {"user_temp","recycle_bin"})
    assert [c.key for c in chosen] == ["user_temp","recycle_bin"] and items == 1 and total == 100+9999
    text = jc.confirmation_text(cats, {"user_temp","recycle_bin"})
    assert "User temp files" in text and "RECYCLE BIN WARNING" in text and "Total:" in text
    assert "RECYCLE BIN" not in jc.confirmation_text(cats, {"user_temp"})
    # erase only ticked; recycle via injected fake; downloads untouched
    log = tmp_path/"log.txt"; seen=[]
    res = jc.erase_ticked(cats, {"user_temp","recycle_bin"}, log, home=tmp_path,
                          progress=lambda i,n,m: seen.append(m), empty_bin=lambda: True)
    assert not f1.exists() and f2.exists()
    assert res["user_temp"]["deleted"] == 1 and res["recycle_bin"]["emptied"] is True
    assert seen and "EMPTIED" in log.read_text(encoding="utf-8")
    # nothing ticked = nothing erased
    assert jc.erase_ticked(cats, set(), log, home=tmp_path, empty_bin=lambda: True) == {}
    assert f2.exists()

def test_report_only_never_deletes(tmp_path):
    import junk_cleaner as jc
    f = tmp_path / "hiberfil.sys"; f.write_bytes(b"x" * 1000)
    d = tmp_path / "Windows.old"; d.mkdir(); (d / "a.dll").write_bytes(b"y" * 500)
    cats = {c.key: c for c in jc.default_categories(tmp_path)}
    for key in ("hiberfil", "windows_old", "winsxs_dism", "reserved_storage", "restore_points"):
        assert cats[key].report_only and cats[key].admin_command
    cat = jc.Category("hiberfil", "H", [f, d], report_only=True,
                      admin_command="powercfg /hibernate off")
    jc.scan_category(cat, tmp_path)
    assert cat.total_bytes == 1500 and cat.files == []
    deleted, freed = jc.apply_category(cat, tmp_path / "log.txt",
                                       confirm=lambda p: "hiberfil", home=tmp_path)
    assert (deleted, freed) == (0, 0) and f.exists() and (d / "a.dll").exists()
    res = jc.erase_ticked([cat], {"hiberfil"}, tmp_path / "log.txt", home=tmp_path)
    assert res["hiberfil"]["report_only"] and f.exists()

def test_gpu_shader_cache_deletable(tmp_path):
    import junk_cleaner as jc, os, time
    cache = tmp_path / "AppData/Local/D3DSCache"; cache.mkdir(parents=True)
    f = cache / "shader.bin"; f.write_bytes(b"z" * 100)
    old = time.time() - 2 * 86400; os.utime(f, (old, old))
    cats = {c.key: c for c in jc.default_categories(tmp_path)}
    cat = cats["gpu_shader_cache"]; assert not cat.report_only
    jc.scan_category(cat, tmp_path)
    assert cat.total_bytes >= 100

def test_restore_point_mocked_subprocess():
    import junk_cleaner as jc
    calls = []
    class Proc:
        def __init__(self, rc, out="", err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err
    def ok_runner(cmd, **kw):
        calls.append(cmd); return Proc(0)
    ok, msg = jc.create_restore_point("PlainClean test",
                                      runner=ok_runner, platform="win32")
    assert ok and "created" in msg
    joined = " ".join(calls[0])
    assert "Checkpoint-Computer" in joined
    assert "PlainClean test" in joined
    assert "MODIFY_SETTINGS" in joined
    # default description carries timestamp prefix
    ok, _ = jc.create_restore_point(runner=ok_runner, platform="win32")
    assert "PlainClean 20" in " ".join(calls[-1])
    # admin failure -> graceful message, no raise
    ok, msg = jc.create_restore_point(
        runner=lambda c, **k: Proc(1, err="Access is denied."),
        platform="win32")
    assert not ok and "administrator" in msg
    # protection off / frequency hints
    ok, msg = jc.create_restore_point(
        runner=lambda c, **k: Proc(1, err="System Protection is disabled"),
        platform="win32")
    assert not ok and "System Protection" in msg
    ok, msg = jc.create_restore_point(
        runner=lambda c, **k: Proc(1, err="1440 minutes frequency"),
        platform="win32")
    assert not ok and "24 hours" in msg
    # runner exploding + non-Windows
    def boom(c, **k): raise OSError("no powershell")
    ok, msg = jc.create_restore_point(runner=boom, platform="win32")
    assert not ok
    ok, msg = jc.create_restore_point(runner=ok_runner, platform="linux")
    assert not ok and "Windows" in msg
    # plan + default resolution
    assert jc.restore_point_plan("both") == (True, True)
    assert jc.restore_point_plan("none") == (False, False)
    assert jc.resolve_restore_mode(None, True) == "before"
    assert jc.resolve_restore_mode(None, False) == "none"
    assert jc.resolve_restore_mode("after", True) == "after"

def test_restore_point_gates_erase(tmp_path):
    import junk_cleaner as jc
    f = make(tmp_path/"Temp/a.tmp")
    cats = [jc.scan_category(jc.Category("user_temp","User temp files",
            [tmp_path/"Temp"],min_age_days=1), tmp_path, now=NOW)]
    log = tmp_path/"log.txt"
    fail = lambda: (False, "Restore point was not created. admin")
    # user says no -> aborted, nothing deleted
    res = jc.erase_ticked(cats, {"user_temp"}, log, home=tmp_path,
                          restore_before=True, restore_ask=lambda m: False,
                          create_restore=fail)
    assert "_aborted" in res and f.exists()
    # required -> abort without asking
    asked = []
    res = jc.erase_ticked(cats, {"user_temp"}, log, home=tmp_path,
                          restore_before=True, restore_required=True,
                          restore_ask=lambda m: asked.append(m) or True,
                          create_restore=fail)
    assert "_aborted" in res and f.exists() and not asked
    # no ask callback -> never silently proceed
    res = jc.erase_ticked(cats, {"user_temp"}, log, home=tmp_path,
                          restore_before=True, create_restore=fail)
    assert "_aborted" in res and f.exists()
    # user explicitly chooses continue -> erases, logged
    order = []
    res = jc.erase_ticked(cats, {"user_temp"}, log, home=tmp_path,
                          restore_before=True, restore_after=True,
                          restore_ask=lambda m: True,
                          create_restore=lambda: (order.append(1), fail())[1])
    assert not f.exists() and len(order) == 2
    assert res["_restore_point_after"]["ok"] is False
    assert "SKIPPED_BY_USER_CHOICE" in log.read_text(encoding="utf-8")
    # success path both
    f2 = make(tmp_path/"Temp/b.tmp")
    cats = [jc.scan_category(jc.Category("user_temp","User temp files",
            [tmp_path/"Temp"],min_age_days=1), tmp_path, now=NOW)]
    res = jc.erase_ticked(cats, {"user_temp"}, log, home=tmp_path,
                          restore_before=True, restore_after=True,
                          create_restore=lambda: (True, "Restore point created: x"))
    assert not f2.exists()
    assert res["_restore_point_before"]["ok"] and res["_restore_point_after"]["ok"]
