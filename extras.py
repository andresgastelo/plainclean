#!/usr/bin/env python3
"""Team roadmap extras (Gemini + Claude + Alfred), stdlib only, report-first.

Everything here is report-only except explicit opt-ins (scheduled task
creation, VirusTotal hash lookup with the user's own API key). Nothing
auto-deletes, auto-removes persistence, or uploads files.
"""
import hashlib, io, json, os, re, sqlite3, tarfile, time, zipfile
from pathlib import Path

# --- Gemini #1: Mark-of-the-Web (Zone.Identifier) as risk multiplier ---
def motw_info(path):
    """Return {'zone_id': int|None, 'host_url': str|None} from ADS if present."""
    ads = str(path) + ":Zone.Identifier"
    try:
        text = Path(ads).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"zone_id": None, "host_url": None}
    zone = re.search(r"ZoneId=(\d+)", text)
    host = re.search(r"HostUrl=(.+)", text)
    return {"zone_id": int(zone.group(1)) if zone else None,
            "host_url": host.group(1).strip() if host else None}

# --- Gemini #9 / Alfred: bounded archive recursion (zip/tar), zip-bomb guard ---
MAX_ARCHIVE_MEMBERS = 2000
MAX_ARCHIVE_TOTAL = 512 * 1024 * 1024
MAX_ARCHIVE_RATIO = 100
def scan_archive(path, db=None, depth=0, max_depth=2):
    """Scan zip/tar members in-memory (never extract to disk).
    Returns list of dicts; limits hit -> verdict not_scanned, never malicious."""
    p = Path(path); out = []
    if depth > max_depth:
        return [{"path": str(p), "verdict": "not_scanned",
                 "findings": ["archive depth limit"]}]
    try:
        members = []
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                infos = z.infolist()
                total = sum(i.file_size for i in infos)
                comp = max(1, sum(i.compress_size for i in infos))
                if len(infos) > MAX_ARCHIVE_MEMBERS or total > MAX_ARCHIVE_TOTAL \
                        or total / comp > MAX_ARCHIVE_RATIO:
                    return [{"path": str(p), "verdict": "not_scanned",
                             "findings": [f"archive limit (members={len(infos)} "
                                          f"total={total} ratio={total/comp:.0f})"]}]
                members = [(i.filename, z.read(i)) for i in infos if not i.is_dir()]
        elif tarfile.is_tarfile(p):
            with tarfile.open(p) as t:
                infos = [m for m in t.getmembers() if m.isfile()]
                total = sum(m.size for m in infos)
                if len(infos) > MAX_ARCHIVE_MEMBERS or total > MAX_ARCHIVE_TOTAL:
                    return [{"path": str(p), "verdict": "not_scanned",
                             "findings": ["archive limit"]}]
                members = [(m.name, t.extractfile(m).read()) for m in infos]
        else:
            return [{"path": str(p), "verdict": "not_scanned",
                     "findings": ["not a supported archive"]}]
    except Exception as e:
        return [{"path": str(p), "verdict": "not_scanned",
                 "findings": [f"archive unreadable: {e}"]}]
    for name, data in members:
        verdict, findings = "clean", []
        sha = hashlib.sha256(data).hexdigest()
        if db is not None:
            hit = db.hashes.get(sha) or db.hashes.get(hashlib.md5(data).hexdigest())
            if hit:
                verdict, findings = "malicious", [f"signature: {hit}"]
            else:
                for pat, pname in db.patterns:
                    if pat in data:
                        verdict, findings = "malicious", [f"pattern: {pname}"]; break
        out.append({"path": f"{p}!{name}", "verdict": verdict,
                    "findings": findings, "sha256": sha, "size": len(data)})
        if name.lower().endswith((".zip", ".tar", ".tgz", ".tar.gz")) and depth < max_depth:
            tmp = io.BytesIO(data)
            # nested archives: only via temp in-memory zip check
            if zipfile.is_zipfile(tmp):
                out.append({"path": f"{p}!{name}", "verdict": "not_scanned",
                            "findings": ["nested archive present; scan extracted copy"]})
    return out

# --- Claude #9 / Alfred: persistence audit, report-only ---
def persistence_audit(home=None):
    home = Path(home or Path.home())
    items = []
    for label, folder in (
        ("user-startup", home / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"),
    ):
        if folder.is_dir():
            for e in sorted(folder.iterdir()):
                if e.name.lower() != "desktop.ini":
                    items.append({"source": label, "name": e.name, "target": str(e)})
    if os.name == "nt":
        try:
            import winreg
            for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"),
                                (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
                for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                            r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                    try:
                        with winreg.OpenKey(hive, sub) as k:
                            i = 0
                            while True:
                                try:
                                    n, v, _ = winreg.EnumValue(k, i); i += 1
                                except OSError:
                                    break
                                items.append({"source": f"{hname}\\{sub}",
                                              "name": n, "target": str(v)})
                    except OSError:
                        pass
        except ImportError:
            pass
    return {"report_only": True, "items": items,
            "note": "Never auto-removed; review changes, legitimate installers appear here."}

# --- Alfred: duplicate + large file finder (report) ---
def duplicate_large_report(root, large_bytes=500*1024*1024, max_files=20000):
    root = Path(root); by_size = {}; large = []; seen = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(dirpath, d))]
        for f in files:
            seen += 1
            if seen > max_files:
                break
            fp = Path(dirpath) / f
            try:
                if fp.is_symlink():
                    continue
                size = fp.stat().st_size
            except OSError:
                continue
            if size >= large_bytes:
                large.append({"path": str(fp), "size": size})
            if size > 0:
                by_size.setdefault(size, []).append(fp)
    dupes = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_hash = {}
        for fp in paths:
            try:
                h = hashlib.sha256(fp.read_bytes()).hexdigest()
            except OSError:
                continue
            by_hash.setdefault(h, []).append(str(fp))
        for h, ps in by_hash.items():
            if len(ps) > 1:
                dupes.append({"sha256": h, "size": size, "paths": ps,
                              "wasted_bytes": size * (len(ps) - 1)})
    return {"report_only": True, "large": sorted(large, key=lambda x: -x["size"]),
            "duplicates": sorted(dupes, key=lambda x: -x["wasted_bytes"])}

# --- Alfred: browser extension check (Brave/Chrome/Edge), report-only ---
RISKY_PERMS = {"<all_urls>", "webRequestBlocking", "nativeMessaging",
               "debugger", "management", "proxy"}
def browser_extensions(home=None):
    home = Path(home or Path.home())
    roots = {
        "Brave": home / "AppData/Local/BraveSoftware/Brave-Browser/User Data",
        "Chrome": home / "AppData/Local/Google/Chrome/User Data",
        "Edge": home / "AppData/Local/Microsoft/Edge/User Data",
    }
    out = []
    for browser, base in roots.items():
        if not base.is_dir():
            continue
        for manifest in base.glob("*/Extensions/*/*/manifest.json"):
            try:
                m = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            perms = set(m.get("permissions", [])) | set(m.get("host_permissions", []))
            risky = sorted(perms & RISKY_PERMS)
            out.append({"browser": browser, "name": m.get("name", "?"),
                        "version": m.get("version", "?"),
                        "permissions": sorted(perms), "risky": risky,
                        "path": str(manifest.parent)})
    return {"report_only": True, "extensions": out}

# --- Alfred: scheduled scan task (explicit opt-in only) ---
def scheduled_task_command(exe_path, time_hhmm="03:00", task_name="PC-Junk-Cleaner-Antivirus-Scan"):
    if not re.fullmatch(r"\d{2}:\d{2}", time_hhmm):
        raise ValueError("time must be HH:MM")
    return ["schtasks", "/Create", "/TN", task_name, "/SC", "WEEKLY",
            "/D", "SUN", "/ST", time_hhmm, "/TR",
            f'"{exe_path}" --scan "%USERPROFILE%\\Downloads" --json', "/F"]

# --- Claude #8 / Alfred: VirusTotal hash-only lookup, opt-in, user key ---
def virustotal_hash_lookup(sha256, api_key=None, opener=None):
    """Hash only, never uploads files. Requires user's own VT API key."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
        raise ValueError("sha256 required")
    key = api_key or os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return {"status": "opt-in-required",
                "note": "Set VIRUSTOTAL_API_KEY (your own key); hash-only, no file upload."}
    import urllib.request
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        headers={"x-apikey": key})
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=30) as r:
        data = json.loads(r.read().decode())
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"status": "ok", "sha256": sha256, "stats": stats}

# --- Alfred: registry orphan report (Uninstall keys, missing install dir) ---
def registry_orphans():
    if os.name != "nt":
        return {"report_only": True, "orphans": [], "note": "Windows only"}
    import winreg
    orphans = []
    for hive, hname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"),
                        (winreg.HKEY_CURRENT_USER, "HKCU")):
        for sub in (r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    i = 0
                    while True:
                        try:
                            name = winreg.EnumKey(k, i); i += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(k, name) as e:
                                disp = winreg.QueryValueEx(e, "DisplayName")[0]
                                loc = winreg.QueryValueEx(e, "InstallLocation")[0]
                        except OSError:
                            continue
                        if loc and not Path(loc).exists():
                            orphans.append({"hive": hname, "key": name,
                                            "display_name": disp, "install_location": loc})
            except OSError:
                pass
    return {"report_only": True, "orphans": orphans,
            "note": "Report only; never auto-delete registry keys."}

# --- Gemini #2: hash cache (sqlite3) invalidated by DB version ---
class HashCache:
    def __init__(self, path, db_version=""):
        self.db_version = db_version
        self.conn = sqlite3.connect(str(path))
        self.conn.execute("CREATE TABLE IF NOT EXISTS cache "
                          "(path TEXT, size INT, mtime_ns INT, dbver TEXT, "
                          "sha256 TEXT, verdict TEXT, PRIMARY KEY(path,size,mtime_ns,dbver))")
    def get(self, path, size, mtime_ns):
        row = self.conn.execute(
            "SELECT sha256, verdict FROM cache WHERE path=? AND size=? AND mtime_ns=? AND dbver=?",
            (str(path), size, mtime_ns, self.db_version)).fetchone()
        return {"sha256": row[0], "verdict": row[1]} if row else None
    def put(self, path, size, mtime_ns, sha256, verdict):
        self.conn.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?,?,?,?)",
                          (str(path), size, mtime_ns, self.db_version, sha256, verdict))
        self.conn.commit()
    def close(self):
        self.conn.close()

# --- Claude #5: tamper-evident hash-chained log ---
def append_chained_log(path, record):
    p = Path(path); prev = "0" * 64
    if p.exists() and p.stat().st_size:
        last = p.read_text(encoding="utf-8").strip().splitlines()[-1]
        prev = json.loads(last).get("chain", prev)
    entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "record": record, "prev": prev}
    entry["chain"] = hashlib.sha256(
        (prev + json.dumps(entry, sort_keys=True)).encode()).hexdigest()
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry["chain"]
def verify_chained_log(path):
    prev = "0" * 64
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        e = json.loads(line); chain = e.pop("chain")
        expect = hashlib.sha256((prev + json.dumps(e, sort_keys=True)).encode()).hexdigest()
        if e.get("prev") != prev or chain != expect:
            return False
        prev = chain
    return True

# --- Claude #2/#7: self-integrity manifest + hash allowlist ---
def self_integrity_manifest(files):
    return {str(f): hashlib.sha256(Path(f).read_bytes()).hexdigest()
            for f in files if Path(f).is_file()}
def verify_manifest(manifest):
    bad = []
    for f, h in manifest.items():
        try:
            actual = hashlib.sha256(Path(f).read_bytes()).hexdigest()
        except OSError:
            bad.append(f); continue
        if actual != h:
            bad.append(f)
    return {"ok": not bad, "mismatched": bad,
            "note": "Warn, do not hard-crash (Claude). Signed manifest needs release signing."}
class HashAllowlist:
    """Hash+path only, no wildcards/directory exclusions (Claude #7)."""
    def __init__(self, entries=None):
        self.entries = {(e["sha256"].lower(), str(Path(e["path"]).resolve()))
                        for e in (entries or [])}
    def allowed(self, path, sha256):
        return (sha256.lower(), str(Path(path).resolve())) in self.entries

# --- Gemini #8 / Claude #10: why-flagged + Defender handoff / coexistence ---
def defender_handoff_command(path):
    return ["MpCmdRun.exe", "-Scan", "-ScanType", "3", "-File", str(path)]
def why_flagged(finding):
    return {"path": finding.get("path"), "verdict": finding.get("verdict"),
            "triggers": finding.get("findings", []),
            "motw": motw_info(finding.get("path", "")),
            "defender_handoff": defender_handoff_command(finding.get("path", "")),
            "note": "Companion scanner; Defender remains primary. Never add exclusions for this app."}
