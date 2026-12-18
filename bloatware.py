"""Pre-installed bloatware detection/removal (1-click, safety-first).

Detect Appx packages + installed programs, match against curated
bloatware_db.json. Known bloat = tickable; ambiguous (security trials,
OEM utilities that may carry drivers/support) = report-only, never
pre-ticked or auto-removed; system-critical = never listed for removal.
Uninstall: Appx per-user Remove-AppxPackage (no admin); desktop
programs only via quiet uninstall string / msiexec product code,
otherwise report-only with manual guidance. GUI gates erase behind
confirmation + restore point (junk_cleaner.ensure_restore_point).
DB updates from our GitHub repo raw file, host-allowlisted, size-capped,
schema-validated, version-monotonic, Ed25519-signed when the manifest
public key is embedded (updater.MANIFEST_PUBLIC_KEY_HEX).
"""
from __future__ import annotations
import json, os, re, subprocess, sys, time, urllib.parse, urllib.request
from dataclasses import dataclass, field
from pathlib import Path

DB_URL = ("https://raw.githubusercontent.com/andresgastelo/"
          "magic-eraser-pc/main/bloatware_db.json")
MAX_DB_BYTES = 512 * 1024
DB_STALE_DAYS = 7
# Never remove: Windows shell/store/security/runtimes/drivers.
PROTECTED_PATTERNS = [
    r"Microsoft\.Windows\.", r"Microsoft\.StorePurchaseApp",
    r"Microsoft\.WindowsStore", r"Microsoft\.SecHealthUI",
    r"Microsoft\.Windows\.SecHealthUI", r"WindowsDefender",
    r"Microsoft\.NET", r"Microsoft\.VCLibs", r"Microsoft\.UI\.Xaml",
    r"Microsoft\.WindowsAppRuntime", r"Microsoft\.DesktopAppInstaller",
    r"Microsoft\.WindowsTerminal", r"Microsoft\.PowerShell",
    r"Realtek", r"Intel\(R\)", r"NVIDIA", r"AMD Software",
    r"Microsoft Visual C\+\+", r"Microsoft Edge$", r"WebView2",
    r"GamingServices", r"ArmouryCrate", r"Dolby", r"DesktopAppInstaller",
    r"Microsoft\.Windows\.ShellExperienceHost", r"StartMenuExperienceHost",
]
_protected = [re.compile(p, re.I) for p in PROTECTED_PATTERNS]

@dataclass
class BloatItem:
    name: str; display: str; source: str  # appx|program
    category: str; confidence: str        # known|ambiguous
    package: str = ""; uninstall: str = ""; publisher: str = ""
    @property
    def tickable(self): return self.confidence == "known"
    @property
    def report_only(self): return not self.tickable

def bundled_db_path():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "bloatware_db.json"

def cached_db_path():
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) if os.name == "nt" \
        else Path.home() / ".local" / "share"
    d = base / "Magic-Eraser"
    legacy = base / "PC-Junk-Cleaner-Antivirus"  # pre-rename folder
    if not d.exists() and legacy.exists():
        d = legacy
    d.mkdir(parents=True, exist_ok=True)
    return d / "bloatware_db.json"

def _validate_db(data):
    if not isinstance(data, dict) or not isinstance(data.get("version"), int):
        return None
    entries = data.get("entries")
    if not isinstance(entries, list) or len(entries) > 5000:
        return None
    for e in entries:
        if not isinstance(e, dict) or not e.get("pattern") or \
                e.get("confidence") not in ("known", "ambiguous"):
            return None
        try: re.compile(e["pattern"])
        except re.error: return None
    return data

def load_db(path=None):
    for p in ([Path(path)] if path else [cached_db_path(), bundled_db_path()]):
        try:
            db = _validate_db(json.loads(p.read_text(encoding="utf-8")))
            if db: return db
        except Exception:
            continue
    return {"version": 0, "entries": []}

def db_is_stale(path=None, now=None):
    p = Path(path) if path else cached_db_path()
    if not p.exists(): return True
    return ((now or time.time()) - p.stat().st_mtime) > DB_STALE_DAYS * 86400

def update_db(opener=None, dest=None, force=False):
    """Fetch signed DB from our repo if stale. Fail closed: keep old DB."""
    dest = Path(dest) if dest else cached_db_path()
    if not force and not db_is_stale(dest):
        return {"status": "current"}
    host = urllib.parse.urlparse(DB_URL).hostname
    if host != "raw.githubusercontent.com":
        return {"status": "refused-host"}
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(DB_URL, timeout=30) as r:
            raw = r.read(MAX_DB_BYTES + 1)
        if len(raw) > MAX_DB_BYTES:
            return {"status": "refused-oversize"}
        import updater
        if updater.MANIFEST_PUBLIC_KEY_HEX:
            with open_fn(DB_URL + ".sig", timeout=30) as r:
                sig = bytes.fromhex(r.read(4096).decode().strip())
            import ed25519
            if not ed25519.verify(bytes.fromhex(updater.MANIFEST_PUBLIC_KEY_HEX), raw, sig):
                return {"status": "refused-bad-signature"}
        db = _validate_db(json.loads(raw.decode("utf-8")))
        if db is None:
            return {"status": "refused-invalid"}
        if db["version"] < load_db(dest if dest.exists() else None)["version"]:
            return {"status": "refused-rollback"}
        tmp = dest.with_suffix(".tmp"); tmp.write_bytes(raw); tmp.replace(dest)
        return {"status": "updated", "version": db["version"]}
    except Exception as e:
        return {"status": "offline-kept-old", "error": str(e)}

def classify(name, db):
    """-> BloatItem fields or None. Protected always wins."""
    if any(p.search(name or "") for p in _protected):
        return None
    squashed = re.sub(r"[\s\-_]+", "", name or "")
    for e in db["entries"]:
        pat = re.sub(r"[\s\-_]+", "", e["pattern"])
        if re.search(pat, squashed, re.I) or re.search(e["pattern"], name or "", re.I):
            return e
    return None

def parse_appx_json(text, db):
    items = []
    try: rows = json.loads(text or "[]")
    except Exception: return items
    if isinstance(rows, dict): rows = [rows]
    for r in rows:
        name = str(r.get("Name", ""))
        if r.get("IsFramework") or r.get("IsResourcePackage") or \
                str(r.get("SignatureKind", "")).lower() == "system":
            continue
        e = classify(name, db)
        if e:
            items.append(BloatItem(name, e["name"], "appx", e.get("category",""),
                                   e["confidence"], package=str(r.get("PackageFullName","")),
                                   publisher=str(r.get("Publisher",""))))
    return items

def parse_programs(rows, db):
    items = []
    for r in rows:
        name = str(r.get("DisplayName", ""))
        if not name or r.get("SystemComponent") in (1, "1", True):
            continue
        e = classify(name, db)
        if e:
            items.append(BloatItem(name, e["name"], "program",
                                   e.get("category",""), e["confidence"],
                                   uninstall=str(r.get("QuietUninstallString")
                                                 or r.get("UninstallString") or ""),
                                   publisher=str(r.get("Publisher",""))))
    return items

def detect(db=None, runner=None, program_rows=None):
    """Windows: Get-AppxPackage (current user) + uninstall registry."""
    db = db or load_db()
    items = []
    if sys.platform == "win32" or runner:
        run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True,
                                                    text=True, timeout=120))
        try:
            r = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                     "Get-AppxPackage | Select-Object Name,PackageFullName,"
                     "Publisher,IsFramework,IsResourcePackage,SignatureKind "
                     "| ConvertTo-Json -Compress"])
            items += parse_appx_json(r.stdout, db)
        except Exception:
            pass
    if program_rows is None and sys.platform == "win32":
        program_rows = _registry_programs()
    items += parse_programs(program_rows or [], db)
    # de-dupe by display+source
    seen, out = set(), []
    for i in items:
        k = (i.display.lower(), i.source)
        if k not in seen: seen.add(k); out.append(i)
    return sorted(out, key=lambda i: (i.report_only, i.display.lower()))

def _registry_programs():
    rows = []
    try:
        import winreg
    except ImportError:
        return rows
    roots = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
             (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
             (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")]
    for hive, path in roots:
        try: key = winreg.OpenKey(hive, path)
        except OSError: continue
        for idx in range(winreg.QueryInfoKey(key)[0]):
            try:
                sub = winreg.OpenKey(key, winreg.EnumKey(key, idx))
                row = {}
                for f in ("DisplayName","Publisher","UninstallString",
                          "QuietUninstallString","SystemComponent"):
                    try: row[f] = winreg.QueryValueEx(sub, f)[0]
                    except OSError: pass
                rows.append(row)
            except OSError:
                continue
    return rows

_GUID = re.compile(r"\{[0-9A-Fa-f\-]{36}\}")
def uninstall_command(item):
    """Safe argv or None (report-only/manual). Never shell strings."""
    if not item.tickable:
        return None
    if item.source == "appx":
        if not re.fullmatch(r"[\w.\-]+", item.package or ""):
            return None
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                f"Remove-AppxPackage -Package '{item.package}'"]
    u = item.uninstall or ""
    m = _GUID.search(u)
    if "msiexec" in u.lower() and m:
        return ["msiexec", "/X", m.group(0), "/quiet", "/norestart"]
    # Quiet uninstall exe only: quoted path + silent flags, no shell metachars
    m = re.match(r'^"([^"]+\.exe)"\s+((?:/[\w\-]+ ?)*)$', u.strip(), re.I)
    if m and re.search(r"/(S|silent|quiet|verysilent)\b", m.group(2), re.I):
        exe = m.group(1).lower()
        trusted = ("\\program files\\", "\\program files (x86)\\",
                   "\\windows\\system32\\")
        if not any(t in exe for t in trusted):
            return None  # never run uninstallers from Temp/AppData (team)
        return [m.group(1)] + m.group(2).split()
    return None

def erase(items, runner=None, progress=None):
    """Uninstall ticked known items. Caller must confirm + restore point."""
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True,
                                                text=True, timeout=600))
    removed, skipped = [], []
    for item in items:
        cmd = uninstall_command(item)
        if cmd is None:
            skipped.append((item.display, "report-only/manual uninstall"))
            continue
        try:
            r = run(cmd)
            # 3010/1641 = success, reboot required (team consensus)
            ok = getattr(r, "returncode", 1) in (0, 3010, 1641)
        except Exception as e:
            ok, r = False, e
        (removed if ok else skipped).append(
            item.display if ok else (item.display, f"uninstall failed: {r}"))
        if progress: progress(item, ok)
        if not ok:
            break  # one-at-a-time, stop on failure (team consensus)
    return removed, skipped
