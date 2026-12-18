#!/usr/bin/env python3
"""Open-source second-opinion antivirus scanner (stdlib only).

Honest scope: hash signatures + built-in YARA-like pattern rules + PE/entropy
heuristics + suspicious-location checks. Virus-database updates go through
the official FreshClam client. The all-in-one build bundles an unmodified
vendor copy of ClamAV (GPLv2, by Cisco Talos; separate process, never
linked or rebranded - see THIRD_PARTY_NOTICES.md / about_text()) under
vendor/clamav, detected BEFORE any system ClamAV install; first run
extracts it to a stable per-user folder and FreshClam auto-downloads the
database. The ClamAV CDN rejects direct non-FreshClam downloads with
HTTP 403, and FreshClam/engine verification is the real integrity
control (Claude C1). If no bundled or system ClamAV exists we fail
closed ("Protection unavailable") and point to the official clamav.net
download; unofficial mirrors are never used.
This is NOT a replacement for Microsoft Defender: no real-time monitoring.
Malware is quarantined, never auto-deleted.
"""
import argparse, hashlib, io, json, math, os, re, shutil, stat, struct
import subprocess, sys, uuid
import tarfile, time, urllib.request
from dataclasses import dataclass, field
from pathlib import Path

CLAMAV_MIRROR = "https://database.clamav.net"
CLAMAV_DOWNLOAD_URL = "https://www.clamav.net/downloads"
CLAMAV_SOURCE_URL = "https://www.clamav.net"
CLAMAV_SOURCE_REPO_URL = "https://github.com/Cisco-Talos/clamav"
CLAMAV_GPL_URL = "https://www.gnu.org/licenses/old-licenses/gpl-2.0.html"
APP_NAME = "Magic Eraser for PC"
TRADEMARK_DISCLAIMER = (
    "Magic Eraser for PC is an independent open-source project. "
    "It is not affiliated with, sponsored by, or endorsed by "
    "The Procter & Gamble Company (P&G). MAGIC ERASER and "
    "MR. CLEAN are trademarks of P&G; this software is not a "
    "P&G product.")
APP_DATA_DIRNAME = "Magic-Eraser"
# Pre-rename data folder: kept in use if it already exists (and the
# new one does not), so quarantine/DB are never orphaned by renaming.
LEGACY_APP_DATA_DIRNAME = "PC-Junk-Cleaner-Antivirus"

def _app_data_dir(base):
    new = Path(base) / APP_DATA_DIRNAME
    legacy = Path(base) / LEGACY_APP_DATA_DIRNAME
    if not new.exists() and legacy.exists():
        return legacy
    return new
CVD_FILES = ("main.cvd", "daily.cvd", "bytecode.cvd")
MAX_SCAN_BYTES = 64 * 1024 * 1024
# EICAR harmless test string, assembled to avoid flagging this source file.
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

def app_dir():
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))

def db_dir():
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) if os.name == "nt" else Path.home() / ".local" / "share"
    d = _app_data_dir(base) / "db"
    d.mkdir(parents=True, exist_ok=True)
    return d

def quarantine_dir():
    d = db_dir().parent / "quarantine"
    d.mkdir(parents=True, exist_ok=True)
    return d

# ---------------- signature database ----------------
@dataclass
class SignatureDB:
    hashes: dict = field(default_factory=dict)      # hash -> name (md5/sha1/sha256)
    patterns: list = field(default_factory=list)    # (bytes, name)
    sources: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    cvd_loaded: int = 0
    @property
    def protection_available(self):
        # Claude C2 fail-closed: no/corrupt DB is never "0 threats".
        return self.cvd_loaded > 0 and not self.errors

    def add_hash(self, h, name):
        self.hashes[h.strip().lower()] = name

def parse_cvd_header(data):
    """CVD: 512-byte header 'ClamAV-VDB:<time>:<ver>:<sigs>:<flevel>:<md5>:...'"""
    if len(data) < 512 or not data.startswith(b"ClamAV-VDB:"):
        raise ValueError("not a CVD file")
    header = data[:512].split(b"\x00")[0].decode("ascii", "replace")
    parts = header.split(":")
    info = {"header": header, "version": parts[2] if len(parts) > 2 else "?",
            "signatures": parts[3] if len(parts) > 3 else "?",
            "md5": parts[5].lower() if len(parts) > 5 else ""}
    actual = hashlib.md5(data[512:]).hexdigest()
    info["md5_ok"] = bool(info["md5"]) and actual == info["md5"]
    return info

def load_cvd(path, db):
    data = Path(path).read_bytes()
    info = parse_cvd_header(data)
    # Antigravity CRITICAL: real FreshClam scripted-update .cld headers put
    # "x" (not an MD5) in the MD5 field; integrity there is FreshClam
    # TestDatabases + engine verification, not this checksum.
    is_real_cld = Path(path).suffix.lower() == ".cld" and info["md5"] == "x"
    if not info["md5_ok"] and not is_real_cld:
        raise ValueError(f"{path}: CVD checksum mismatch, refusing to load")
    # CVD bodies are gzipped tar; FreshClam scripted updates produce .cld
    # (uncompressed tar). r:* handles both.
    with tarfile.open(fileobj=io.BytesIO(data[512:]), mode="r:*") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            ext = Path(m.name).suffix.lower()
            if ext not in (".hdb", ".hsb", ".ndb"):
                continue
            text = tar.extractfile(m).read().decode("utf-8", "replace")
            for line in text.splitlines():
                f = line.strip().split(":")
                if ext in (".hdb", ".hsb") and len(f) >= 3:
                    db.add_hash(f[0], f[2])
                elif ext == ".ndb" and len(f) >= 4:
                    pat = f[3]
                    # only literal hex patterns (skip wildcards/anchors we can't honour)
                    if re.fullmatch(r"[0-9a-fA-F]{16,}", pat):
                        db.patterns.append((bytes.fromhex(pat), f[0]))
    db.sources.append(f"{Path(path).name} v{info['version']} ({info['signatures']} sigs)")
    return info

ALLOWED_DB_FILES = {n for n in CVD_FILES} | {n.replace(".cvd", ".cld") for n in CVD_FILES}
UNSIGNED_SIG_EXTS = (".hdb", ".hsb", ".ndb", ".ldb", ".cdb", ".fp", ".sfp")
def unsigned_db_files(directory=None):
    """Unsigned local signature files in the DB dir (Claude critical check):
    clamscan --database=<dir> would load these, so their presence must fail
    closed everywhere, not only in the built-in loader."""
    d = Path(directory) if directory else db_dir()
    if not d.exists():
        return []
    return sorted(e.name for e in d.iterdir()
                  if e.is_file() and e.suffix.lower() in UNSIGNED_SIG_EXTS)
def load_databases(directory=None):
    db = SignatureDB()
    db.add_hash(hashlib.md5(EICAR).hexdigest(), "EICAR-Test-File")
    db.add_hash(hashlib.sha256(EICAR).hexdigest(), "EICAR-Test-File")
    d = Path(directory) if directory else db_dir()
    # Claude C1: unsigned local signature files in DB dir are a trust-root
    # hole; refuse anything except official CVD/CLD containers.
    for name in unsigned_db_files(d):
        db.errors.append(f"Unexpected unsigned signature file in DB dir: {name}")
    for name in CVD_FILES:
        # FreshClam may leave daily.cld (scripted/incremental) instead of or
        # newer than daily.cvd; prefer the .cld when both exist.
        cld = d / name.replace(".cvd", ".cld")
        p = cld if cld.exists() else d / name
        if p.exists():
            try:
                load_cvd(p, db); db.cvd_loaded += 1
            except Exception as e:
                db.errors.append(f"{p.name}: NOT loaded ({e})")
                db.sources.append(f"{p.name}: NOT loaded ({e})")
    if db.cvd_loaded == 0:
        db.sources.append("No ClamAV database loaded (built-in rules only)")
    return db

def _db_files(d):
    """Existing DB containers, .cld preferred over .cvd per database."""
    out = []
    for name in CVD_FILES:
        cld = d / name.replace(".cvd", ".cld")
        p = cld if cld.exists() else d / name
        if p.exists():
            out.append(p)
    return out

def db_age_hours(directory=None):
    d = Path(directory) if directory else db_dir()
    times = [p.stat().st_mtime for p in _db_files(d)]
    if not times:
        return None
    return (time.time() - min(times)) / 3600

def db_status(directory=None):
    """Age/version/signature counts for UI; fail-closed if no DB loaded."""
    d = Path(directory) if directory else db_dir()
    files, total_sigs = [], 0
    for p in _db_files(d):
        entry = {"name": p.name, "version": None, "signatures": None,
                 "age_hours": round((time.time() - p.stat().st_mtime) / 3600, 1)}
        try:
            # Header MD5 covers the body; parse header fields only here
            # (full verification happens in load_cvd / by FreshClam).
            head = p.read_bytes()[:512]
            if head.startswith(b"ClamAV-VDB:"):
                parts = head.split(b"\x00")[0].decode("ascii", "replace").split(":")
                entry["version"] = parts[2] if len(parts) > 2 else None
                entry["signatures"] = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else None
                if entry["signatures"]:
                    total_sigs += entry["signatures"]
        except Exception:
            pass
        files.append(entry)
    age = db_age_hours(d)
    unsigned = unsigned_db_files(d)
    return {"files": files, "age_hours": None if age is None else round(age, 1),
            "total_signatures": total_sigs,
            "stale": age is None or age > 24,
            "unsigned_files": unsigned,
            # Fail closed if unsigned sigs sit in the DB dir (clamscan
            # --database=<dir> would load them) or a DB header is corrupt
            # (Antigravity critical: corrupt <24h .cvd reported "current").
            "protection_available": (bool(files) and not unsigned
                and all(f["version"] for f in files))}


# ---------------- bundled ClamAV (all-in-one single-file build) ----------------
# The PyInstaller spec (magic-eraser.spec) embeds an
# unmodified official ClamAV for Windows tree at vendor/clamav inside
# the one-file exe, so users need no installer steps. At runtime that
# tree appears under sys._MEIPASS (a temp dir deleted on exit, with a
# different path every launch), so first run extracts a stable copy to
# %LOCALAPPDATA%\Magic-Eraser\vendor\clamav and that
# copy is preferred thereafter. Bundled tools are always preferred
# over a system ClamAV install: the bundled version is the one this
# build was tested/shipped with, and it works on PCs with no ClamAV.
# ClamAV remains a separate GPLv2 program by Cisco Talos, run only as
# a subprocess; see about_text() / THIRD_PARTY_NOTICES.md.

def _local_appdata(environ=None):
    env = environ if environ is not None else os.environ
    if env.get("LOCALAPPDATA"):
        return Path(env["LOCALAPPDATA"])
    return Path.home() / ".local" / "share" if os.name != "nt" else Path.home()

def extracted_clamav_dir(environ=None):
    """Stable per-user home of the extracted bundled ClamAV copy."""
    return _app_data_dir(_local_appdata(environ)) / "vendor" / "clamav"

def bundled_clamav_source_dirs(environ=None, meipass=None):
    """Where the shipped vendor tree may live, most-trusted first:
    PyInstaller _MEIPASS, next to the exe (onedir), next to the source
    (dev runs). The extracted copy is handled separately."""
    dirs = []
    mp = meipass if meipass is not None else getattr(sys, "_MEIPASS", None)
    if mp:
        dirs.append(Path(mp) / "vendor" / "clamav")
    try:
        dirs.append(Path(sys.executable).resolve().parent / "vendor" / "clamav")
    except Exception:
        pass
    dirs.append(Path(__file__).resolve().parent / "vendor" / "clamav")
    seen, out = set(), []
    for d in dirs:
        k = str(d).lower()
        if k not in seen:
            seen.add(k); out.append(d)
    return out

def _dir_has_clamav_tools(d):
    d = Path(d)
    return any((d / f"{n}{ext}").is_file()
               for n in ("freshclam", "clamscan") for ext in (".exe", ""))

def bundled_clamav_dirs(environ=None, meipass=None, extracted_dir=None):
    """All bundled locations in detection order: extracted stable copy
    first, then the shipped vendor tree(s). All before system dirs."""
    ext = Path(extracted_dir) if extracted_dir else extracted_clamav_dir(environ)
    return [ext] + bundled_clamav_source_dirs(environ, meipass)

def _bundled_fingerprint(source):
    """Cheap identity of a vendor tree: tool/DLL names+sizes and any
    VERSION file. Detects a newer bundled ClamAV after an app update
    so the extracted copy is refreshed instead of going stale."""
    source = Path(source)
    parts = []
    for f in sorted(source.rglob("*")):
        if f.is_file() and f.suffix.lower() in (".exe", ".dll"):
            parts.append(f"{f.relative_to(source)}:{f.stat().st_size}")
    for name in ("VERSION", "clamav-version.txt", "version.txt"):
        vf = source / name
        if vf.is_file():
            parts.append(f"{name}={vf.read_text(errors='replace').strip()}")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()

def ensure_bundled_clamav(source=None, dest=None, environ=None, meipass=None):
    """First-run extraction of bundled ClamAV to its stable per-user
    folder. Idempotent: a current extracted copy is left untouched.
    Copies the whole vendor tree (binaries, DLLs, certs and the GPL
    license texts) via a temp sibling + rename, so an interrupted
    extraction never leaves a half-copied tree in place. Returns a
    status dict; never raises for a missing bundle (dev/system-only
    builds simply report 'not-bundled')."""
    dest = Path(dest) if dest else extracted_clamav_dir(environ)
    if source is None:
        source = next((d for d in bundled_clamav_source_dirs(environ, meipass)
                       if _dir_has_clamav_tools(d)), None)
    else:
        source = Path(source)
    if source is None or not _dir_has_clamav_tools(source):
        if _dir_has_clamav_tools(dest):
            return {"status": "already-extracted", "path": str(dest),
                    "source": None}
        return {"status": "not-bundled", "path": None, "source": None}
    try:
        fingerprint = _bundled_fingerprint(source)
        marker = dest / ".bundled-clamav.json"
        if _dir_has_clamav_tools(dest) and marker.is_file():
            try:
                if json.loads(marker.read_text()).get("fingerprint") == fingerprint:
                    return {"status": "already-extracted", "path": str(dest),
                            "source": str(source)}
            except Exception:
                pass  # unreadable marker -> re-extract below
        if dest.resolve() == source.resolve():
            return {"status": "already-extracted", "path": str(dest),
                    "source": str(source)}
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.parent / f".clamav-extract-{uuid.uuid4().hex}"
        try:
            # Signature databases are not copied: FreshClam downloads a
            # current DB on first run (a bundled DB would be stale).
            shutil.copytree(source, tmp, symlinks=False,
                            ignore=shutil.ignore_patterns("*.cvd", "*.cld"))
            (tmp / ".bundled-clamav.json").write_text(json.dumps(
                {"fingerprint": fingerprint, "source": str(source)}))
            if dest.exists():
                old = dest.parent / f".clamav-old-{uuid.uuid4().hex}"
                dest.rename(old)
                try:
                    tmp.rename(dest)
                except OSError:
                    old.rename(dest)  # roll back, keep working copy
                    raise
                shutil.rmtree(old, ignore_errors=True)
            else:
                tmp.rename(dest)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)
        return {"status": "extracted", "path": str(dest),
                "source": str(source)}
    except OSError as e:
        # Extraction failure is not fatal if the _MEIPASS copy itself
        # is usable this run; detection falls back to it.
        return {"status": "extraction-error", "path": None,
                "source": str(source), "error": str(e)}

def about_text():
    """About / licenses text shown in the GUI (GPL notices + source
    offer for the bundled ClamAV, MIT for this app)."""
    return (
        f"{APP_NAME}\n"
        f"{TRADEMARK_DISCLAIMER}\n\n"
        "On-demand malware scanner and system cleaner powered by ClamAV.\n"
        "Not a replacement for Microsoft Defender or a complete "
        "endpoint-protection suite - keep Defender on.\n"
        "This app is free software under the MIT License "
        "(Copyright (c) 2026 Percy Trujillo; see LICENSE).\n\n"
        "Bundled antivirus engine: ClamAV\n"
        "This all-in-one build includes an unmodified copy of ClamAV "
        "(freshclam / clamscan and supporting libraries), a separate "
        "program by Cisco Talos (Cisco Systems, Inc.) and contributors. "
        "ClamAV is free software licensed under the GNU General Public "
        "License, version 2 (GPLv2). The full GPLv2 text and ClamAV "
        "copyright notices are included with the bundled copy "
        "(vendor/clamav, e.g. COPYING) and at "
        f"{CLAMAV_GPL_URL}.\n\n"
        "Source code offer: the complete corresponding source code "
        "for the bundled ClamAV is available from the official "
        f"project at {CLAMAV_SOURCE_URL} (release downloads, "
        f"including source: {CLAMAV_DOWNLOAD_URL}) and from "
        f"{CLAMAV_SOURCE_REPO_URL}. ClamAV virus databases downloaded "
        "by FreshClam are likewise GPL-licensed.\n\n"
        "ClamAV is not rebranded or modified by this app and is run "
        "only as a separate process; this project is not affiliated "
        "with or endorsed by Cisco or the ClamAV project. "
        "\"ClamAV\" is a trademark of its owner. See "
        "THIRD_PARTY_NOTICES.md for full notices.\n\n"
        "Honest limits: companion scanner, NOT a replacement for "
        "Microsoft Defender / Windows Security - keep Defender on. "
        "No real-time monitoring, no telemetry, samples are never "
        "uploaded, and malware is quarantined, never auto-deleted.")

# ---------------- official FreshClam / clamscan integration ----------------
def _clamav_candidate_dirs(environ=None):
    """Known ClamAV for Windows install locations (official installer and
    portable layout), most-trusted first. PATH is checked last (Claude H4
    subprocess hygiene: prefer absolute paths in protected locations)."""
    env = environ if environ is not None else os.environ
    dirs = []
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if env.get(var):
            dirs.append(Path(env[var]) / "ClamAV")
    dirs += [Path(r"C:\Program Files\ClamAV"),
             Path(r"C:\Program Files (x86)\ClamAV"),
             Path(r"C:\ClamAV")]
    if os.name == "nt":
        try:
            import winreg
            for subkey in (r"Software\ClamAV",
                           r"Software\WOW6432Node\ClamAV"):
                for value in ("ConfDir", "DataDir"):
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                            subkey) as key:
                            p = Path(winreg.QueryValueEx(key, value)[0])
                            dirs += [p, p.parent]  # ConfDir may BE install root
                    except OSError:
                        pass
        except ImportError:
            pass
    seen, out = set(), []
    for d in dirs:
        k = str(d).lower()
        if k not in seen:
            seen.add(k); out.append(d)
    return out

def find_clamav_tools(which=None, candidate_dirs=None, environ=None,
                      bundled_dirs=None):
    """Locate freshclam/clamscan. Bundled vendor ClamAV (extracted
    per-user copy, then sys._MEIPASS\\vendor\\clamav) is preferred
    BEFORE any system install, then system locations, then PATH.
    Returns {'freshclam': path|None, 'clamscan': path|None,
    'installed': bool, 'bundled': bool,
    'source': 'bundled'|'system'|'path'|None, 'install_url': official}."""
    which = which or shutil.which
    system_dirs = (candidate_dirs if candidate_dirs is not None
                   else _clamav_candidate_dirs(environ))
    bundled = (bundled_dirs if bundled_dirs is not None
               else bundled_clamav_dirs(environ))
    dirs = list(bundled) + list(system_dirs)
    tools = {}
    sources = {}
    for name in ("freshclam", "clamscan"):
        found = None
        for d in dirs:
            for exe in (f"{name}.exe", name):
                p = Path(d) / exe
                if p.is_file():
                    found = str(p)
                    sources[name] = ("bundled" if d in bundled else "system")
                    break
            if found:
                break
        if not found:
            hit = which(f"{name}.exe") or which(name)
            if hit and Path(hit).is_file():
                resolved = Path(hit).resolve()
                # Claude critical check: never run a freshclam/clamscan
                # planted in the CWD or next to our own exe/app dir via a
                # PATH hit; known install locations above are preferred.
                planted = {Path.cwd().resolve(), app_dir().resolve()}
                try:
                    planted.add(Path(sys.executable).resolve().parent)
                except Exception:
                    pass
                if resolved.parent not in planted:
                    found = str(resolved)
                    sources[name] = "path"
        tools[name] = found
    tools["installed"] = bool(tools["freshclam"] or tools["clamscan"])
    tools["source"] = (sources.get("freshclam") or sources.get("clamscan"))
    tools["bundled"] = tools["source"] == "bundled"
    tools["install_url"] = CLAMAV_DOWNLOAD_URL
    return tools

def _conf_quote(p):
    s = str(p)
    if any(c in s for c in "\r\n\""):
        raise ValueError(f"unsafe path for freshclam.conf: {s!r}")
    return f'"{s}"'

def write_freshclam_config(directory=None):
    """Per-user freshclam.conf: DB + log under our app dir, official mirror
    only, database testing on (engine verifies signatures before use)."""
    d = Path(directory) if directory else db_dir()
    d.mkdir(parents=True, exist_ok=True)
    log_dir = d.parent / "logs"; log_dir.mkdir(parents=True, exist_ok=True)
    conf = d.parent / "freshclam.conf"
    conf.write_text("\n".join([
        "# Generated by Magic Eraser for PC — official FreshClam only.",
        f"DatabaseDirectory {_conf_quote(d.resolve())}",
        "DatabaseMirror database.clamav.net",
        f"UpdateLogFile {_conf_quote((log_dir / 'freshclam.log').resolve())}",
        "LogTime true",
        "MaxAttempts 3",
        "ConnectTimeout 30",
        "ReceiveTimeout 120",
        "TestDatabases yes",
        "ScriptedUpdates yes",
        "Checks 12",
        "",
    ]), encoding="utf-8")
    return conf

def parse_freshclam_output(text):
    """Extract per-database version/sigs and errors from FreshClam output."""
    dbs, errors = {}, []
    for line in (text or "").splitlines():
        # FreshClam 1.x: "daily.cld is up-to-date (version: N, sigs: M,
        # f-level: .., builder: ..)" as well as older "database is up to date".
        m = re.search(r"(\w+\.(?:cvd|cld)) (?:database is |is )?"
                      r"(up[- ]to[- ]date|updated)"
                      r" \(version: (\d+), sigs: (\d+)[^)]*\)", line)
        if m:
            dbs[m.group(1)] = {"version": int(m.group(3)),
                               "signatures": int(m.group(4)),
                               "updated": m.group(2) == "updated"}
        if "ERROR:" in line or "WARNING:" in line:
            errors.append(line.strip())
    return {"databases": dbs, "errors": errors}

def _run_tool(cmd, runner, timeout):
    kwargs = dict(capture_output=True, text=True, errors="replace",
                  timeout=timeout, shell=False)
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return runner(cmd, **kwargs)

def run_freshclam(directory=None, runner=None, tools=None, timeout=1800):
    """Run official FreshClam once with per-user config/DB dir.
    Fail-closed: absent/error/timeout => protection_available False."""
    d = Path(directory) if directory else db_dir()
    d.mkdir(parents=True, exist_ok=True)
    tools = tools if tools is not None else find_clamav_tools()
    if not tools.get("freshclam"):
        return {"status": "clamav-not-installed", "updated": [],
                "protection_available": False,
                "install_url": CLAMAV_DOWNLOAD_URL,
                "guidance": ("Protection unavailable: no bundled or system "
                             "ClamAV was found, so the virus database cannot "
                             "be updated. Use the all-in-one build (bundled "
                             "ClamAV, no install steps), or install ClamAV "
                             f"for Windows from {CLAMAV_DOWNLOAD_URL} "
                             "(official site only), then press Update again."),
                "db": db_status(d)}
    unsigned = unsigned_db_files(d)
    if unsigned:
        return {"status": "unsigned-db-refused", "updated": [],
                "protection_available": False, "db": db_status(d),
                "errors": [f"Refusing to run FreshClam/clamscan: unsigned "
                           f"signature file(s) in DB dir: {', '.join(unsigned)} "
                           f"(remove them; only official .cvd/.cld are trusted)"]}
    conf = write_freshclam_config(d)
    cmd = [tools["freshclam"], f"--config-file={conf}",
           f"--datadir={d.resolve()}"]
    try:
        proc = _run_tool(cmd, runner or subprocess.run, timeout)
    except subprocess.TimeoutExpired:
        return {"status": "freshclam-timeout", "updated": [],
                "protection_available": False, "db": db_status(d),
                "errors": [f"FreshClam timed out after {timeout}s"]}
    except OSError as e:
        return {"status": "freshclam-error", "updated": [],
                "protection_available": False, "db": db_status(d),
                "errors": [f"Could not run FreshClam: {e}"]}
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    parsed = parse_freshclam_output(out)
    status_db = db_status(d)
    # FreshClam rc 0 = up-to-date or successfully updated; anything else error.
    # Gemini sanity check (ClamAV issue #965): FreshClam also exits 0 when
    # CDN rate-limited/blocked (429/403), so rc==0 alone is not proof of a
    # fresh DB — surface that instead of reporting "current".
    rate_limited = bool(re.search(r"\b(429|403)\b|rate.?limit|too many requests",
                                  out, re.I))
    ok = (proc.returncode == 0 and not rate_limited
          and status_db["protection_available"])
    updated = [f"{n} v{v['version']}" for n, v in parsed["databases"].items()
               if v["updated"]]
    errors = list(parsed["errors"])
    if rate_limited:
        errors.append("FreshClam was rate-limited/blocked by the CDN "
                      "(429/403) despite exit code 0; DB not refreshed")
    elif not ok:
        errors.append(f"FreshClam exited with code {proc.returncode}")
    return {"status": (("updated" if updated else "current") if ok else
                       "freshclam-rate-limited" if rate_limited else
                       "freshclam-error"),
            "returncode": proc.returncode, "updated": updated,
            "databases": parsed["databases"], "errors": errors,
            # Existing fresh DB still protects; a stale one does not.
            "protection_available": ok or (rate_limited
                and status_db["protection_available"]
                and not status_db["stale"]),
            "db": status_db, "age_hours": status_db["age_hours"]}

def parse_clamscan_output(text):
    """Parse clamscan --infected output: FOUND lines + summary counters."""
    findings, summary = [], {}
    for line in (text or "").splitlines():
        m = re.match(r"^(.+): (.+) FOUND$", line.strip())
        if m:
            findings.append((m.group(1), m.group(2)))
            continue
        m = re.match(r"^(Scanned files|Infected files|Total errors|"
                     r"Scanned directories):\s*(\d+)", line.strip())
        if m:
            summary[m.group(1)] = int(m.group(2))
    return findings, summary

def clamscan_paths(paths, directory=None, runner=None, tools=None, timeout=3600):
    """Optional real-engine scan via clamscan subprocess.
    Claude C2 rc handling: 0 clean, 1 infected, 2/other/timeout = error
    (fail-closed, never reported as clean). Returns (results, meta)."""
    d = Path(directory) if directory else db_dir()
    tools = tools if tools is not None else find_clamav_tools()
    if not tools.get("clamscan"):
        return [], {"engine": "clamscan", "status": "clamav-not-installed",
                    "protection_available": False,
                    "install_url": CLAMAV_DOWNLOAD_URL,
                    "summary": {"scanned": 0, "clean": 0, "suspicious": 0,
                                "malicious": 0, "not_scanned": 0, "error": 1}}
    if not db_status(d)["protection_available"]:
        return [], {"engine": "clamscan", "status": "protection-unavailable",
                    "protection_available": False,
                    "summary": {"scanned": 0, "clean": 0, "suspicious": 0,
                                "malicious": 0, "not_scanned": 0, "error": 1}}
    cmd = [tools["clamscan"], f"--database={d.resolve()}", "--recursive",
           "--infected", "--stdout", "--", *[str(p) for p in paths]]
    try:
        proc = _run_tool(cmd, runner or subprocess.run, timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        return [], {"engine": "clamscan", "status": "error",
                    "protection_available": False, "errors": [str(e)],
                    "summary": {"scanned": 0, "clean": 0, "suspicious": 0,
                                "malicious": 0, "not_scanned": 0, "error": 1}}
    found, counts = parse_clamscan_output(
        (proc.stdout or "") + "\n" + (proc.stderr or ""))
    scanned = counts.get("Scanned files", 0)
    errors = counts.get("Total errors", 0)
    results = []
    for path, sig in found:
        v = Verdict(path, verdict="malicious",
                    findings=[f"ClamAV engine detection: {sig}"])
        try:
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            if (stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)
                    and not attrs & 0x400 and st.st_size <= MAX_SCAN_BYTES):
                data = Path(path).read_bytes()
                v.size = len(data); v.sha256 = hashlib.sha256(data).hexdigest()
        except OSError:
            pass  # quarantine will re-validate and refuse if unreadable
        results.append(v)
    if proc.returncode == 0 and not found:
        status, protection = "clean", errors == 0
    elif proc.returncode == 1 and found:
        status, protection = "infected", errors == 0
    else:
        status, protection = "error", False  # rc 2/other: fail closed
    summary = {"scanned": scanned, "clean": max(scanned - len(found), 0),
               "suspicious": 0, "malicious": len(found),
               "not_scanned": errors, "error": 1 if status == "error" else 0}
    return results, {"engine": "clamscan", "status": status,
                     "returncode": proc.returncode,
                     "protection_available": protection,
                     # Antigravity HIGH: infected+errors must still SHOW the
                     # threats (incomplete scan), never hide them as unprotected.
                     "incomplete": errors > 0,
                     "summary": summary, "db": db_status(d)}

def update_databases(directory=None, max_age_hours=24, opener=None, force=False,
                     runner=None, tools=None):
    """Update-on-open via official FreshClam (throttled, fail-closed).
    Direct HTTP download is kept only when an opener is injected (tests);
    production never downloads CVDs directly (CDN 403 + Claude C1)."""
    d = Path(directory) if directory else db_dir()
    d.mkdir(parents=True, exist_ok=True)
    age = db_age_hours(d)
    if not force and age is not None and age < max_age_hours:
        return {"status": "current", "age_hours": round(age, 1), "updated": [],
                "protection_available": db_status(d)["protection_available"],
                "db": db_status(d),
                "tools": tools if tools is not None else find_clamav_tools()}
    if opener is None:
        # Antigravity MEDIUM: don't write the 4h throttle when ClamAV is
        # absent, or a just-installed ClamAV would be throttled on first scan.
        resolved_tools = tools if tools is not None else find_clamav_tools()
        if not resolved_tools.get("freshclam"):
            return run_freshclam(d, runner=runner, tools=resolved_tools)
        tools = resolved_tools
    # Claude H5 throttle: CDN rate-limits aggressive pollers.
    state_path = d / ".update-state.json"
    if not force:
        try:
            last = json.loads(state_path.read_text()).get("last_attempt", 0)
            if time.time() - last < 4 * 3600:
                return {"status": "throttled", "age_hours": None if age is None else round(age,1),
                        "updated": [], "db": db_status(d),
                        "protection_available": db_status(d)["protection_available"]}
        except Exception:
            pass
    try: state_path.write_text(json.dumps({"last_attempt": time.time()}))
    except OSError: pass
    if opener is None:
        # Production path: official FreshClam protocol only.
        return run_freshclam(d, runner=runner, tools=tools)
    updated, errors = [], []
    for name in CVD_FILES:
        try:
            with opener(f"{CLAMAV_MIRROR}/{name}") as r:
                data = r.read()
            info = parse_cvd_header(data)
            if not info["md5_ok"]:
                errors.append(f"{name}: checksum mismatch, discarded")
                continue
            # Claude H1 anti-rollback: refuse older DB version than installed.
            existing = d / name
            if existing.exists():
                try:
                    cur = parse_cvd_header(existing.read_bytes())
                    if int(info["version"]) < int(cur["version"]):
                        errors.append(f"{name}: rollback refused (v{info['version']} < v{cur['version']})")
                        continue
                except Exception:
                    pass
            tmp = d / (name + ".tmp")
            tmp.write_bytes(data)
            load_cvd(tmp, SignatureDB())  # validate fully before swap
            if existing.exists():
                shutil.copy2(existing, d / (name + ".bak"))  # last-known-good
            os.replace(tmp, existing)
            updated.append(f"{name} v{info['version']}")
        except Exception as e:  # offline, rate-limited, etc: keep old DB
            errors.append(f"{name}: {e}")
    status = "updated" if updated else ("offline-kept-existing" if age is not None else "failed-no-db")
    return {"status": status, "age_hours": None if age is None else round(age, 1),
            "updated": updated, "errors": errors}


def first_run_setup(directory=None, force=False, runner=None, environ=None,
                    bundled_source=None, extracted_dir=None, meipass=None):
    """All-in-one first-open sequence (GUI calls this in a thread):
    1. extract bundled ClamAV to its stable per-user folder if needed;
    2. resolve tools (bundled before system);
    3. auto-download the virus database via bundled FreshClam when
       there is no database yet (forced, bypassing the 4h throttle -
       first run must not sit unprotected), otherwise the normal
       stale-check update. Fail-closed throughout: no ClamAV / failed
       download reports protection_available False, never "clean"."""
    d = Path(directory) if directory else db_dir()
    d.mkdir(parents=True, exist_ok=True)
    bundled = ensure_bundled_clamav(source=bundled_source,
                                   dest=extracted_dir, environ=environ,
                                   meipass=meipass)
    ext = Path(extracted_dir) if extracted_dir else extracted_clamav_dir(environ)
    tools = find_clamav_tools(
        environ=environ,
        bundled_dirs=bundled_clamav_dirs(environ, meipass, ext))
    has_db = bool(_db_files(d))
    update = update_databases(d, force=force or not has_db,
                              runner=runner, tools=tools)
    return {"bundled": bundled, "tools": tools, "update": update,
            "first_run": not has_db,
            "protection_available": bool(
                update.get("protection_available"))}

# ---------------- YARA-like rules ----------------
@dataclass
class Rule:
    name: str
    strings: list
    need: int = 1
    severity: str = "suspicious"
    description: str = ""

def _rx(p):
    return re.compile(p, re.I)

BUILTIN_RULES = [
    Rule("EICAR_Test_File", [re.escape(EICAR)], 1, "malicious", "Harmless AV test file"),
    Rule("PowerShell_Encoded_Download", [_rx(rb"powershell[^\n]{0,80}-(enc|encodedcommand|e)\b"),
         _rx(rb"DownloadString|DownloadFile|Invoke-Expression|IEX\s*\("),
         _rx(rb"FromBase64String")], 2, "suspicious", "Encoded PowerShell download cradle"),
    Rule("Registry_Run_Persistence", [_rx(rb"CurrentVersion\\Run"), _rx(rb"reg\s+add[^\n]{0,60}Run")],
         1, "suspicious", "Writes autostart registry key"),
    Rule("Process_Injection_APIs", [_rx(rb"VirtualAllocEx"), _rx(rb"WriteProcessMemory"),
         _rx(rb"CreateRemoteThread"), _rx(rb"NtUnmapViewOfSection")], 3, "suspicious",
         "Classic process-injection API trio"),
    Rule("Credential_Dumping", [_rx(rb"mimikatz"), _rx(rb"sekurlsa::"), _rx(rb"lsass\.exe"),
         _rx(rb"comsvcs\.dll[^\n]{0,40}MiniDump")], 2, "malicious", "Credential dumping tooling"),
    Rule("Ransomware_Note", [_rx(rb"your files have been encrypted"), _rx(rb"pay[^\n]{0,30}bitcoin"),
         _rx(rb"decrypt[^\n]{0,30}files")], 2, "malicious", "Ransomware ransom-note language"),
    Rule("Office_Macro_AutoOpen", [_rx(rb"AutoOpen|Document_Open|Workbook_Open"),
         _rx(rb"Shell\s*\(|CreateObject\s*\(|WScript\.Shell")], 2, "suspicious",
         "Office macro auto-run + shell"),
    Rule("Script_Obfuscation", [_rx(rb"eval\s*\(\s*unescape"), _rx(rb"String\.fromCharCode(\s*\(\s*\d+\s*,){8,}"),
         _rx(rb"[A-Za-z0-9+/]{400,}={0,2}")], 1, "suspicious", "Heavily obfuscated script payload"),
    Rule("Reverse_Shell", [_rx(rb"/bin/(ba)?sh\s+-i"), _rx(rb"nc\s+(-e|--exec)"),
         _rx(rb"socket[^\n]{0,60}connect[^\n]{0,80}(dup2|exec)")], 1, "suspicious", "Reverse shell pattern"),
    Rule("Anti_Debug_VM", [_rx(rb"IsDebuggerPresent"), _rx(rb"CheckRemoteDebuggerPresent"),
         _rx(rb"vmware|virtualbox|vboxservice")], 2, "suspicious", "Anti-debug / anti-VM checks"),
]

# ---------------- heuristics ----------------
EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
             ".jse", ".wsf", ".msi", ".jar", ".hta", ".lnk", ".reg"}
DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip"}

def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)

def pe_heuristics(data):
    """Minimal PE parse: sections, entropy, W+X sections, overlay."""
    findings = []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return findings
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return [("suspicious", "MZ header but no PE signature (masquerade?)")]
        nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        sec_off = pe_off + 24 + opt_size
        end = 0
        for i in range(min(nsec, 96)):
            off = sec_off + i * 40
            raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
            chars = struct.unpack_from("<I", data, off + 36)[0]
            end = max(end, raw_ptr + raw_size)
            if chars & 0x80000000 and chars & 0x20000000:
                findings.append(("suspicious", "PE section is writable+executable"))
            chunk = data[raw_ptr:raw_ptr + min(raw_size, 1 << 20)]
            if raw_size > 4096 and entropy(chunk) > 7.2:
                findings.append(("suspicious", "High-entropy PE section (packed/encrypted?)"))
        if end and len(data) > end + 65536:
            findings.append(("suspicious", f"Large PE overlay ({len(data)-end} bytes appended)"))
        if nsec == 0 or nsec > 20:
            findings.append(("suspicious", f"Unusual PE section count: {nsec}"))
    except Exception:
        findings.append(("suspicious", "Malformed PE header"))
    return findings

def location_heuristics(path):
    findings, p = [], Path(path)
    low = str(p).lower().replace("/", "\\")
    suffixes = [s.lower() for s in p.suffixes]
    if len(suffixes) >= 2 and suffixes[-2] in DOC_EXTS and suffixes[-1] in EXEC_EXTS:
        findings.append(("suspicious", f"Double extension masquerade: {p.name}"))
    if "\u202e" in p.name:
        findings.append(("suspicious", "Right-to-left override in filename (extension spoof)"))
    if p.suffix.lower() in EXEC_EXTS:
        for marker, label in (("\\appdata\\local\\temp\\", "executable in Temp"),
                              ("\\downloads\\", "executable in Downloads"),
                              ("\\start menu\\programs\\startup\\", "executable in Startup (autorun)"),
                              ("\\appdata\\roaming\\", "executable in AppData Roaming")):
            if marker in low:
                findings.append(("suspicious", label))
    if p.name.startswith(".") and p.suffix.lower() in EXEC_EXTS:
        findings.append(("suspicious", "Hidden executable name"))
    return findings

# ---------------- scanning ----------------
@dataclass
class Verdict:
    path: str
    verdict: str = "clean"      # clean | suspicious | malicious
    findings: list = field(default_factory=list)
    sha256: str = ""
    size: int = 0

def scan_file(path, db=None, rules=None):
    p = Path(path)
    v = Verdict(str(p))
    # Claude H4: control-char names, reparse/symlink, cloud placeholders.
    if any(ord(c) < 32 for c in p.name):
        v.verdict = "not_scanned"; v.findings.append("Skipped: control characters in filename"); return v
    try:
        st = p.lstat(); v.size = st.st_size
        attrs = getattr(st, "st_file_attributes", 0)
        if stat.S_ISLNK(st.st_mode) or attrs & 0x400:  # reparse point
            v.verdict = "not_scanned"; v.findings.append("Skipped: symlink/junction (not followed)"); return v
        if attrs & 0x1000 or attrs & 0x400000:  # OFFLINE / RECALL_ON_DATA_ACCESS
            v.verdict = "not_scanned"; v.findings.append("Skipped: cloud placeholder (would trigger download)"); return v
        if v.size > MAX_SCAN_BYTES:
            v.verdict = "not_scanned"; v.findings.append(f"Skipped: over scan size limit ({v.size} bytes)"); return v
        data = p.read_bytes()
    except OSError as e:
        v.verdict = "not_scanned"; v.findings.append(f"Could not read file: {e}")
        return v
    v.sha256 = hashlib.sha256(data).hexdigest()
    db = db if db is not None else load_databases()
    for h, algo in ((hashlib.md5(data).hexdigest(), "MD5"),
                    (hashlib.sha1(data).hexdigest(), "SHA1"), (v.sha256, "SHA256")):
        if h in db.hashes:
            v.verdict = "malicious"
            v.findings.append(f"{algo} signature match: {db.hashes[h]}")
    for pat, name in db.patterns:
        if pat in data:
            v.verdict = "malicious"
            v.findings.append(f"Byte-pattern signature match: {name}")
            break
    for rule in (rules if rules is not None else BUILTIN_RULES):
        hits = sum(1 for s in rule.strings
                   if (s.search(data) if hasattr(s, "search") else s in data))
        if hits >= rule.need:
            v.findings.append(f"Rule {rule.name} ({hits}/{len(rule.strings)}): {rule.description}")
            if rule.severity == "malicious":
                v.verdict = "malicious"
            elif v.verdict == "clean":
                v.verdict = "suspicious"
    for sev, msg in pe_heuristics(data) + location_heuristics(p):
        v.findings.append(f"Suspicious indicator (low confidence, report-only): {msg}")
        if v.verdict == "clean":
            v.verdict = sev
    if p.suffix.lower() in EXEC_EXTS and v.size > 4096 and entropy(data[:1 << 20]) > 7.5:
        v.findings.append("Suspicious indicator (low confidence, report-only): very high entropy")
        if v.verdict == "clean":
            v.verdict = "suspicious"
    return v

def scan_summary(results_all):
    from collections import Counter
    c = Counter(r.verdict for r in results_all)
    return {"scanned": c.get("clean",0)+c.get("suspicious",0)+c.get("malicious",0),
            "clean": c.get("clean",0), "suspicious": c.get("suspicious",0),
            "malicious": c.get("malicious",0), "not_scanned": c.get("not_scanned",0),
            "error": c.get("error",0)}

def scan_paths(paths, db=None, progress=None, detailed=False):
    db = db if db is not None else load_databases()
    results = []
    for root in paths:
        root = Path(root)
        files = [root] if root.is_file() else \
            [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
        for i, f in enumerate(files):
            if progress:
                progress(i, len(files), str(f))
            v = scan_file(f, db=db)
            if detailed or v.verdict != "clean":
                results.append(v)
    return results

# ---------------- quarantine (never auto-delete) ----------------
SYSTEM_MARKERS = ("\\windows\\", "\\program files\\", "\\program files (x86)\\", "\\programdata\\")
def is_system_path(path):
    low = str(Path(path)).lower().replace("/", "\\")
    return any(m in low for m in SYSTEM_MARKERS) or "\\start menu\\programs\\startup\\" in low

QUAR_HEADER = b"PCJCQUAR1\x00"
def _xor(data, key=0xA5):
    return bytes(b ^ key for b in data)

def quarantine(path, qdir=None, expected_sha256=None, reason=""):
    """Claude C3/H2/H3: re-validate (lstat, reparse, hash) at quarantine time,
    copy+XOR-wrap+verify first, only then remove original. System paths are
    report-only, never quarantined."""
    p, q = Path(path), Path(qdir) if qdir else quarantine_dir()
    if is_system_path(p):
        raise ValueError("Detected in a system location; use Windows Security (report-only, not quarantined)")
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
        raise ValueError("Refusing to quarantine symlink/junction (changed since scan?)")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Refusing to quarantine non-regular file")
    data = p.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 and digest != expected_sha256:
        raise ValueError("File changed since scan (hash mismatch); quarantine aborted")
    q.mkdir(parents=True, exist_ok=True)
    qid = uuid.uuid4().hex
    dest = q / f"{qid}.quar"
    with open(dest, "xb") as fh:
        fh.write(QUAR_HEADER + _xor(data))
    # verify wrapped copy unwraps to same hash before removing original
    wrapped = dest.read_bytes()
    assert wrapped.startswith(QUAR_HEADER)
    if hashlib.sha256(_xor(wrapped[len(QUAR_HEADER):])).hexdigest() != digest:
        dest.unlink(); raise ValueError("Quarantine copy verification failed; original kept")
    meta = {"id": qid, "original": str(p), "time": time.strftime("%Y%m%d-%H%M%S"),
            "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "reason": str(reason or "Detected as malicious"),
            "sha256": digest, "size": len(data)}
    (q / f"{qid}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    p.unlink()
    return dest

def list_quarantine(qdir=None):
    """Persistent quarantine recovery view data: every entry with
    original path, reason and timestamp, newest first. Corrupt or
    orphaned entries are listed as invalid, never silently hidden,
    and are not restorable."""
    q = Path(qdir) if qdir else quarantine_dir()
    entries = []
    if not q.exists():
        return entries
    ids = {p.stem for p in q.glob("*.quar")} | {p.stem for p in q.glob("*.json")}
    for qid in ids:
        entry = {"id": qid, "quar_path": str(q / f"{qid}.quar"),
                 "original": "", "reason": "", "quarantined_at": "",
                 "sha256": "", "size": None, "valid": False, "status": "invalid",
                 "problem": ""}
        if not re.fullmatch(r"[0-9a-f]{32}", qid):
            entry["problem"] = "malformed quarantine ID"
            entries.append(entry); continue
        try:
            meta = json.loads((q / f"{qid}.json").read_text(encoding="utf-8"))
            entry.update(original=str(meta.get("original", "")),
                         reason=str(meta.get("reason", "")) or "reason not recorded (older entry)",
                         quarantined_at=str(meta.get("quarantined_at") or meta.get("time", "")),
                         sha256=str(meta.get("sha256", "")),
                         size=meta.get("size"))
        except Exception as e:
            entry["problem"] = f"metadata unreadable: {e}"
            entries.append(entry); continue
        if not (q / f"{qid}.quar").exists():
            entry["problem"] = "quarantined payload missing"
        elif not entry["original"]:
            entry["problem"] = "original path not recorded"
        else:
            entry["valid"] = True; entry["status"] = "quarantined"
        entries.append(entry)
    entries.sort(key=lambda e: e["quarantined_at"], reverse=True)
    return entries

def restore_quarantined(quar_path):
    q = Path(quar_path)
    m = re.fullmatch(r"([0-9a-f]{32})\.quar", q.name)
    if not m:
        raise ValueError("Malformed quarantine ID; restore refused")
    meta = json.loads((q.parent / f"{m.group(1)}.json").read_text(encoding="utf-8"))
    dest = Path(meta["original"])
    if ".." in dest.parts or is_system_path(dest):
        raise ValueError("Restore destination is a system/traversal path; refused")
    wrapped = q.read_bytes()
    if not wrapped.startswith(QUAR_HEADER):
        raise ValueError("Quarantine file header invalid; restore refused")
    data = _xor(wrapped[len(QUAR_HEADER):])
    if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
        raise ValueError("Quarantine payload hash mismatch; restore refused")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "xb") as fh:  # refuse overwrite (Claude H2)
        fh.write(data)
    q.unlink(); (q.parent / f"{m.group(1)}.json").unlink(missing_ok=True)
    return dest

def main(argv=None):
    ap = argparse.ArgumentParser(description="Second-opinion antivirus scanner")
    ap.add_argument("--update", action="store_true", help="update ClamAV DBs now")
    ap.add_argument("--scan", nargs="+", metavar="PATH", help="scan files/folders")
    ap.add_argument("--quarantine", action="store_true",
                    help="quarantine malicious finds (never auto-deletes)")
    ap.add_argument("--engine", choices=("auto", "builtin", "clamscan"),
                    default="auto",
                    help="auto = clamscan if installed, else built-in scanner")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--archive-scan", metavar="PATH", help="bounded zip/tar member scan")
    ap.add_argument("--persistence-audit", action="store_true", help="report-only startup/Run audit")
    ap.add_argument("--duplicates", metavar="DIR", help="duplicate/large report")
    ap.add_argument("--browser-extensions", action="store_true")
    ap.add_argument("--registry-orphans", action="store_true", help="report-only")
    ap.add_argument("--scheduled-task", action="store_true", help="print schtasks command (does not create)")
    ap.add_argument("--vt-hash", metavar="SHA256", help="opt-in VirusTotal hash lookup (own API key)")
    args = ap.parse_args(argv)
    out = {"tools": find_clamav_tools(), "db": db_status()}
    import extras as _extras
    if args.archive_scan:
        out["archive"] = _extras.scan_archive(args.archive_scan, db=load_databases())
    if args.persistence_audit:
        out["persistence"] = _extras.persistence_audit()
    if args.duplicates:
        out["duplicates"] = _extras.duplicate_large_report(args.duplicates)
    if args.browser_extensions:
        out["browser_extensions"] = _extras.browser_extensions()
    if args.registry_orphans:
        out["registry_orphans"] = _extras.registry_orphans()
    if args.scheduled_task:
        out["scheduled_task_command"] = _extras.scheduled_task_command(sys.executable)
    if args.vt_hash:
        out["virustotal"] = _extras.virustotal_hash_lookup(args.vt_hash)
    if args.update or args.scan:
        out["update"] = update_databases(force=args.update)
        out["db"] = db_status()
    if args.scan:
        use_clamscan = args.engine == "clamscan" or (
            args.engine == "auto" and out["tools"].get("clamscan"))
        if use_clamscan:
            results, meta = clamscan_paths(args.scan)
            out.update(meta)
            out["findings"] = [vars(r) for r in results]
            if not meta["protection_available"]:
                out["warning"] = ("Protection unavailable: ClamAV engine/database "
                                  "missing or scan error. Not a clean result.")
        else:
            db = load_databases()
            out["engine"] = "builtin"
            out["db_sources"] = db.sources
            all_results = scan_paths(args.scan, db=db, detailed=True)
            results = [r for r in all_results if r.verdict != "clean"]
            out["summary"] = scan_summary(all_results)
            out["protection_available"] = db.protection_available
            if not db.protection_available:
                out["warning"] = "Protection unavailable: virus database missing/corrupt. Results may miss threats."
            out["findings"] = [vars(r) for r in results]
        out["findings"] = [vars(r) for r in results]
        if args.quarantine:
            out["quarantined"] = []
            for r in results:
                if r.verdict != "malicious":
                    continue
                try:
                    out["quarantined"].append(str(quarantine(r.path, expected_sha256=r.sha256)))
                except Exception as e:
                    out.setdefault("quarantine_errors", []).append(f"{r.path}: {e}")
    print(json.dumps(out, indent=2) if args.json else
          "\n".join(f"[{r['verdict'].upper()}] {r['path']}: {'; '.join(r['findings'])}"
                    for r in out.get("findings", [])) or
          f"Update: {out.get('update')}  No threats found." if args.scan else
          f"Update: {out.get('update')}")
    if args.scan and not out.get("protection_available", True):
        return 2  # fail-closed: error/unavailable is never "clean"
    return 1 if any(r["verdict"] == "malicious" for r in out.get("findings", [])) else 0

if __name__ == "__main__":
    raise SystemExit(main())
