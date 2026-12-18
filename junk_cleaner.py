#!/usr/bin/env python3
"""Safe Windows junk cleaner. Stdlib only.

Safety model:
- Scan/report is the default. Nothing is deleted without --apply.
- --apply asks for per-category confirmation (type the category key).
- Never touches Documents, Desktop, or Pictures (hard deny-list).
- Every deletion is logged to junk_cleaner.log next to this script.
- Symlinks/junctions are never followed.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

DAY = 86400
HUGE_BYTES = 100 * 1024 * 1024  # flag for review; size alone != safe to remove
# Calm, concrete skip reasons (ChatGPT UX findings, 2026-12-17)
SKIP_IN_USE = "Skipped because the file is in use."
SKIP_UNCERTAIN = "Skipped because this item could not be identified as temporary."
SKIP_LINK = "Skipped because this path points to another location."
SKIP_CHANGED = "Skipped because the file changed after the preview."
SKIP_ACCESS = "Could not access this location. It may require different permissions."
SKIP_CLOUD = "Skipped because this is a cloud-backed file (OneDrive placeholder)."
SKIP_OTHER_USER = "Skipped because this location is outside the current user's folders."
# Windows file attributes for cloud placeholders (OneDrive Files On-Demand)
_ATTR_OFFLINE = 0x1000
_ATTR_RECALL_ON_OPEN = 0x40000
_ATTR_RECALL_ON_DATA_ACCESS = 0x400000

def _is_cloud_placeholder(attrs):
    return bool(attrs & (_ATTR_OFFLINE | _ATTR_RECALL_ON_OPEN | _ATTR_RECALL_ON_DATA_ACCESS))

def _long_path(path):
    """Windows long-path prefix; no-op elsewhere. Unicode preserved."""
    s = str(path)
    if sys.platform == "win32" and len(s) >= 240 and not s.startswith("\\\\?\\"):
        return "\\\\?\\" + os.path.abspath(s)
    return s
PROTECTED_NAMES = {"documents", "desktop", "pictures", "music", "videos"}


@dataclass
class Category:
    key: str
    label: str
    roots: list
    min_age_days: float = 0
    patterns: tuple = ()  # suffixes; empty = all files
    note: str = ""
    files: list = field(default_factory=list)
    total_bytes: int = 0
    min_size: int = 0
    skipped: list = field(default_factory=list)  # (path, reason)
    huge: list = field(default_factory=list)     # (path, size) >= HUGE_BYTES
    file_meta: dict = field(default_factory=dict)  # path -> (size, mtime) at scan
    allow_outside_home: bool = False  # system categories only (multi-user rule)
    report_only: bool = False  # admin/system: measure + show command, never delete
    admin_command: str = ""  # exact command Percy can run as admin


def _env(name, fallback=""):
    return os.environ.get(name, fallback)


def default_categories(home=None, now=None):
    home = Path(home or Path.home())
    local = Path(_env("LOCALAPPDATA", str(home / "AppData/Local")))
    roaming = Path(_env("APPDATA", str(home / "AppData/Roaming")))
    windir = Path(_env("WINDIR", r"C:\Windows"))
    temp = local / "Temp"  # ignore spoofable %TEMP% (Claude H1)
    cats = [
        Category("user_temp", "User temp files", [temp], min_age_days=1),
        Category("windows_temp", "Windows Temp", [windir / "Temp"], min_age_days=1, allow_outside_home=True),
        Category("thumb_cache", "Thumbnail/icon cache",
                 [local / "Microsoft/Windows/Explorer"],
                 patterns=(".db",), note="thumbcache_*/iconcache_* only"),
        Category("crash_dumps", "Crash dumps",
                 [local / "CrashDumps", windir / "Minidump",
                  local / "Microsoft/Windows/WER"],
                 patterns=(".dmp", ".mdmp", ".hdmp"), allow_outside_home=True),
        Category("old_downloads", "Old Downloads (>90 days)",
                 [home / "Downloads"], min_age_days=90,
                 note="Review carefully — these are your files"),
        Category("brave_cache", "Brave cache",
                 [local / "BraveSoftware/Brave-Browser/User Data/Default/Cache",
                  local / "BraveSoftware/Brave-Browser/User Data/Default/Code Cache"]),
        Category("chrome_cache", "Chrome cache",
                 [local / "Google/Chrome/User Data/Default/Cache",
                  local / "Google/Chrome/User Data/Default/Code Cache"]),
        Category("edge_cache", "Edge cache",
                 [local / "Microsoft/Edge/User Data/Default/Cache",
                  local / "Microsoft/Edge/User Data/Default/Code Cache"]),
        # --- User-level caches (deletable, GitHub/Reddit findings) ---
        Category("gpu_shader_cache", "GPU shader cache (DirectX/NVIDIA/AMD/Intel)",
                 [local / "D3DSCache", local / "NVIDIA/DXCache",
                  local / "NVIDIA/GLCache", local / "AMD/DxCache",
                  local / "AMD/GLCache", local / "Intel/ShaderCache"],
                 note="Games rebuild these; first launch may stutter"),
        Category("wer_reports", "Windows Error Reporting (user)",
                 [local / "Microsoft/Windows/WER/ReportArchive",
                  local / "Microsoft/Windows/WER/ReportQueue"]),
        # --- Report-only admin/system (never auto-delete) ---
        Category("hiberfil", "Hibernation file (hiberfil.sys) — report only",
                 [Path(windir.anchor or "C:/") / "hiberfil.sys"],
                 report_only=True, allow_outside_home=True,
                 note="~40% of RAM (Percy 128GB RAM = huge). Off also kills Fast Startup/Hibernate",
                 admin_command="powercfg /hibernate off   (or shrink: powercfg /h /type reduced)"),
        Category("windows_old", "Previous Windows / upgrade leftovers — report only",
                 [Path(windir.anchor or "C:/") / "Windows.old",
                  Path(windir.anchor or "C:/") / "$WINDOWS.~BT",
                  Path(windir.anchor or "C:/") / "$WINDOWS.~WS",
                  Path(windir.anchor or "C:/") / "$GetCurrent"],
                 report_only=True, allow_outside_home=True,
                 note="Removing kills rollback to previous Windows",
                 admin_command="Settings > System > Storage > Temporary files > Previous Windows installation(s) > Remove files  (or cleanmgr > Clean up system files)"),
        Category("winsxs_dism", "WinSxS component store (DISM) — report only",
                 [windir / "WinSxS"], report_only=True, allow_outside_home=True,
                 note="Folder size overcounts (hardlinks). Never hand-delete WinSxS",
                 admin_command="DISM /Online /Cleanup-Image /AnalyzeComponentStore  then  DISM /Online /Cleanup-Image /StartComponentCleanup"),
        Category("windows_update_cache", "Windows Update download cache — report only",
                 [windir / "SoftwareDistribution/Download"],
                 report_only=True, allow_outside_home=True,
                 admin_command="cleanmgr > Clean up system files > Windows Update Cleanup  (admin)"),
        Category("delivery_optimization", "Delivery Optimization cache — report only",
                 [windir / "SoftwareDistribution/DeliveryOptimization"],
                 report_only=True, allow_outside_home=True,
                 admin_command="PowerShell (admin): Delete-DeliveryOptimizationCache -Force"),
        Category("reserved_storage", "Reserved storage (~7 GB) — report only",
                 [], report_only=True, allow_outside_home=True,
                 note="Windows reserves ~7 GB for updates; disabling not recommended unless desperate",
                 admin_command="DISM /Online /Get-ReservedStorageState  /  DISM /Online /Set-ReservedStorageState /State:Disabled"),
        Category("restore_points", "System Restore shadow copies — report only",
                 [], report_only=True, allow_outside_home=True,
                 note="Cap at 3-5% instead of deleting all points",
                 admin_command="vssadmin list shadowstorage  /  vssadmin resize shadowstorage /for=C: /on=C: /maxsize=5%"),
        Category("recycle_bin", "Recycle Bin", [], note="Size only; empty via Windows"),
    ]
    return cats


def is_protected(path, home):
    try:
        rel = Path(path).resolve().relative_to(Path(home).resolve())
    except (ValueError, OSError):
        return False
    return bool(rel.parts) and rel.parts[0].lower() in PROTECTED_NAMES


REPARSE = 0x400

def _is_reparse(path):
    """Symlink, junction, or other reparse point (Claude C1 / Gemini)."""
    try:
        if os.path.islink(path):
            return True
        is_j = getattr(os.path, "isjunction", None)
        if is_j and is_j(path):
            return True
        st = os.lstat(path)
        return bool(getattr(st, "st_file_attributes", 0) & REPARSE)
    except OSError:
        return True

def _inside(path, root):
    """Allowlist containment, normcase both sides (Claude H2)."""
    try:
        return os.path.commonpath([os.path.normcase(str(path)),
                                    os.path.normcase(str(root))]) == \
            os.path.normcase(str(root))
    except ValueError:
        return False


def _measure_paths(roots):
    """Total bytes of files/dirs, no symlink/junction follow. Best effort."""
    total = 0
    for root in roots:
        root = Path(root)
        try:
            if _is_reparse(root):
                continue
            if root.is_file():
                total += root.lstat().st_size; continue
            if not root.is_dir():
                continue
        except OSError:
            continue
        stack = [root]
        while stack:
            cur = stack.pop()
            try:
                entries = list(os.scandir(cur))
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if not _is_reparse(e.path):
                            stack.append(Path(e.path))
                    else:
                        total += e.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
    return total

def scan_category(cat, home, now=None):
    now = now or time.time()
    cat.files, cat.total_bytes, cat.skipped, cat.huge, cat.file_meta = [], 0, [], [], {}
    if cat.key == "recycle_bin":
        cat.total_bytes = recycle_bin_size()
        return cat
    if cat.report_only:
        cat.total_bytes = _measure_paths(cat.roots)
        cat.files = []  # never deletable by this app
        return cat
    cutoff = now - cat.min_age_days * DAY
    min_size = getattr(cat, "min_size", 0)
    for root in cat.roots:
        root = Path(root)
        if not root.exists():
            continue
        if _is_reparse(root):
            cat.skipped.append((root, SKIP_LINK)); continue
        if not root.is_dir():
            continue
        if not cat.allow_outside_home and not _inside(root, home):
            cat.skipped.append((root, SKIP_OTHER_USER)); continue
        if is_protected(root, home):
            continue
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                entries = list(os.scandir(current))
            except OSError:
                cat.skipped.append((current, SKIP_ACCESS)); continue
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if _is_reparse(entry.path):
                            cat.skipped.append((Path(entry.path), SKIP_LINK))
                        else:
                            stack.append(Path(entry.path))
                        continue
                except OSError:
                    continue
                name = entry.name
                p = Path(entry.path)
                if cat.key == "thumb_cache" and not (
                        name.lower().startswith(("thumbcache_", "iconcache_"))):
                    cat.skipped.append((p, SKIP_UNCERTAIN)); continue
                if cat.patterns and p.suffix.lower() not in cat.patterns:
                    continue
                if not _inside(p, root) or is_protected(p, home):
                    continue
                if _is_reparse(p):
                    cat.skipped.append((p, SKIP_LINK)); continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    cat.skipped.append((p, SKIP_ACCESS)); continue
                if _is_cloud_placeholder(getattr(st, "st_file_attributes", 0)):
                    cat.skipped.append((p, SKIP_CLOUD)); continue
                if st.st_mtime > cutoff or st.st_size < min_size:
                    continue
                cat.files.append((p, st.st_size))
                cat.file_meta[str(p)] = (st.st_size, st.st_mtime)
                if st.st_size >= HUGE_BYTES:
                    cat.huge.append((p, st.st_size))
                cat.total_bytes += st.st_size
    return cat

def recycle_bin_size():
    """Windows: SHQueryRecycleBinW via ctypes. Else 0."""
    if sys.platform != "win32":
        return 0
    try:
        import ctypes

        class SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_ulong),
                        ("i64Size", ctypes.c_longlong),
                        ("i64NumItems", ctypes.c_longlong)]

        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(info)
        rc = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        return int(info.i64Size) if rc == 0 else 0
    except Exception:
        return 0


def fmt(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def apply_category(cat, log_path, confirm=input, home=None):
    """Delete after explicit per-category confirmation. Returns (deleted, bytes).
    Skips (with reasons in cat.skipped): changed since scan, cloud placeholders,
    links/junctions, locked/in-use, access limits. Never forced."""
    if cat.key == "recycle_bin" or cat.report_only or not cat.files:
        return 0, 0
    for hp, hs in cat.huge:
        print(f"  Large file for review: {fmt(hs)}  {hp}  [{cat.label}]")
    answer = confirm(
        f"Remove {len(cat.files)} items from {cat.label} (about {fmt(cat.total_bytes)})? "
        f"This cannot be undone from this app. Type '{cat.key}' to confirm, "
        f"or press Enter to keep them: ")
    if answer.strip() != cat.key:
        print(f"  Skipped {cat.label}. No files were deleted.")
        return 0, 0
    deleted = freed = 0
    with open(log_path, "a", encoding="utf-8") as log:
        for path, size in cat.files:
            def skip(reason):
                cat.skipped.append((path, reason))
                log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} SKIPPED "
                          f"{cat.key} {path} {reason}\n")
            # Re-validate immediately before unlink (Claude H3 TOCTOU)
            if _is_reparse(path):
                skip(SKIP_LINK); continue
            if not any(_inside(path, r) for r in cat.roots) \
                    or (home and is_protected(path, home)):
                skip(SKIP_UNCERTAIN); continue
            try:
                st = os.lstat(path)
            except OSError:
                skip(SKIP_ACCESS); continue
            if _is_cloud_placeholder(getattr(st, "st_file_attributes", 0)):
                skip(SKIP_CLOUD); continue
            meta = cat.file_meta.get(str(path))
            if meta and (st.st_size != meta[0] or st.st_mtime != meta[1]):
                skip(SKIP_CHANGED); continue
            try:
                os.unlink(_long_path(path))
                deleted += 1
                freed += size
                log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} DELETED "
                          f"{cat.key} {size} {path}\n")
            except PermissionError:
                skip(SKIP_IN_USE)
            except OSError as e:
                # WinError 32 = sharing violation (locked/in use)
                skip(SKIP_IN_USE if getattr(e, "winerror", None) == 32
                     else f"Could not remove this item. ({e})")
    return deleted, freed


# --- System Restore point (before/after cleanup) ---
RESTORE_POINT_MODES = ("before", "after", "both", "none")

def restore_point_plan(mode):
    """Return (create_before, create_after) for a mode string."""
    return mode in ("before", "both"), mode in ("after", "both")

def resolve_restore_mode(requested, apply):
    """Default: 'before' when deleting (--apply), 'none' for preview."""
    if requested is None:
        return "before" if apply else "none"
    return requested

def create_restore_point(description=None, runner=None, platform=None):
    """Create a Windows restore point via PowerShell Checkpoint-Computer.

    Needs administrator rights + System Protection enabled on the system
    drive. Returns (ok, message). Never raises: failures (not admin,
    protection off, Windows 24h frequency limit) come back as a calm,
    concrete message so the caller can ask the user whether to continue.
    `runner` is injectable for tests (defaults to subprocess.run)."""
    platform = platform or sys.platform
    if platform != "win32":
        return False, ("Restore points are a Windows feature; "
                       "this is not Windows, so none was created.")
    description = description or time.strftime("PC Junk Cleaner %Y-%m-%d %H:%M:%S")
    safe = description.replace("'", "''")  # PowerShell single-quote escape
    cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-Command",
           f"Checkpoint-Computer -Description '{safe}' "
           f"-RestorePointType MODIFY_SETTINGS"]
    runner = runner or subprocess.run
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=600)
    except Exception as e:  # powershell missing, timeout, etc.
        return False, f"Could not run PowerShell to create a restore point. ({e})"
    out = ((getattr(proc, "stdout", "") or "") + " " +
           (getattr(proc, "stderr", "") or "")).strip()
    if getattr(proc, "returncode", 1) == 0:
        return True, f"Restore point created: {description}"
    low = out.lower()
    if "access is denied" in low or "administrator" in low or "elevat" in low:
        hint = ("It needs administrator rights — re-run as administrator, "
                "or continue without one.")
    elif "system protection" in low or "restore point" in low and "disabled" in low:
        hint = ("System Protection may be turned off for the system drive — "
                "enable it in Settings > System > About > System protection, "
                "or continue without one.")
    elif "1440" in low or "frequency" in low or "already" in low:
        hint = ("Windows normally allows only one restore point per 24 hours "
                "(SystemRestorePointCreationFrequency); a recent point may "
                "already exist. See README.")
    else:
        hint = "See README (restore points) for admin / System Protection checks."
    detail = f" PowerShell said: {out[:300]}" if out else ""
    return False, f"Restore point was not created. {hint}{detail}"

def _log_line(log_path, text):
    try:
        with open(log_path, "a", encoding="utf-8") as log:
            log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
    except OSError:
        pass

def ensure_restore_point(when, log_path=None, ask=None, required=False,
                         create=create_restore_point, warn=print):
    """Create a restore point for `when` ('before'/'after').

    On failure: warn, then ask the user whether to continue without one.
    Never silently proceeds: with required=True (or no ask callback, or the
    user answering anything but yes) it returns False = do not proceed.
    Returns (proceed, message)."""
    ok, msg = create()
    if log_path:
        _log_line(log_path, f"RESTORE_POINT_{when.upper()} "
                            f"{'OK' if ok else 'FAILED'} {msg}")
    if ok:
        warn(msg)
        return True, msg
    warn(f"Warning: {msg}")
    if required:
        warn("A restore point was required, so cleanup will not proceed.")
        return False, msg
    if ask is None:
        warn("No way to ask, so cleanup will not proceed without the "
             "restore point you requested.")
        return False, msg
    answer = ask(f"{msg}\nContinue without a restore point? [y/N]: ")
    if str(answer).strip().lower() in ("y", "yes"):
        warn("Continuing without a restore point, as you chose.")
        if log_path:
            _log_line(log_path, f"RESTORE_POINT_{when.upper()} "
                                "SKIPPED_BY_USER_CHOICE")
        return True, msg
    warn("Cleanup stopped. Nothing was deleted.")
    return False, msg

def run_cli(args):
    home = Path(args.home or Path.home())
    cats = default_categories(home)
    if args.only:
        cats = [c for c in cats if c.key in args.only]
    if not args.json:
        print("PC Junk Cleaner")
        print("Preview mode: no files will be deleted." if not args.apply
              else "Nothing is deleted until you confirm a category.")
        print()
    for cat in cats:
        cat.min_size = args.min_size
    grand = 0
    for cat in cats:
        scan_category(cat, home)
        grand += cat.total_bytes
        extra = f"  [{cat.note}]" if cat.note else ""
        count = "" if cat.key == "recycle_bin" else f"{len(cat.files)} files, "
        if not args.json:
            print(f"Checking {cat.label}...")
            print(f"  Found {len(cat.files)} items ({fmt(cat.total_bytes)}).{extra}")
            if cat.skipped:
                print(f"  Skipped {len(cat.skipped)} items. See the report for details.")
            if cat.report_only and cat.admin_command:
                print(f"  Report only — to reclaim, run as admin: {cat.admin_command}")
            for hp, hs in cat.huge:
                print(f"  Large file for review: {fmt(hs)}  {hp}  [{cat.label}]")
        if args.verbose:
            for p, s in sorted(cat.files, key=lambda x: -x[1])[:10]:
                print(f"    {fmt(s):>10s}  {p}")
    if args.json:
        print(json.dumps({"categories": [
            {"key": c.key, "label": c.label, "files": len(c.files),
             "total_bytes": c.total_bytes,
             "skipped": [{"path": str(p), "reason": r} for p, r in c.skipped],
             "huge": [{"path": str(p), "bytes": n} for p, n in c.huge],
             "report_only": c.report_only, "admin_command": c.admin_command}
            for c in cats],
            "total_bytes": grand}, indent=2))
        if not args.apply:
            return 0
    if not args.json:
        total_items = sum(len(c.files) for c in cats)
        print("\nReview before cleanup")
        print(f"Items found: {total_items}")
        print(f"Estimated space: {fmt(grand)}")
        print("Nothing has been deleted.")
        if any(c.skipped for c in cats):
            print("Some items were skipped because they may be in use, "
                  "inaccessible, or not clearly temporary.")
        if total_items == 0:
            print("No eligible temporary files were found.")
    if not args.apply:
        if not args.json:
            print("Preview only. Re-run with --apply to remove items "
                  "(asks per category).")
            if getattr(args, "restore_point", None) not in (None, "none"):
                print("No restore point created in preview mode; it is "
                      "created with --apply (default: before cleanup).")
        return 0
    log_path = log_file_path()
    mode = resolve_restore_mode(getattr(args, "restore_point", None), True)
    want_before, want_after = restore_point_plan(mode)
    warn = (lambda m: print(m, file=sys.stderr)) if args.json else print
    if want_before:
        proceed, _msg = ensure_restore_point(
            "before", log_path=log_path, ask=input,
            required=getattr(args, "require_restore_point", False), warn=warn)
        if not proceed:
            return 2
    total_del = total_freed = 0
    for cat in cats:
        d, f = apply_category(cat, log_path, home=home)
        total_del += d
        total_freed += f
    if want_after:
        # Cleanup already happened; a failed 'after' point only warns.
        ensure_restore_point("after", log_path=log_path,
                             ask=lambda _p: "y", warn=warn)
    skipped_n = sum(len(c.skipped) for c in cats)
    print("\nCleanup finished.")
    print(f"Removed: {total_del}")
    print(f"Skipped: {skipped_n}")
    print(f"Report saved to: {log_path}")
    return 0


# --- Checkbox GUI logic (headless-testable) ---
SAFE_DEFAULT_TICKED = {"user_temp", "windows_temp", "thumb_cache",
                       "crash_dumps", "brave_cache", "chrome_cache", "edge_cache",
                       "gpu_shader_cache", "wer_reports"}
# Never pre-ticked: old_downloads (user files), recycle_bin (permanent).

def default_ticked(cats):
    return {c.key for c in cats if c.key in SAFE_DEFAULT_TICKED and c.files}

def selection_summary(cats, ticked):
    chosen = [c for c in cats if c.key in ticked]
    return chosen, sum(len(c.files) for c in chosen), sum(c.total_bytes for c in chosen)

def confirmation_text(cats, ticked):
    chosen, items, total = selection_summary(cats, ticked)
    lines = ["Erase these ticked categories?", ""]
    for c in chosen:
        count = "size only" if c.key == "recycle_bin" else f"{len(c.files)} items"
        lines.append(f"• {c.label}: {count}, about {fmt(c.total_bytes)}")
        for hp, hs in c.huge:
            lines.append(f"    Large file for review: {fmt(hs)}  {hp}")
    lines += ["", f"Total: {items} items, about {fmt(total)}.",
              "This cannot be undone from this app."]
    if any(c.key == "recycle_bin" for c in chosen):
        lines += ["", "⚠ RECYCLE BIN WARNING: emptying it permanently deletes "
                  "everything in it. Those files cannot be restored."]
    if any(c.key == "old_downloads" for c in chosen):
        lines += ["", "⚠ Old Downloads are your own files — check them first."]
    return "\n".join(lines)

def empty_recycle_bin():
    """Windows SHEmptyRecycleBinW. GUI confirmation already given."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        # SHERB_NOCONFIRMATION|SHERB_NOPROGRESSUI|SHERB_NOSOUND
        rc = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x7)
        return rc == 0
    except Exception:
        return False

def log_file_path():
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) \
        else Path(__file__).parent
    return base / "junk_cleaner.log"

def erase_ticked(cats, ticked, log_path, home=None, progress=None,
                 empty_bin=empty_recycle_bin, restore_before=False,
                 restore_after=False, restore_ask=None,
                 restore_required=False, create_restore=create_restore_point):
    """Erase only ticked categories. Caller must have confirmed with user.
    Returns dict with per-category results. Safety checks stay in
    apply_category (re-validate, links, cloud, changed, locked).
    Restore point: if restore_before and creation fails, restore_ask(msg)
    must return a truthy yes or nothing is erased (never silent)."""
    chosen, _items, _total = selection_summary(cats, ticked)
    results = {}
    if restore_before and chosen:
        if progress:
            progress(0, len(chosen), "Creating restore point before cleanup…")
        ask = None
        if restore_ask is not None:
            ask = lambda _p: "y" if restore_ask(_p) else "n"
        proceed, msg = ensure_restore_point(
            "before", log_path=log_path, ask=ask,
            required=restore_required, create=create_restore,
            warn=lambda m: None)
        results["_restore_point_before"] = {"ok": proceed, "message": msg}
        if not proceed:
            results["_aborted"] = {"reason": "restore point before cleanup failed"}
            return results
    for i, cat in enumerate(chosen):
        if cat.report_only:
            results[cat.key] = {"deleted": 0, "freed": 0, "skipped": 1,
                                "report_only": True}
            continue
        if progress:
            progress(i, len(chosen), f"Erasing {cat.label}…")
        if cat.key == "recycle_bin":
            ok = empty_bin()
            results[cat.key] = {"deleted": 0, "freed": cat.total_bytes if ok else 0,
                                "skipped": 0 if ok else 1, "emptied": ok}
            with open(log_path, "a", encoding="utf-8") as log:
                log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} "
                          f"{'EMPTIED' if ok else 'SKIPPED'} recycle_bin "
                          f"{cat.total_bytes}\n")
            continue
        d, f = apply_category(cat, log_path, confirm=lambda _p, k=cat.key: k,
                              home=home)
        results[cat.key] = {"deleted": d, "freed": f, "skipped": len(cat.skipped)}
    if restore_after and chosen:
        if progress:
            progress(len(chosen), len(chosen),
                     "Creating restore point after cleanup…")
        ok, msg = create_restore()
        _log_line(log_path, f"RESTORE_POINT_AFTER {'OK' if ok else 'FAILED'} {msg}")
        results["_restore_point_after"] = {"ok": ok, "message": msg}
    if progress:
        progress(len(chosen), len(chosen), "Finished.")
    return results

def run_gui():
    import threading
    import tkinter as tk
    from tkinter import messagebox, ttk

    home = Path.home()
    cats = default_categories(home)
    root = tk.Tk()
    root.title("PC Junk Cleaner + Antivirus")
    root.geometry("820x860")
    root.minsize(640, 520)

    tk.Label(root, text="PC Junk Cleaner + Antivirus", font=("Segoe UI", 16, "bold")).pack(pady=(10, 2))
    tk.Label(root, text="Review temporary files and choose what to remove.\n"
                        "Preview first. Nothing is deleted until you confirm.").pack(pady=2)
    # ChatGPT trust #5/#8: protection-status panel, never "fully protected"
    status_panel = tk.Label(root, wraplength=760, justify="left",
        relief="groove", borderwidth=1, padx=10, pady=6,
        text="Protection status: checking engine and virus definitions…")
    status_panel.pack(fill="x", padx=14, pady=4)
    # ChatGPT gap 1: admin-privilege transparency, always visible.
    try:
        import trust as _trust
        _priv = _trust.privilege_status()
        _priv_text = ("🔐 " + _priv["headline"])
    except Exception:
        _priv_text = "🔐 Privilege level unknown; designed for standard user."
    privilege_label = tk.Label(root, wraplength=760, justify="left",
                               text=_priv_text)
    privilege_label.pack(fill="x", padx=14, pady=1)
    def refresh_status_panel():
        def work():
            try:
                import trust
                txt = trust.protection_status_text(trust.protection_status())
            except Exception as e:
                txt = f"Protection unavailable: status check failed: {e}"
            root.after(0, status_panel.config, {"text": txt})
        threading.Thread(target=work, daemon=True).start()

    header = tk.Frame(root); header.pack(fill="x", padx=14, pady=(8, 2))
    for text, w in (("Tick", 6), ("Category", 34), ("Items", 10), ("Estimated space", 18)):
        tk.Label(header, text=text, width=w, anchor="w",
                 font=("Segoe UI", 10, "bold")).pack(side="left")

    # Antigravity CRITICAL (UX): 18 category rows must scroll, otherwise the
    # FreshClam status / Scan / Erase controls are clipped off-screen.
    rows_outer = tk.Frame(root, relief="groove", borderwidth=1)
    rows_outer.pack(fill="both", expand=True, padx=14, pady=4)
    rows_canvas = tk.Canvas(rows_outer, height=200, highlightthickness=0)
    rows_scroll = ttk.Scrollbar(rows_outer, orient="vertical",
                                command=rows_canvas.yview)
    rows_canvas.configure(yscrollcommand=rows_scroll.set)
    rows_scroll.pack(side="right", fill="y")
    rows_canvas.pack(side="left", fill="both", expand=True)
    rows_frame = tk.Frame(rows_canvas)
    rows_window = rows_canvas.create_window((0, 0), window=rows_frame,
                                            anchor="nw")
    rows_frame.bind("<Configure>", lambda e: rows_canvas.configure(
        scrollregion=rows_canvas.bbox("all")))
    rows_canvas.bind("<Configure>", lambda e: rows_canvas.itemconfigure(
        rows_window, width=e.width))
    rows_canvas.bind_all("<MouseWheel>", lambda e: rows_canvas.yview_scroll(
        -1 if e.delta > 0 else 1, "units"))
    tick_vars, row_labels = {}, {}
    for cat in cats:
        row = tk.Frame(rows_frame); row.pack(fill="x", padx=6, pady=3)
        var = tk.BooleanVar(value=False)
        tick_vars[cat.key] = var
        cb = tk.Checkbutton(row, variable=var, width=4,
                            command=lambda: update_total())
        if cat.report_only:
            cb.config(state="disabled")
        cb.pack(side="left")
        label = cat.label + ("  ⚠ permanent" if cat.key == "recycle_bin" else "")
        tk.Label(row, text=label, width=34, anchor="w").pack(side="left")
        items = tk.Label(row, text="—", width=10, anchor="w"); items.pack(side="left")
        size = tk.Label(row, text="—", width=18, anchor="w"); size.pack(side="left")
        row_labels[cat.key] = (items, size)

    total_label = tk.Label(root, text="Ticked: 0 items, about 0 B",
                           font=("Segoe UI", 11, "bold"))
    total_label.pack(pady=4)
    restore_before_var = tk.BooleanVar(value=True)   # pre-ticked
    restore_after_var = tk.BooleanVar(value=False)
    restore_frame = tk.Frame(root); restore_frame.pack(pady=2)
    tk.Checkbutton(restore_frame, variable=restore_before_var,
                   text="Create restore point before cleanup").pack(side="left", padx=6)
    tk.Checkbutton(restore_frame, variable=restore_after_var,
                   text="…and after cleanup").pack(side="left", padx=6)
    tk.Label(root, text="Restore points need administrator rights + System "
                        "Protection on. If one fails, you'll be asked before "
                        "anything is erased.").pack(pady=1)
    av_status = tk.Label(root, wraplength=720, justify="center",
        text="Companion scanner, not a replacement for Windows Security. Checking virus database…")
    av_status.pack(pady=2)
    use_clamscan_var = tk.BooleanVar(value=True)
    install_btn = None
    def av_status_text(antivirus, r=None):
        tools = antivirus.find_clamav_tools()
        db = antivirus.db_status()
        if not tools["installed"]:
            return ("Protection unavailable: no bundled or system ClamAV was "
                    "found, so the virus database cannot be updated. Use the "
                    "all-in-one build, or install ClamAV for Windows from "
                    "the official site only: " + antivirus.CLAMAV_DOWNLOAD_URL)
        vers = ", ".join(f"{f['name']} v{f['version']}" for f in db["files"]
                         if f["version"]) or "no database yet"
        age = ("unknown age" if db["age_hours"] is None
               else f"{db['age_hours']:.1f}h old")
        stale = " — STALE, update needed" if db["stale"] else ""
        head = f"Antivirus database: {r['status']}. " if r else ""
        origin = {"bundled": "bundled ClamAV", "system": "system ClamAV",
                  "path": "ClamAV (PATH)"}.get(tools.get("source"), "ClamAV")
        return (head + f"{origin}: FreshClam {'found' if tools['freshclam'] else 'missing'}; "
                f"clamscan {'found' if tools['clamscan'] else 'missing'}. "
                f"DB {vers} ({db['total_signatures']:,} signatures, {age}){stale}.")
    def refresh_install_btn(antivirus):
        nonlocal install_btn
        if not antivirus.find_clamav_tools()["installed"] and install_btn is None:
            import webbrowser
            install_btn = tk.Button(av_frame, text="Get ClamAV (official clamav.net)",
                command=lambda: webbrowser.open(antivirus.CLAMAV_DOWNLOAD_URL))
            install_btn.pack(side="left", padx=4)
    def av_update(force=False):
        def work():
            try:
                import antivirus
                # First open (all-in-one): extract bundled ClamAV to its
                # stable per-user folder, then auto-download the virus
                # database via bundled FreshClam if none exists yet.
                # Later opens: normal stale-check update. Background
                # thread, so first-run extraction/download never freezes
                # the window; status label reports progress/result.
                setup = antivirus.first_run_setup(force=force)
                r = setup["update"]
                msg = r.get("guidance") or av_status_text(antivirus, r)
                root.after(0, refresh_install_btn, antivirus)
            except Exception as e:
                msg = f"Protection unavailable: database update failed: {e}"
            root.after(0, av_status.config, {"text": msg})
            refresh_status_panel()
        threading.Thread(target=work, daemon=True).start()
    def av_scan():
        from tkinter import filedialog
        folder = filedialog.askdirectory(title="Folder to virus-scan")
        if not folder: return
        def work():
            import antivirus
            antivirus.update_databases()
            tools = antivirus.find_clamav_tools()
            if use_clamscan_var.get() and tools.get("clamscan"):
                results, meta = antivirus.clamscan_paths([folder])
                summ = meta["summary"]; protection = meta["protection_available"]
            else:
                db = antivirus.load_databases()
                allr = antivirus.scan_paths([folder], db=db, detailed=True)
                summ = antivirus.scan_summary(allr)
                results = [r for r in allr if r.verdict != "clean"]
                protection = db.protection_available
            def done():
                if not protection and not results:
                    messagebox.showwarning("Virus scan", "Protection unavailable: virus database/engine "
                        "missing, corrupt, or scan error — this is NOT a clean result. "
                        f"Scanned {summ['scanned']}, not scanned {summ['not_scanned']}.")
                    return
                # Antigravity HIGH: infected + scan errors must still show
                # the threats found, flagged as an incomplete scan.
                incomplete = ("" if protection else
                    "WARNING: scan was INCOMPLETE (some files not scanned) — "
                    "threats below are real, but this is not a full clean bill.\n\n")
                if not results:
                    messagebox.showinfo("Virus scan", f"No threats found. Scanned {summ['scanned']}, not scanned {summ['not_scanned']}.")
                    return
                lines = [f"[{r.verdict.upper()}] {r.path}\n  " + "; ".join(r.findings) for r in results]
                mal = [r for r in results if r.verdict == "malicious"]
                if mal and messagebox.askyesno("Threats found", incomplete + "\n\n".join(lines) +
                        f"\n\nQuarantine {len(mal)} malicious file(s)? (never auto-deleted)"):
                    done_q = 0
                    for r in mal:
                        try:
                            antivirus.quarantine(r.path, expected_sha256=r.sha256 or None,
                                reason='; '.join(r.findings) or r.verdict)
                            done_q += 1
                        except Exception as e:
                            lines.append(f"Quarantine refused: {r.path}: {e}")
                    messagebox.showinfo("Quarantined", f"{done_q} file(s) quarantined.")
                else:
                    messagebox.showwarning("Scan findings", incomplete + "\n\n".join(lines))
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()
    av_frame = tk.Frame(root); av_frame.pack(pady=2)
    tk.Button(av_frame, text="Update virus database (FreshClam)",
              command=lambda: av_update(force=True)).pack(side="left", padx=4)
    tk.Button(av_frame, text="🦠 Virus-scan a folder…", command=av_scan).pack(side="left", padx=4)
    tk.Checkbutton(av_frame, variable=use_clamscan_var,
                   text="Use ClamAV engine (bundled if present)").pack(side="left", padx=4)
    def show_about():
        import antivirus
        win = tk.Toplevel(root)
        win.title("About / licenses")
        win.geometry("640x520")
        txt = tk.Text(win, wrap="word")
        txt.pack(fill="both", expand=True, padx=10, pady=10)
        txt.insert("1.0", antivirus.about_text())
        txt.config(state="disabled")
        tk.Button(win, text="Close", command=win.destroy).pack(pady=(0, 10))
    tk.Button(av_frame, text="About / licenses",
              command=show_about).pack(side="left", padx=4)
    def do_repair():
        def work():
            try:
                import trust
                msg = "\n".join(trust.repair())
            except Exception as e:
                msg = f"Repair failed: {e}"
            root.after(0, lambda: messagebox.showinfo(
                "Repair / reinstall", msg + "\n\nYour quarantine and "
                "virus database were kept. Press Update virus database "
                "to re-verify definitions."))
            refresh_status_panel()
        threading.Thread(target=work, daemon=True).start()
    tk.Button(av_frame, text="Repair / reinstall",
              command=do_repair).pack(side="left", padx=4)
    def show_bloatware():
        # 1-click bloatware: detect -> tick known -> confirm + restore
        # point -> uninstall. Ambiguous = report-only (disabled tick).
        win = tk.Toplevel(root); win.title("Pre-installed bloatware")
        win.geometry("680x560")
        tk.Label(win, wraplength=640, justify="left", text=
            "Detected OEM / trial / adware apps. Tick known bloatware to "
            "uninstall it. Ambiguous items (security trials, OEM support "
            "tools) are report-only - uninstall those manually if you "
            "are sure. System-critical apps are never listed.").pack(padx=10, pady=8)
        frame = tk.Frame(win); frame.pack(fill="both", expand=True, padx=10)
        status_b = tk.Label(win, text="Scanning installed apps…")
        status_b.pack(pady=4)
        vars_b, items_b = {}, []
        def work():
            try:
                import bloatware
                bloatware.update_db()  # stale-check, signed when key set
                found = bloatware.detect()
            except Exception as e:
                root.after(0, status_b.config, {"text": f"Scan failed: {e}"}); return
            def fill():
                items_b.extend(found)
                if not found:
                    status_b.config(text="No known pre-installed bloatware found.")
                for it in found:
                    row = tk.Frame(frame); row.pack(fill="x", pady=2)
                    v = tk.BooleanVar(value=False)  # nothing auto-ticked (team)
                    vars_b[id(it)] = v
                    cb = tk.Checkbutton(row, variable=v)
                    if it.report_only: cb.config(state="disabled")
                    cb.pack(side="left")
                    tag = it.category + ("" if it.tickable else " — report only")
                    tk.Label(row, anchor="w", text=f"{it.display}  [{tag}]  ({it.source})").pack(side="left")
                if found:
                    status_b.config(text=f"{sum(i.tickable for i in found)} tickable, "
                        f"{sum(i.report_only for i in found)} report-only.")
            root.after(0, fill)
        threading.Thread(target=work, daemon=True).start()
        def do_erase():
            ticked = [i for i in items_b if i.tickable and vars_b[id(i)].get()]
            if not ticked:
                messagebox.showinfo("Bloatware", "Nothing ticked."); return
            names = "\n".join("• " + i.display for i in ticked)
            if not messagebox.askyesno("Uninstall bloatware?",
                    f"Uninstall {len(ticked)} app(s)?\n\n{names}\n\n"
                    "A restore point will be created first."):
                return
            def run():
                import bloatware
                ok, _msg = ensure_restore_point("before", log_file_path(),
                                                required=True)
                if not ok:
                    root.after(0, lambda: messagebox.showwarning(
                        "Bloatware", "Restore point failed - nothing uninstalled."))
                    return
                removed, skipped = bloatware.erase(ticked)
                msg = f"Uninstalled: {len(removed)}" + (
                    "\n" + "\n".join(removed) if removed else "")
                if skipped:
                    msg += "\nSkipped:\n" + "\n".join(f"{n}: {r}" for n, r in skipped)
                root.after(0, lambda: messagebox.showinfo("Bloatware", msg))
            threading.Thread(target=run, daemon=True).start()
        btns = tk.Frame(win); btns.pack(pady=8)
        tk.Button(btns, text="🗑 Erase ticked bloatware", command=do_erase,
                  font=("Segoe UI", 11, "bold")).pack(side="left", padx=6)
        tk.Button(btns, text="Close", command=win.destroy).pack(side="left", padx=6)
    tk.Button(av_frame, text="Pre-installed bloatware",
              command=show_bloatware).pack(side="left", padx=4)
    # --- ChatGPT gaps: quarantine recovery / update transparency /
    # Trust & Safety onboarding / admin transparency ---
    trust_frame = tk.Frame(root); trust_frame.pack(pady=2)
    def show_text_window(title, text, geometry="680x560"):
        win = tk.Toplevel(root); win.title(title); win.geometry(geometry)
        txt = tk.Text(win, wrap="word"); txt.pack(fill="both", expand=True, padx=10, pady=10)
        txt.insert("1.0", text); txt.config(state="disabled")
        tk.Button(win, text="Close", command=win.destroy).pack(pady=(0, 10))
        return win
    def show_privilege():
        import trust
        show_text_window("Administrator rights - transparency",
                         trust.privilege_status_text())
    def show_onboarding(mark_seen=True):
        import trust
        win = tk.Toplevel(root); win.title(trust.ONBOARDING_TITLE)
        win.geometry("680x600"); win.transient(root); win.grab_set()
        txt = tk.Text(win, wrap="word"); txt.pack(fill="both", expand=True, padx=10, pady=10)
        txt.insert("1.0", trust.onboarding_text()); txt.config(state="disabled")
        def understood():
            if mark_seen:
                try: trust.mark_onboarding_seen()
                except Exception: pass
            win.destroy()
        tk.Button(win, text="I understand", font=("Segoe UI", 11, "bold"),
                  command=understood).pack(pady=(0, 10))
        win.protocol("WM_DELETE_WINDOW", understood)
    def show_quarantine():
        win = tk.Toplevel(root); win.title("Quarantine recovery")
        win.geometry("760x560")
        tk.Label(win, wraplength=720, justify="left", text=
            "Quarantined files are kept here, never auto-deleted. "
            "Restore puts a file back at its original path (refused if "
            "something already exists there). Only restore files you "
            "recognise and trust.").pack(padx=10, pady=8)
        frame = tk.Frame(win); frame.pack(fill="both", expand=True, padx=10)
        status_q = tk.Label(win, text="Loading quarantine…"); status_q.pack(pady=4)
        vars_q, entries_q = {}, []
        def fill():
            for w in frame.winfo_children(): w.destroy()
            vars_q.clear(); entries_q.clear()
            try:
                import antivirus
                found = antivirus.list_quarantine()
            except Exception as e:
                status_q.config(text=f"Could not read quarantine: {e}"); return
            entries_q.extend(found)
            if not found:
                status_q.config(text="Quarantine is empty.")
            for e in found:
                row = tk.Frame(frame); row.pack(fill="x", pady=2)
                v = tk.BooleanVar(value=False); vars_q[e["id"]] = v
                cb = tk.Checkbutton(row, variable=v)
                if not e["valid"]: cb.config(state="disabled")
                cb.pack(side="left")
                label = (f"{e['original'] or '(unknown path)'}\n"
                         f"    {e['quarantined_at'] or 'time unknown'} - "
                         f"{e['reason'] or e['problem']}")
                tk.Label(row, anchor="w", justify="left", text=label).pack(side="left")
            if found:
                status_q.config(text=f"{sum(e['valid'] for e in found)} restorable, "
                    f"{sum(not e['valid'] for e in found)} invalid/kept for record.")
        def do_restore():
            ticked = [e for e in entries_q if e["valid"] and vars_q[e["id"]].get()]
            if not ticked:
                messagebox.showinfo("Quarantine", "Nothing ticked."); return
            names = "\n".join("• " + e["original"] for e in ticked)
            if not messagebox.askyesno("Restore quarantined files?",
                    f"Restore {len(ticked)} file(s) to their original "
                    f"paths?\n\n{names}\n\nOnly restore files you "
                    "recognise and trust."):
                return
            import antivirus
            done, failed = [], []
            for e in ticked:
                try:
                    done.append(str(antivirus.restore_quarantined(e["quar_path"])))
                except Exception as ex:
                    failed.append(f"{e['original']}: {ex}")
            msg = f"Restored: {len(done)}" + ("\n" + "\n".join(done) if done else "")
            if failed: msg += "\nRefused:\n" + "\n".join(failed)
            messagebox.showinfo("Quarantine recovery", msg); fill()
        btns = tk.Frame(win); btns.pack(pady=8)
        tk.Button(btns, text="Restore ticked files", command=do_restore,
                  font=("Segoe UI", 11, "bold")).pack(side="left", padx=6)
        tk.Button(btns, text="Refresh", command=fill).pack(side="left", padx=6)
        tk.Button(btns, text="Close", command=win.destroy).pack(side="left", padx=6)
        fill()
    def check_app_update():
        def work():
            try:
                import updater
                st = updater.update_status()
                text = updater.update_status_text(st)
                info = st.get("info")
            except Exception as e:
                root.after(0, lambda: messagebox.showwarning(
                    "App updates", f"Update check failed: {e}\nNothing was downloaded."))
                return
            def offer():
                if not info:
                    messagebox.showinfo("App updates", text); return
                if not messagebox.askyesno("App updates", text +
                        "\n\nDownload and verify this update now? "
                        "It will not run automatically."):
                    return
                def dl():
                    import updater
                    from pathlib import Path as _P
                    dest = _P.home() / "Downloads" / "pc-junk-cleaner-antivirus-update"
                    path, report = updater.download_and_verify_report(info, dest)
                    def done():
                        if path is None:
                            # Hard stop: failed verification, never run.
                            messagebox.showerror("Update BLOCKED",
                                updater.update_status_text(
                                    {**st, "signature_status": report["signature_status"],
                                     "message": report["message"]}))
                            return
                        if messagebox.askyesno("Update verified",
                                report["message"] + f"\n\nSaved to {path}\n"
                                "Launch it now?"):
                            if not updater.launch_verified_update(path):
                                messagebox.showerror("Update BLOCKED",
                                    "Launch refused: signature re-verification "
                                    "failed. The update will not be run.")
                    root.after(0, done)
                threading.Thread(target=dl, daemon=True).start()
            root.after(0, offer)
        threading.Thread(target=work, daemon=True).start()
    tk.Button(trust_frame, text="Quarantine recovery",
              command=show_quarantine).pack(side="left", padx=4)
    tk.Button(trust_frame, text="Check for app updates",
              command=check_app_update).pack(side="left", padx=4)
    tk.Button(trust_frame, text="Trust & Safety",
              command=lambda: show_onboarding(mark_seen=False)).pack(side="left", padx=4)
    tk.Button(trust_frame, text="Why admin rights?",
              command=show_privilege).pack(side="left", padx=4)
    # First-run onboarding (once per onboarding version).
    try:
        import trust as _t
        if _t.should_show_onboarding():
            root.after(400, show_onboarding)
    except Exception:
        pass
    refresh_status_panel()
    av_update()  # update-on-open via FreshClam if DB stale (>24h), fail-closed
    threading.Thread(target=lambda: __import__('bloatware').update_db(),
                     daemon=True).start()  # bloatware DB if stale (>7d)
    progress = ttk.Progressbar(root, mode="determinate", maximum=100)
    progress.pack(fill="x", padx=14, pady=2)
    status = tk.Label(root, text="Ready to scan. Press Scan — nothing will be deleted.")
    status.pack(pady=2)

    tk.Label(root, text="Skipped items and reasons:", anchor="w").pack(fill="x", padx=14)
    skip_box = tk.Text(root, height=4, wrap="word")
    # Not expand=True: Scan/Erase buttons below must stay on-screen at
    # default size (Antigravity remaining UX critical).
    skip_box.pack(fill="x", padx=14, pady=(0, 6))
    skip_box.insert("1.0", "Skips will be listed here after scanning/erasing.")
    skip_box.config(state="disabled")

    def ticked():
        return {k for k, v in tick_vars.items() if v.get()}

    def update_total():
        _c, items, total = selection_summary(cats, ticked())
        total_label.config(text=f"Ticked: {items} items, about {fmt(total)}")

    def show_skips():
        lines = []
        for cat in cats:
            for path, reason in cat.skipped:
                lines.append(f"[{cat.label}] {reason} {path}")
            for hp, hs in cat.huge:
                lines.append(f"[{cat.label}] Large file for review: {fmt(hs)}  {hp}")
        skip_box.config(state="normal"); skip_box.delete("1.0", "end")
        skip_box.insert("1.0", "\n".join(lines) if lines else "Nothing was skipped.")
        skip_box.config(state="disabled")

    def set_busy(busy):
        for b in (scan_btn, erase_btn, safe_btn, clear_btn):
            b.config(state="disabled" if busy else "normal")

    def do_scan():
        set_busy(True); progress.config(value=0)
        def work():
            for i, cat in enumerate(cats):
                root.after(0, status.config, {"text": f"Checking {cat.label}…"})
                scan_category(cat, home)
                root.after(0, progress.config, {"value": (i + 1) * 100 // len(cats)})
            def done():
                defaults = default_ticked(cats)
                for cat in cats:
                    tick_vars[cat.key].set(cat.key in defaults)
                    items, size = row_labels[cat.key]
                    items.config(text="—" if cat.key == "recycle_bin" else str(len(cat.files)))
                    size.config(text=fmt(cat.total_bytes))
                update_total(); show_skips(); set_busy(False)
                grand = sum(c.total_bytes for c in cats)
                status.config(text=f"Scan complete. Found about {fmt(grand)}. "
                                   "Nothing has been deleted. Tick categories, then erase.")
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()

    def confirm_and_erase():
        chosen = ticked()
        if not chosen:
            messagebox.showinfo("Nothing ticked", "Tick at least one category first.")
            return
        # Custom confirmation listing ticked categories + total; Recycle Bin
        # needs its own extra acknowledgement tickbox.
        dlg = tk.Toplevel(root); dlg.title("Confirm erase"); dlg.transient(root)
        dlg.grab_set(); dlg.geometry("560x420")
        rp = []
        if restore_before_var.get():
            rp.append("before")
        if restore_after_var.get():
            rp.append("after")
        rp_line = ("\n\nRestore point: " + " + ".join(rp) + " cleanup."
                   if rp else "\n\nRestore point: none.")
        tk.Label(dlg, text=confirmation_text(cats, chosen) + rp_line, justify="left",
                 anchor="nw", wraplength=520).pack(fill="both", expand=True, padx=12, pady=10)
        ack = tk.BooleanVar(value="recycle_bin" not in chosen)
        if "recycle_bin" in chosen:
            tk.Checkbutton(dlg, variable=ack, wraplength=520, justify="left",
                           text="I understand emptying the Recycle Bin is permanent "
                                "and those files cannot be restored.",
                           command=lambda: erase_confirm.config(
                               state="normal" if ack.get() else "disabled")).pack(padx=12)
        btns = tk.Frame(dlg); btns.pack(pady=10)
        tk.Button(btns, text="Keep them", width=16, command=dlg.destroy).pack(side="left", padx=6)
        erase_confirm = tk.Button(btns, text="Erase ticked categories", width=24,
                                  state="normal" if ack.get() else "disabled",
                                  command=lambda: (dlg.destroy(), do_erase(chosen)))
        erase_confirm.pack(side="left", padx=6)

    def do_erase(chosen):
        set_busy(True); progress.config(value=0)
        log_path = log_file_path()
        def prog(i, n, msg):
            root.after(0, status.config, {"text": msg})
            root.after(0, progress.config, {"value": i * 100 // max(n, 1)})
        def ask_continue(msg):
            # Called from worker thread; show dialog on main thread, wait.
            import threading as _t
            done, answer = _t.Event(), {}
            def show():
                answer["yes"] = messagebox.askyesno(
                    "Restore point not created",
                    msg + "\n\nContinue erasing WITHOUT a restore point?")
                done.set()
            root.after(0, show)
            done.wait()
            return answer.get("yes", False)
        def work():
            results = erase_ticked(
                cats, chosen, log_path, home=home, progress=prog,
                restore_before=restore_before_var.get(),
                restore_after=restore_after_var.get(),
                restore_ask=ask_continue)
            cat_results = [r for k, r in results.items()
                           if not k.startswith("_")]
            deleted = sum(r.get("deleted", 0) for r in cat_results)
            freed = sum(r.get("freed", 0) for r in cat_results)
            skipped = sum(r.get("skipped", 0) for r in cat_results)
            rp_notes = [results[k]["message"] for k in
                        ("_restore_point_before", "_restore_point_after")
                        if k in results]
            if "_aborted" in results:
                def aborted():
                    show_skips(); set_busy(False)
                    status.config(text="Cleanup stopped — restore point was "
                                       "not created. Nothing was deleted.")
                    messagebox.showwarning(
                        "Cleanup stopped",
                        "\n".join(rp_notes) +
                        "\n\nNothing was deleted.")
                root.after(0, aborted)
                return
            def done():
                show_skips(); set_busy(False)
                status.config(text=f"Finished. Removed {deleted} items "
                                   f"(about {fmt(freed)}); skipped {skipped}. "
                                   f"Report saved to: {log_path}. Press Scan to refresh.")
                messagebox.showinfo("Cleanup finished",
                                    f"Removed: {deleted}\nSkipped: {skipped}\n"
                                    f"Estimated space freed: {fmt(freed)}\n"
                                    + ("\n".join(rp_notes) + "\n" if rp_notes else "")
                                    + f"Report saved to: {log_path}")
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()

    btns = tk.Frame(root); btns.pack(pady=8)
    scan_btn = tk.Button(btns, text="Scan", width=16, command=do_scan)
    scan_btn.pack(side="left", padx=4)
    safe_btn = tk.Button(btns, text="Tick safe categories", width=20,
                         command=lambda: ([tick_vars[c.key].set(c.key in default_ticked(cats))
                                           for c in cats], update_total()))
    safe_btn.pack(side="left", padx=4)
    clear_btn = tk.Button(btns, text="Untick all", width=14,
                          command=lambda: ([v.set(False) for v in tick_vars.values()],
                                           update_total()))
    clear_btn.pack(side="left", padx=4)
    erase_btn = tk.Button(root, text="🗑  Erase ticked categories",
                          font=("Segoe UI", 14, "bold"), bg="#c0392b", fg="white",
                          activebackground="#96281b", activeforeground="white",
                          height=2, command=confirm_and_erase)
    erase_btn.pack(fill="x", padx=14, pady=(0, 12))
    root.mainloop()
    return 0

def main(argv=None):
    ap = argparse.ArgumentParser(description="Safe Windows junk cleaner (dry-run by default)")
    ap.add_argument("--apply", action="store_true",
                    help="actually delete, with per-category confirmation")
    ap.add_argument("--gui", action="store_true", help="launch tkinter GUI")
    ap.add_argument("--only", nargs="+", metavar="KEY", help="only these categories")
    ap.add_argument("--verbose", action="store_true", help="show 10 largest files per category")
    ap.add_argument("--home", help="override home dir (testing)")
    ap.add_argument("--json", action="store_true", help="JSON report (Antigravity)")
    ap.add_argument("--min-size", type=int, default=0, metavar="BYTES",
                    help="only files at least this many bytes")
    ap.add_argument("--restore-point", choices=RESTORE_POINT_MODES,
                    default=None, metavar="{before,after,both,none}",
                    help="create a System Restore point before/after cleanup "
                         "(default: before when --apply, none in preview). "
                         "Needs admin + System Protection on; on failure you "
                         "are asked before anything is deleted")
    ap.add_argument("--require-restore-point", action="store_true",
                    help="abort cleanup if the before restore point fails "
                         "(never ask, never proceed without it)")
    ap.add_argument("--update-db", action="store_true", help="update ClamAV virus DBs")
    ap.add_argument("--av-scan", nargs="+", metavar="PATH", help="virus-scan paths")
    ap.add_argument("--quarantine", action="store_true", help="quarantine malicious finds")
    ap.add_argument("--av-engine", choices=("auto", "builtin", "clamscan"),
                    default="auto", help="virus scan engine (auto=clamscan if installed)")
    args = ap.parse_args(argv)
    if args.update_db or args.av_scan:
        import antivirus
        av_args = (["--update"] if args.update_db else []) + \
            (["--scan", *args.av_scan] if args.av_scan else []) + \
            (["--quarantine"] if args.quarantine else []) + \
            ["--engine", args.av_engine] + \
            (["--json"] if args.json else [])
        return antivirus.main(av_args)
    if args.gui or getattr(sys, "frozen", False):
        return run_gui()
    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
