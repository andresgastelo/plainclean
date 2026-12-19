#!/usr/bin/env python3
"""Safe Windows junk cleaner. Stdlib only.

Safety model:
- Scan/report is the default. Nothing is deleted without --apply.
- --apply asks for per-category confirmation (type the category key).
- Never touches Documents, Desktop, or Pictures (hard deny-list).
- Every deletion is logged to plainclean.log next to this script.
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
    description = description or time.strftime("PlainClean %Y-%m-%d %H:%M:%S")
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
        print("PlainClean")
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
    lines = ["Clean these ticked items?", ""]
    for c in chosen:
        count = "size only" if c.key == "recycle_bin" else f"{len(c.files)} items"
        lines.append(f"\u2022 {plain_category_label(c)[0]}: {count}, about {fmt(c.total_bytes)}")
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
    return base / "plainclean.log"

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

# --- GUI redesign model (headless-testable) ---
# One big primary button, plain language, two clear sections:
# Clean (junk + bloatware) and Protect (viruses + hardening).
# Technical/report-only detail lives under "advanced details", collapsed
# by default. Safety confirmations are unchanged.
APP_NAME = "PlainClean"
APP_TAGLINE = ("Clean up junk, check for viruses, and remove unwanted "
               "apps. You choose - nothing happens without your OK.")
TRADEMARK_DISCLAIMER = "Independent open-source project."
GUI_SECTIONS = (
    ("Clean", "Free up space: junk files, unwanted pre-installed apps, "
              "turning off Copilot/OneDrive, and a PC check-up "
              "(prep, repair, optimize)."),
    ("Protect", "Check for viruses, make this PC safer, get a "
                "second-opinion scan, block Edge, and check updates "
                "and USB drives."),
)
# key -> (plain label, one-line help). No jargon in the main view.
PLAIN_CATEGORY_LABELS = {
    "user_temp": ("Temporary files",
                  "Leftovers from apps you have used. Safe to remove."),
    "windows_temp": ("Windows temporary files",
                     "Leftovers Windows no longer needs."),
    "thumb_cache": ("Picture and icon previews",
                    "Windows rebuilds these as needed."),
    "crash_dumps": ("Crash reports",
                    "Old records from apps that stopped working."),
    "old_downloads": ("Old downloads (over 90 days) \u26a0",
                      "These are your files. Check before ticking."),
    "brave_cache": ("Brave browser leftovers",
                    "Temporary web files. Close Brave first if items are skipped."),
    "chrome_cache": ("Chrome browser leftovers",
                     "Temporary web files. Close Chrome first if items are skipped."),
    "edge_cache": ("Edge browser leftovers",
                   "Temporary web files. Close Edge first if items are skipped."),
    "gpu_shader_cache": ("Game and graphics leftovers",
                         "Games rebuild these; the first launch may stutter."),
    "wer_reports": ("Windows problem reports",
                    "Old reports Windows sent or saved about problems."),
    "hiberfil": ("Hibernation file (advanced, report only)",
                 "Not deleted by this app."),
    "windows_old": ("Previous Windows files (advanced, report only)",
                    "Not deleted by this app."),
    "winsxs_dism": ("Windows system store (advanced, report only)",
                    "Not deleted by this app."),
    "windows_update_cache": ("Windows Update leftovers (advanced, report only)",
                             "Not deleted by this app."),
    "delivery_optimization": ("Update sharing files (advanced, report only)",
                              "Not deleted by this app."),
    "reserved_storage": ("Reserved space for updates (advanced, report only)",
                         "Not deleted by this app."),
    "restore_points": ("Safety restore points (advanced, report only)",
                       "Not deleted by this app."),
    "recycle_bin": ("Recycle Bin \u26a0",
                    "Emptying this is permanent. Those files cannot be restored."),
}

def plain_category_label(cat):
    """(label, help) in plain language; falls back to technical label."""
    return PLAIN_CATEGORY_LABELS.get(cat.key, (cat.label, cat.note or ""))

# Accessible palette: every text/background pair meets WCAG AA (>= 4.5:1)
# for normal text; checked by tests via contrast_ratio().
GUI_COLORS = {
    "background": "#FFFFFF", "text": "#1A1A1A", "muted": "#3D3D3D",
    "primary_background": "#0B5394", "primary_text": "#FFFFFF",
    "danger_background": "#B3261E", "danger_text": "#FFFFFF",
}

def _relative_luminance(hex_color):
    h = hex_color.lstrip("#")
    rgb = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]

def contrast_ratio(foreground, background):
    lo, hi = sorted((_relative_luminance(foreground),
                     _relative_luminance(background)))
    return (hi + 0.05) / (lo + 0.05)

def primary_action_state(scanned, ticked_count, busy, total_bytes=0):
    """(button text, enabled) for the one big primary button.

    Scan my PC -> (tick choices) -> Clean now. Cleaning still goes
    through the full confirmation dialog; this only labels the button.
    """
    if busy:
        return "Working\u2026 please wait", False
    if not scanned:
        return "Scan my PC", True
    if ticked_count:
        return f"Clean now \u2014 about {fmt(total_bytes)}", True
    return "Scan again", True


def run_gui():
    import threading
    import tkinter as tk
    from tkinter import messagebox, ttk

    home = Path.home()
    cats = default_categories(home)
    root = tk.Tk()
    root.title(APP_NAME)
    root.geometry("900x900")
    root.minsize(720, 620)
    root.configure(bg=GUI_COLORS["background"])
    style = ttk.Style(root)
    style.configure("TNotebook.Tab", font=("Segoe UI", 13, "bold"),
                    padding=(18, 8))
    state = {"scanned": False, "busy": False}

    tk.Label(root, text=APP_NAME, font=("Segoe UI", 22, "bold"),
             bg=GUI_COLORS["background"], fg=GUI_COLORS["text"]).pack(pady=(12, 0))
    tk.Label(root, text=APP_TAGLINE, font=("Segoe UI", 12),
             wraplength=820, justify="center",
             bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"]).pack(pady=(2, 8))
    # The one big primary button: Scan my PC, then Clean now.
    # (primary_action is defined below; the lambda resolves it on click.)
    primary_btn = tk.Button(
        root, text="Scan my PC", font=("Segoe UI", 16, "bold"), height=2,
        bg=GUI_COLORS["primary_background"], fg=GUI_COLORS["primary_text"],
        activebackground=GUI_COLORS["primary_background"],
        activeforeground=GUI_COLORS["primary_text"],
        command=lambda: primary_action())
    primary_btn.pack(fill="x", padx=18, pady=(0, 6))
    progress = ttk.Progressbar(root, mode="determinate", maximum=100)
    progress.pack(fill="x", padx=18, pady=2)
    status = tk.Label(root, font=("Segoe UI", 12), wraplength=820,
                      justify="center", bg=GUI_COLORS["background"],
                      fg=GUI_COLORS["text"],
                      text="Ready when you are. Press Scan my PC - "
                           "looking is free, nothing will be deleted.")
    status.pack(pady=(2, 8))
    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=12, pady=4)

    # --- Scrollable pages -------------------------------------------------
    # Every long page gets its own visible vertical scroller, so no
    # setting is ever hidden below the window edge and the user never
    # has to resize the app to reach a tickbox or button. Clean and
    # Protect each scroll as a whole page; the junk list, hardening
    # checklist, and Clean-now confirmation keep their own nested
    # scrollers too. One mouse-wheel dispatcher scrolls the innermost
    # scrollable area under the pointer (nested lists win over the page).
    def _mousewheel_scroll(event):
        widget = root.winfo_containing(event.x_root, event.y_root)
        while widget is not None:
            canvas = getattr(widget, "_plainclean_scroll_canvas", None)
            if canvas is not None:
                if getattr(event, "delta", 0):
                    step = -1 if event.delta > 0 else 1
                elif getattr(event, "num", None) == 4:
                    step = -1
                elif getattr(event, "num", None) == 5:
                    step = 1
                else:
                    return
                canvas.yview_scroll(step, "units")
                return "break"
            widget = getattr(widget, "master", None)
    root.bind_all("<MouseWheel>", _mousewheel_scroll)
    root.bind_all("<Button-4>", _mousewheel_scroll)
    root.bind_all("<Button-5>", _mousewheel_scroll)

    def make_scrollable(parent, height=None):
        """(inner_frame, canvas, scrollbar) filling parent.

        Pack/grid children into inner_frame. The scrollbar is always
        visible on the right; the inner frame tracks the canvas width
        so text wrapping follows window resizes.
        """
        outer = tk.Frame(parent, bg=GUI_COLORS["background"])
        outer.pack(fill="both", expand=True)
        outer.rowconfigure(0, weight=1)
        outer.columnconfigure(0, weight=1)
        canvas = tk.Canvas(outer, height=height or 1,
                           highlightthickness=0,
                           bg=GUI_COLORS["background"])
        scrollbar = ttk.Scrollbar(outer, orient="vertical",
                                  command=canvas.yview)
        hscrollbar = ttk.Scrollbar(outer, orient="horizontal",
                                   command=canvas.xview)
        canvas.configure(yscrollcommand=scrollbar.set,
                         xscrollcommand=hscrollbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        hscrollbar.grid(row=1, column=0, sticky="ew")
        inner = tk.Frame(canvas, bg=GUI_COLORS["background"])
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        def _fit(_event=None):
            # Inner is at least as wide as the canvas (text wraps to
            # the window) and wider when content needs it (then the
            # horizontal scroller reaches the rest - nothing clipped).
            width = max(canvas.winfo_width(), inner.winfo_reqwidth())
            canvas.itemconfigure(window, width=width)
            canvas.configure(scrollregion=canvas.bbox("all"))
        inner.bind("<Configure>", _fit)
        canvas.bind("<Configure>", _fit)
        canvas._plainclean_scroll_canvas = canvas
        inner._plainclean_scroll_canvas = canvas
        return inner, canvas, scrollbar

    clean_page = tk.Frame(notebook, bg=GUI_COLORS["background"])
    protect_page = tk.Frame(notebook, bg=GUI_COLORS["background"])
    for tab, (name, _desc) in zip((clean_page, protect_page), GUI_SECTIONS):
        notebook.add(tab, text=name)
    clean_tab, clean_canvas, clean_scrollbar = make_scrollable(clean_page)
    protect_tab, protect_canvas, protect_scrollbar = make_scrollable(
        protect_page)
    tk.Label(clean_tab, font=("Segoe UI", 12), wraplength=800,
             justify="left", bg=GUI_COLORS["background"],
             fg=GUI_COLORS["text"],
             text="1. Press Scan my PC.  2. Tick what to remove "
                  "(safe choices are ticked for you).  "
                  "3. Press Clean now and check the list.").pack(
                      anchor="w", padx=14, pady=(10, 4))
    tk.Label(protect_tab, font=("Segoe UI", 14, "bold"),
             bg=GUI_COLORS["background"], fg=GUI_COLORS["text"],
             text="Virus protection").pack(anchor="w", padx=14, pady=(10, 2))
    tk.Label(protect_tab, font=("Segoe UI", 12), wraplength=800,
             justify="left", bg=GUI_COLORS["background"],
             fg=GUI_COLORS["muted"],
             text="This is a second-opinion checker. Keep Microsoft "
                  "Defender turned on - this does not replace it.").pack(
                      anchor="w", padx=14, pady=(0, 6))
    # Bloatware removal is part of Clean (second main section is
    # Protect). The button is added below, after show_bloatware.
    bloat_frame = tk.Frame(clean_tab, bg=GUI_COLORS["background"],
                           relief="groove", borderwidth=1)
    # Advanced details: created now, packed (collapsed) at the bottom
    # of the Clean tab later, so the main view stays jargon-free.
    advanced_frame = tk.Frame(clean_tab, bg=GUI_COLORS["background"])
    # ChatGPT trust #5/#8: protection-status panel, never "fully protected"
    status_panel = tk.Label(protect_tab, wraplength=800, justify="left",
        font=("Segoe UI", 12), relief="groove", borderwidth=1, padx=10, pady=6,
        bg=GUI_COLORS["background"], fg=GUI_COLORS["text"],
        text="Checking virus protection\u2026")
    status_panel.pack(fill="x", padx=14, pady=4)
    # ChatGPT gap 1: admin-privilege transparency, always visible.
    try:
        import trust as _trust
        _priv = _trust.privilege_status()
        _priv_text = ("🔐 " + _priv["headline"])
    except Exception:
        _priv_text = "🔐 Privilege level unknown; designed for standard user."
    privilege_label = tk.Label(advanced_frame, wraplength=800, justify="left",
                               font=("Segoe UI", 11), text=_priv_text,
                               bg=GUI_COLORS["background"],
                               fg=GUI_COLORS["muted"])
    privilege_label.pack(fill="x", padx=8, pady=4)
    def refresh_status_panel():
        def work():
            try:
                import trust
                txt = trust.protection_status_text(trust.protection_status())
            except Exception as e:
                txt = f"Protection unavailable: status check failed: {e}"
            root.after(0, status_panel.config, {"text": txt})
        threading.Thread(target=work, daemon=True).start()

    rows_outer = tk.Frame(clean_tab, relief="groove", borderwidth=1,
                          bg=GUI_COLORS["background"])
    rows_outer.pack(fill="both", expand=True, padx=14, pady=4)
    rows_canvas = tk.Canvas(rows_outer, height=220, highlightthickness=0,
                            bg=GUI_COLORS["background"])
    rows_scroll = ttk.Scrollbar(rows_outer, orient="vertical",
                                command=rows_canvas.yview)
    rows_canvas.configure(yscrollcommand=rows_scroll.set)
    rows_scroll.pack(side="right", fill="y")
    rows_canvas.pack(side="left", fill="both", expand=True)
    rows_frame = tk.Frame(rows_canvas, bg=GUI_COLORS["background"])
    rows_window = rows_canvas.create_window((0, 0), window=rows_frame,
                                            anchor="nw")
    rows_frame.bind("<Configure>", lambda e: rows_canvas.configure(
        scrollregion=rows_canvas.bbox("all")))
    rows_canvas.bind("<Configure>", lambda e: rows_canvas.itemconfigure(
        rows_window, width=e.width))
    rows_canvas._plainclean_scroll_canvas = rows_canvas
    rows_frame._plainclean_scroll_canvas = rows_canvas
    tick_vars, row_labels = {}, {}
    for cat in cats:
        label, help_text = plain_category_label(cat)
        var = tk.BooleanVar(value=False)
        tick_vars[cat.key] = var
        if cat.report_only:
            # Advanced only: measured and shown, never deletable here.
            row = tk.Frame(advanced_frame, bg=GUI_COLORS["background"])
            row.pack(fill="x", padx=8, pady=2)
            tk.Label(row, text=f"{cat.label}  [{cat.note}]" if cat.note
                     else cat.label, font=("Segoe UI", 11), anchor="w",
                     wraplength=620, justify="left",
                     bg=GUI_COLORS["background"],
                     fg=GUI_COLORS["muted"]).pack(side="left", fill="x",
                                                  expand=True)
            items = tk.Label(row, text="report only", font=("Segoe UI", 11),
                             bg=GUI_COLORS["background"],
                             fg=GUI_COLORS["muted"])
            items.pack(side="left", padx=6)
            size = tk.Label(row, text="\u2014", font=("Segoe UI", 11, "bold"),
                            bg=GUI_COLORS["background"],
                            fg=GUI_COLORS["text"])
            size.pack(side="left")
            row_labels[cat.key] = (items, size)
            continue
        row = tk.Frame(rows_frame, bg=GUI_COLORS["background"])
        row.pack(fill="x", padx=8, pady=5)
        row.columnconfigure(0, weight=1)
        cb = tk.Checkbutton(row, variable=var, text=label, anchor="w",
                            font=("Segoe UI", 13), wraplength=560,
                            justify="left", bg=GUI_COLORS["background"],
                            fg=GUI_COLORS["text"],
                            activebackground=GUI_COLORS["background"],
                            command=lambda: update_total())
        cb.grid(row=0, column=0, sticky="w")
        size = tk.Label(row, text="\u2014", font=("Segoe UI", 13, "bold"),
                        bg=GUI_COLORS["background"], fg=GUI_COLORS["text"])
        size.grid(row=0, column=1, sticky="e", padx=(8, 4))
        items = tk.Label(row, text="", font=("Segoe UI", 11),
                         bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"])
        items.grid(row=1, column=1, sticky="e", padx=(8, 4))
        tk.Label(row, text=help_text, font=("Segoe UI", 11), anchor="w",
                 wraplength=560, justify="left",
                 bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"]).grid(
                     row=1, column=0, sticky="w", padx=(28, 0))
        row_labels[cat.key] = (items, size)

    total_label = tk.Label(clean_tab, text="Selected: nothing yet",
                           font=("Segoe UI", 13, "bold"),
                           bg=GUI_COLORS["background"], fg=GUI_COLORS["text"])
    total_label.pack(pady=6)
    restore_before_var = tk.BooleanVar(value=True)   # pre-ticked
    restore_after_var = tk.BooleanVar(value=False)
    restore_frame = tk.Frame(clean_tab, bg=GUI_COLORS["background"]); restore_frame.pack(pady=2)
    tk.Checkbutton(restore_frame, variable=restore_before_var,
                   font=("Segoe UI", 12), bg=GUI_COLORS["background"],
                   fg=GUI_COLORS["text"],
                   text="Make a safety restore point before cleaning "
                        "(recommended)").pack(side="left", padx=6)
    tk.Checkbutton(restore_frame, variable=restore_after_var,
                   font=("Segoe UI", 12), bg=GUI_COLORS["background"],
                   fg=GUI_COLORS["text"],
                   text="\u2026and after cleaning").pack(side="left", padx=6)
    tk.Label(clean_tab, font=("Segoe UI", 11), wraplength=800,
             bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"],
             text="A restore point lets Windows undo changes. It needs "
                  "administrator rights; if it cannot be made, we will "
                  "ask you before anything is removed.").pack(pady=1)
    av_status = tk.Label(protect_tab, wraplength=800, justify="left",
        font=("Segoe UI", 12), bg=GUI_COLORS["background"],
        fg=GUI_COLORS["muted"],
        text="Checking virus protection\u2026")
    av_status.pack(fill="x", padx=14, pady=4)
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
    av_frame = tk.Frame(protect_tab, bg=GUI_COLORS["background"])
    av_frame.pack(fill="x", padx=14, pady=6)
    tk.Button(av_frame, text="Check a folder for viruses\u2026",
              font=("Segoe UI", 12, "bold"), command=av_scan).pack(
                  side="left", padx=4, ipady=4)
    tk.Button(av_frame, text="Update virus protection",
              font=("Segoe UI", 12),
              command=lambda: av_update(force=True)).pack(
                  side="left", padx=4, ipady=4)
    tk.Checkbutton(av_frame, variable=use_clamscan_var,
                   font=("Segoe UI", 11), bg=GUI_COLORS["background"],
                   fg=GUI_COLORS["muted"],
                   text="Use the full ClamAV scanner (recommended)").pack(
                       side="left", padx=4)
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
    tk.Button(av_frame, text="About / licenses", font=("Segoe UI", 11),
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
                "virus database were kept. Press Update virus protection "
                "to re-verify definitions."))
            refresh_status_panel()
        threading.Thread(target=work, daemon=True).start()
    tk.Button(av_frame, text="Fix protection files", font=("Segoe UI", 11),
              command=do_repair).pack(side="left", padx=4)
    def show_bloatware():
        # 1-click bloatware: detect -> tick known -> confirm + restore
        # point -> uninstall. Ambiguous = report-only (disabled tick).
        win = tk.Toplevel(root); win.title("Unwanted pre-installed apps")
        win.geometry("680x560")
        tk.Label(win, wraplength=640, justify="left", font=("Segoe UI", 12), text=
            "These apps came pre-installed or are trial offers. Tick the "
            "ones you want gone. Items marked \'report only\' cannot be "
            "removed here - they might be needed, so remove those "
            "yourself only if you are sure. Important Windows apps are "
            "never listed.").pack(padx=10, pady=8)
        frame = tk.Frame(win); frame.pack(fill="both", expand=True, padx=10)
        status_b = tk.Label(win, font=("Segoe UI", 12), text="Looking at your installed apps\u2026")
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
                    cb = tk.Checkbutton(row, variable=v, font=("Segoe UI", 12))
                    if it.report_only: cb.config(state="disabled")
                    cb.pack(side="left")
                    tag = it.category + ("" if it.tickable else " — report only")
                    tk.Label(row, anchor="w", font=("Segoe UI", 12), text=f"{it.display}  [{tag}]").pack(side="left")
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
            if not messagebox.askyesno("Remove these apps?",
                    f"Remove {len(ticked)} app(s)?\n\n{names}\n\n"
                    "A safety restore point will be made first. If that "
                    "fails, nothing will be removed."):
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
        tk.Button(btns, text="Remove ticked apps", command=do_erase,
                  font=("Segoe UI", 13, "bold"),
                  bg=GUI_COLORS["danger_background"],
                  fg=GUI_COLORS["danger_text"]).pack(side="left", padx=6, ipady=4)
        tk.Button(btns, text="Close", command=win.destroy).pack(side="left", padx=6)
    bloat_frame.pack(fill="x", padx=14, pady=(6, 4))
    tk.Label(bloat_frame, text="Unwanted pre-installed apps (bloatware)",
             font=("Segoe UI", 13, "bold"), bg=GUI_COLORS["background"],
             fg=GUI_COLORS["text"]).pack(anchor="w", padx=10, pady=(8, 0))
    tk.Label(bloat_frame, font=("Segoe UI", 11), wraplength=780,
             justify="left", bg=GUI_COLORS["background"],
             fg=GUI_COLORS["muted"],
             text="Trial offers and extra apps you never asked for. "
                  "You tick what to remove, confirm the list, and a "
                  "safety restore point is made first.").pack(
                      anchor="w", padx=10)
    tk.Button(bloat_frame, text="Check for unwanted pre-installed apps",
              font=("Segoe UI", 12, "bold"), command=show_bloatware).pack(
                  anchor="w", padx=10, pady=(4, 10), ipady=4)
    # --- Microsoft apps you may not want (Copilot / OneDrive / Edge) ---
    # Copilot + OneDrive are Clean (unwanted pre-installed apps, like
    # bloatware above). Edge is Protect, not Clean: nothing is deleted
    # or freed, and blocking a browser affects links/defaults, so it
    # sits with the safety settings. All three are per-user (HKCU),
    # reversible with Undo, and gated by confirmation + a successful
    # safety restore point (enforced in microsoft_apps.py). Edge and
    # WebView2 binaries are never deleted; admin/machine policies and
    # full Edge removal are report-only.
    import microsoft_apps as _msapps
    ms_app_buttons = []
    ms_vars, ms_rows, ms_details = {}, {}, {}
    ms_previous = _msapps.load_previous()  # Undo survives app restart
    ms_undo_btns = {}
    _ms_status_colors = {_msapps.OFF: "#137333", _msapps.ON: "#B3261E",
                         _msapps.PARTLY: "#B3261E",
                         _msapps.CANT_CHECK: GUI_COLORS["muted"]}
    def _ms_restore_point():
        return ensure_restore_point("before", log_file_path(),
                                    required=True)
    def _ms_refresh_undo_btns():
        for keys, btn in ms_undo_btns.values():
            btn.config(state="normal" if any(
                e["key"] in keys for e in ms_previous) else "disabled")
    def refresh_ms_apps():
        def work():
            try:
                results = _msapps.check_all()
            except Exception:
                results = []
            def done():
                for result in results:
                    if result.key not in ms_rows:
                        continue
                    cb, status_label, detail_label = ms_rows[result.key]
                    ms_details[result.key] = result.detail
                    status_label.config(
                        text=result.status_text,
                        fg=_ms_status_colors[result.status])
                    detail_label.config(
                        text=f"{result.detail} "
                             f"{_msapps.ITEMS_BY_KEY[result.key].help}")
                    cb.config(state="normal" if result.tickable
                              else "disabled")
                    if not result.tickable:
                        ms_vars[result.key].set(False)
                _ms_refresh_undo_btns()
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()
    def _ms_confirm(title, text, yes_text, on_yes):
        dlg = tk.Toplevel(root); dlg.title(title); dlg.transient(root)
        dlg.grab_set(); dlg.geometry("620x520")
        box_frame = tk.Frame(dlg); box_frame.pack(
            fill="both", expand=True, padx=12, pady=10)
        box_scroll = ttk.Scrollbar(box_frame, orient="vertical")
        box = tk.Text(box_frame, wrap="word", font=("Segoe UI", 12),
                      yscrollcommand=box_scroll.set)
        box_scroll.config(command=box.yview)
        box_scroll.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        box._plainclean_scroll_canvas = box
        box.insert("1.0", text); box.config(state="disabled")
        btns = tk.Frame(dlg); btns.pack(pady=10)
        tk.Button(btns, text="Keep them", width=16,
                  font=("Segoe UI", 12),
                  command=dlg.destroy).pack(side="left", padx=6)
        tk.Button(btns, text=yes_text, width=24,
                  font=("Segoe UI", 13, "bold"),
                  bg=GUI_COLORS["primary_background"],
                  fg=GUI_COLORS["primary_text"],
                  command=lambda: (dlg.destroy(), on_yes())).pack(
                      side="left", padx=6)
    def confirm_and_apply_ms_apps(keys):
        ticked = [k for k in keys if ms_vars[k].get()]
        if not ticked:
            messagebox.showinfo("Nothing ticked",
                                "Tick at least one option first.")
            return
        def do_apply():
            set_busy(True)
            def work():
                outcome = _msapps.apply_selected(
                    ticked, confirmed=True,
                    restore_point=_ms_restore_point)
                def done():
                    set_busy(False)
                    if outcome.refused:
                        messagebox.showwarning("Nothing was changed",
                                               outcome.refused)
                        return
                    # Keep earlier undo entries for other options;
                    # replace entries for the ones just applied.
                    ms_previous[:] = [e for e in ms_previous
                                      if e["key"] not in outcome.applied]
                    ms_previous.extend(outcome.previous)
                    try:
                        _msapps.save_previous(ms_previous)
                    except Exception:
                        pass
                    names = [_msapps.ITEMS_BY_KEY[k].label
                             for k in outcome.applied]
                    msg = ("Turned off:\n" + "\n".join(
                        "\u2022 " + n for n in names) if names
                        else "Nothing was turned off.")
                    if outcome.errors:
                        msg += "\n\nProblems:\n" + "\n".join(
                            f"{_msapps.ITEMS_BY_KEY[k].label}: {e}"
                            for k, e in outcome.errors.items())
                    msg += ("\n\nYou can undo this with the Undo button "
                            "below. Sign out and back in for startup "
                            "changes to take full effect.")
                    messagebox.showinfo("Microsoft apps", msg)
                    refresh_ms_apps()
                root.after(0, done)
            threading.Thread(target=work, daemon=True).start()
        _ms_confirm(
            "Turn these off?",
            _msapps.confirmation_text(
                ticked, {k: ms_details.get(k, "") for k in ticked}),
            "Yes, turn them off", do_apply)
    def confirm_and_undo_ms_apps(keys):
        entries = [e for e in ms_previous if e["key"] in keys]
        if not entries:
            return
        names = "\n".join("\u2022 " + _msapps.ITEMS_BY_KEY[k].label
                          for k in dict.fromkeys(
                              e["key"] for e in entries))
        def do_undo():
            set_busy(True)
            def work():
                outcome = _msapps.undo_selected(
                    entries, confirmed=True,
                    restore_point=_ms_restore_point)
                def done():
                    set_busy(False)
                    if outcome.refused:
                        messagebox.showwarning("Nothing was changed",
                                               outcome.refused)
                        return
                    ms_previous[:] = [e for e in ms_previous
                                      if e["key"] not in outcome.applied]
                    try:
                        _msapps.save_previous(ms_previous)
                    except Exception:
                        pass
                    messagebox.showinfo(
                        "Microsoft apps",
                        f"Undid {len(outcome.applied)} option(s). "
                        "Sign out and back in for startup changes to "
                        "take full effect.")
                    refresh_ms_apps()
                root.after(0, done)
            threading.Thread(target=work, daemon=True).start()
        _ms_confirm(
            "Undo these options?",
            "Put these back how they were?\n\n" + names +
            "\n\nA safety restore point will be made first. If that "
            "fails, nothing will be changed.",
            "Yes, undo", do_undo)
    def build_ms_apps_frame(parent, keys, title, intro, apply_text):
        frame = tk.Frame(parent, bg=GUI_COLORS["background"],
                         relief="groove", borderwidth=1)
        frame.pack(fill="x", padx=14, pady=(6, 4))
        tk.Label(frame, text=title, font=("Segoe UI", 13, "bold"),
                 bg=GUI_COLORS["background"],
                 fg=GUI_COLORS["text"]).pack(anchor="w", padx=10,
                                             pady=(8, 0))
        tk.Label(frame, font=("Segoe UI", 11), wraplength=780,
                 justify="left", bg=GUI_COLORS["background"],
                 fg=GUI_COLORS["muted"], text=intro).pack(
                     anchor="w", padx=10)
        for key in keys:
            item = _msapps.ITEMS_BY_KEY[key]
            row = tk.Frame(frame, bg=GUI_COLORS["background"])
            row.pack(fill="x", padx=10, pady=5)
            row.columnconfigure(0, weight=1)
            var = tk.BooleanVar(value=False)  # never pre-ticked
            ms_vars[key] = var
            cb = tk.Checkbutton(
                row, variable=var, text=item.label, anchor="w",
                font=("Segoe UI", 13), wraplength=520, justify="left",
                bg=GUI_COLORS["background"], fg=GUI_COLORS["text"],
                activebackground=GUI_COLORS["background"],
                state="disabled")  # enabled after check, if still on
            cb.grid(row=0, column=0, sticky="w")
            status_label = tk.Label(row, text="Checking\u2026",
                                    font=("Segoe UI", 12, "bold"),
                                    bg=GUI_COLORS["background"],
                                    fg=GUI_COLORS["muted"])
            status_label.grid(row=0, column=1, sticky="e", padx=(8, 4))
            detail_label = tk.Label(
                row, text=item.help, font=("Segoe UI", 11), anchor="w",
                wraplength=720, justify="left",
                bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"])
            detail_label.grid(row=1, column=0, columnspan=2,
                              sticky="w", padx=(28, 0))
            ms_rows[key] = (cb, status_label, detail_label)
        btns = tk.Frame(frame, bg=GUI_COLORS["background"])
        btns.pack(anchor="w", padx=10, pady=(4, 10))
        apply_btn = tk.Button(
            btns, text=apply_text, font=("Segoe UI", 12, "bold"),
            command=lambda: confirm_and_apply_ms_apps(keys))
        apply_btn.pack(side="left", padx=(0, 6), ipady=4)
        undo_btn = tk.Button(
            btns, text="Undo", font=("Segoe UI", 12), state="disabled",
            command=lambda: confirm_and_undo_ms_apps(keys))
        undo_btn.pack(side="left", padx=6, ipady=4)
        ms_app_buttons.append(apply_btn)  # undo btn state is entry-driven
        ms_undo_btns[tuple(keys)] = (keys, undo_btn)
        return frame
    build_ms_apps_frame(
        clean_tab, _msapps.CLEAN_KEYS,
        "Microsoft apps you may not want",
        "Copilot and OneDrive came with Windows. Tick what to turn "
        "off for your account, confirm the list (including the "
        "OneDrive sync check), and a safety restore point is made "
        "first. Nothing is uninstalled and no files are deleted; "
        "you can undo afterwards.",
        "Turn off ticked Microsoft apps")
    refresh_ms_apps()
    # --- ChatGPT gaps: quarantine recovery / update transparency /
    # Trust & Safety onboarding / admin transparency ---
    trust_frame = tk.Frame(protect_tab, bg=GUI_COLORS["background"]); trust_frame.pack(fill="x", padx=14, pady=6)
    def show_text_window(title, text, geometry="680x560"):
        win = tk.Toplevel(root); win.title(title); win.geometry(geometry)
        txt_frame = tk.Frame(win); txt_frame.pack(fill="both", expand=True, padx=10, pady=10)
        txt_scroll = ttk.Scrollbar(txt_frame, orient="vertical")
        txt = tk.Text(txt_frame, wrap="word", yscrollcommand=txt_scroll.set)
        txt_scroll.config(command=txt.yview)
        txt_scroll.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        txt._plainclean_scroll_canvas = txt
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
        txt_frame = tk.Frame(win); txt_frame.pack(fill="both", expand=True, padx=10, pady=10)
        txt_scroll = ttk.Scrollbar(txt_frame, orient="vertical")
        txt = tk.Text(txt_frame, wrap="word", yscrollcommand=txt_scroll.set)
        txt_scroll.config(command=txt.yview)
        txt_scroll.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        txt._plainclean_scroll_canvas = txt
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
                    dest = _P.home() / "Downloads" / "plainclean-update"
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
    for _text, _cmd in (
            ("Files set aside (quarantine)", show_quarantine),
            ("Check for app updates", check_app_update),
            ("Trust & Safety", lambda: show_onboarding(mark_seen=False)),
            ("Why might it ask for admin rights?", show_privilege)):
        tk.Button(trust_frame, text=_text, font=("Segoe UI", 11),
                  command=_cmd).pack(side="left", padx=4, ipady=3)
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
    tk.Label(advanced_frame, text="Skipped items and reasons (advanced):",
             font=("Segoe UI", 11, "bold"), anchor="w",
             bg=GUI_COLORS["background"], fg=GUI_COLORS["text"]).pack(
                 fill="x", padx=8)
    skip_box = tk.Text(advanced_frame, height=5, wrap="word",
                       font=("Segoe UI", 10))
    # Not expand=True: Scan/Erase buttons below must stay on-screen at
    # default size (Antigravity remaining UX critical).
    skip_box.pack(fill="x", padx=8, pady=(0, 6))
    skip_box.insert("1.0", "Skips will be listed here after scanning/erasing.")
    skip_box.config(state="disabled")

    def ticked():
        return {k for k, v in tick_vars.items() if v.get()}

    def refresh_primary():
        _c, _items, total = selection_summary(cats, ticked())
        text, enabled = primary_action_state(
            state["scanned"], len(ticked()), state["busy"], total)
        primary_btn.config(text=text,
                           state="normal" if enabled else "disabled")

    def primary_action():
        # One big button: scan first, then clean (with confirmation).
        if state["scanned"] and ticked():
            confirm_and_erase()
        else:
            do_scan()

    def update_total():
        _c, items, total = selection_summary(cats, ticked())
        total_label.config(
            text=(f"Selected: {items} items, about {fmt(total)}"
                  if ticked() else "Selected: nothing yet"))
        refresh_primary()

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
        state["busy"] = busy
        for b in (scan_btn, safe_btn, clear_btn, *hardening_buttons,
                  *ms_app_buttons):
            b.config(state="disabled" if busy else "normal")
        refresh_primary()

    def do_scan():
        set_busy(True); progress.config(value=0)
        def work():
            for i, cat in enumerate(cats):
                root.after(0, status.config,
                           {"text": f"Looking at {plain_category_label(cat)[0].lower()}\u2026"})
                scan_category(cat, home)
                root.after(0, progress.config, {"value": (i + 1) * 100 // len(cats)})
            def done():
                defaults = default_ticked(cats)
                for cat in cats:
                    tick_vars[cat.key].set(cat.key in defaults)
                    items, size = row_labels[cat.key]
                    items.config(text=("size only" if cat.key == "recycle_bin"
                                       else "report only" if cat.report_only
                                       else f"{len(cat.files)} items"))
                    size.config(text=fmt(cat.total_bytes))
                state["scanned"] = True
                update_total(); show_skips(); set_busy(False)
                grand = sum(c.total_bytes for c in cats if not c.report_only)
                status.config(text=f"Done looking. Found about {fmt(grand)} "
                                   "you could clean. Nothing has been "
                                   "deleted - check the ticks, then press "
                                   "Clean now.")
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()

    def confirm_and_erase():
        chosen = ticked()
        if not chosen:
            messagebox.showinfo("Nothing ticked", "Tick at least one item first.")
            return
        # Custom confirmation listing ticked categories + total; Recycle Bin
        # needs its own extra acknowledgement tickbox.
        dlg = tk.Toplevel(root); dlg.title("Check before cleaning"); dlg.transient(root)
        dlg.grab_set(); dlg.geometry("560x420"); dlg.minsize(440, 320)
        rp = []
        if restore_before_var.get():
            rp.append("before")
        if restore_after_var.get():
            rp.append("after")
        rp_line = ("\n\nSafety restore point: " + " + ".join(rp) + " cleaning."
                   if rp else "\n\nSafety restore point: none.")
        # Scrollable confirmation list: every ticked item stays
        # reachable at any window size; the acknowledgement and the
        # Keep them / Yes, clean now buttons stay fixed below it.
        confirm_inner, confirm_canvas, confirm_scrollbar = \
            make_scrollable(dlg)
        tk.Label(confirm_inner,
                 text=confirmation_text(cats, chosen) + rp_line,
                 justify="left", font=("Segoe UI", 12),
                 anchor="nw", wraplength=500).pack(
                     fill="both", expand=True, padx=12, pady=10)
        ack = tk.BooleanVar(value="recycle_bin" not in chosen)
        if "recycle_bin" in chosen:
            tk.Checkbutton(dlg, variable=ack, wraplength=520, justify="left",
                           font=("Segoe UI", 12),
                           text="I understand emptying the Recycle Bin is permanent "
                                "and those files cannot be restored.",
                           command=lambda: erase_confirm.config(
                               state="normal" if ack.get() else "disabled")).pack(padx=12)
        btns = tk.Frame(dlg); btns.pack(pady=10)
        tk.Button(btns, text="Keep them", width=16, font=("Segoe UI", 12),
                  command=dlg.destroy).pack(side="left", padx=6)
        erase_confirm = tk.Button(btns, text="Yes, clean now", width=24,
                                  font=("Segoe UI", 13, "bold"),
                                  bg=GUI_COLORS["danger_background"],
                                  fg=GUI_COLORS["danger_text"],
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
                state["scanned"] = False
                show_skips(); set_busy(False); progress.config(value=100)
                status.config(text=f"All done. Removed {deleted} items "
                                   f"(about {fmt(freed)}); skipped {skipped}. "
                                   f"Report saved to: {log_path}. "
                                   "Press Scan my PC to look again.")
                messagebox.showinfo("Cleanup finished",
                                    f"Removed: {deleted}\nSkipped: {skipped}\n"
                                    f"Estimated space freed: {fmt(freed)}\n"
                                    + ("\n".join(rp_notes) + "\n" if rp_notes else "")
                                    + f"Report saved to: {log_path}")
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()

    # --- Tron-inspired check-up tickboxes (maintenance.py) ---
    # Prep/Repair/Optimize/Wrap-up in Clean; Patch, event-log backup,
    # USB report, and opt-in custom scripts in Protect. Report-first:
    # checks are read-only, repairs/optimization are separate boxes
    # gated by confirmation + administrator rights + a successful
    # safety restore point (enforced in maintenance.py). Nothing is
    # pre-ticked; custom scripts are off by default.
    import maintenance as _maint
    maint_vars = {}
    maint_busy = {"on": False}
    def confirm_and_run_maintenance(keys):
        ticked = [k for k in keys if maint_vars[k].get()]
        if not ticked:
            messagebox.showinfo("Nothing ticked",
                                "Tick at least one check first.")
            return
        if maint_busy["on"]:
            messagebox.showinfo("Please wait",
                                "A check-up is already running.")
            return
        names = "\n".join("• " + _maint.ITEMS_BY_KEY[k].label
                          for k in ticked)
        actions = [k for k in ticked
                   if _maint.ITEMS_BY_KEY[k].kind == _maint.ACTION]
        extra = ""
        if actions:
            extra = ("\n\nRepair/optimize steps are ticked. They "
                     "need administrator rights and a safety restore "
                     "point first (if that fails, they will not "
                     "run), and they can take a long time.")
        if not messagebox.askyesno(
                "Run these checks?",
                f"Run {len(ticked)} ticked item(s)?\n\n{names}\n\n"
                "Checks are read-only and backups only add files "
                "to your Documents\\PlainClean-Reports folder. "
                "Nothing is downloaded, installed, or deleted."
                + extra):
            return
        maint_busy["on"] = True
        def work():
            outcome = _maint.run_selected(
                ticked, confirmed=True,
                restore_point=_ms_restore_point)
            def done():
                maint_busy["on"] = False
                text = _maint.wrapup_text(outcome.results)
                if outcome.report_path:
                    text += f"\nReport saved to: {outcome.report_path}\n"
                show_text_window("Check-up results", text,
                                 geometry="760x620")
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()
    def build_maintenance_frame(parent, keys, title, intro,
                                button_text):
        frame = tk.Frame(parent, bg=GUI_COLORS["background"],
                         relief="groove", borderwidth=1)
        frame.pack(fill="x", padx=14, pady=(6, 4))
        tk.Label(frame, text=title, font=("Segoe UI", 13, "bold"),
                 bg=GUI_COLORS["background"],
                 fg=GUI_COLORS["text"]).pack(anchor="w", padx=10,
                                             pady=(8, 0))
        tk.Label(frame, font=("Segoe UI", 11), wraplength=780,
                 justify="left", bg=GUI_COLORS["background"],
                 fg=GUI_COLORS["muted"], text=intro).pack(
                     anchor="w", padx=10)
        group = None
        for key in keys:
            item = _maint.ITEMS_BY_KEY[key]
            if item.group != group:
                group = item.group
                tk.Label(frame, text=group,
                         font=("Segoe UI", 12, "bold"),
                         bg=GUI_COLORS["background"],
                         fg=GUI_COLORS["text"]).pack(
                             anchor="w", padx=10, pady=(8, 0))
            var = tk.BooleanVar(value=False)  # never pre-ticked
            maint_vars[key] = var
            tk.Checkbutton(
                frame, variable=var, text=item.label, anchor="w",
                font=("Segoe UI", 13), wraplength=720,
                justify="left", bg=GUI_COLORS["background"],
                fg=GUI_COLORS["text"],
                activebackground=GUI_COLORS["background"]).pack(
                    anchor="w", padx=10)
            tk.Label(frame, text=item.help, font=("Segoe UI", 11),
                     anchor="w", wraplength=720, justify="left",
                     bg=GUI_COLORS["background"],
                     fg=GUI_COLORS["muted"]).pack(
                         anchor="w", padx=(38, 10))
        tk.Button(frame, text=button_text,
                  font=("Segoe UI", 12, "bold"),
                  command=lambda: confirm_and_run_maintenance(
                      keys)).pack(anchor="w", padx=10, pady=(8, 10),
                                  ipady=4)
        return frame
    build_maintenance_frame(
        clean_tab, _maint.CLEAN_KEYS,
        "PC check-up (prep, repair, optimize)",
        "Tick what to check, then press the button. Checks report "
        "first and change nothing; repair and optimize are separate "
        "boxes that need administrator rights, your confirmation, "
        "and a safety restore point. Backups and the wrap-up report "
        "go to Documents\\PlainClean-Reports.",
        "Run ticked check-up items")
    def build_custom_scripts_frame(parent):
        # Opt-in, off by default: the user's own scripts, shown with
        # their SHA-256 hash, run only after confirmation showing
        # the full hash + a restore point (enforced in
        # maintenance.run_custom_script).
        folder = _maint.default_custom_scripts_folder()
        frame = tk.Frame(parent, bg=GUI_COLORS["background"],
                         relief="groove", borderwidth=1)
        frame.pack(fill="x", padx=14, pady=(6, 4))
        tk.Label(frame, text="Your own scripts (advanced, off by "
                             "default)",
                 font=("Segoe UI", 13, "bold"),
                 bg=GUI_COLORS["background"],
                 fg=GUI_COLORS["text"]).pack(anchor="w", padx=10,
                                             pady=(8, 0))
        tk.Label(frame, font=("Segoe UI", 11), wraplength=780,
                 justify="left", bg=GUI_COLORS["background"],
                 fg=GUI_COLORS["muted"],
                 text=f"Scripts you put in {folder} (.ps1, .bat, "
                      ".cmd) can be run from here. This is off "
                      "unless you turn it on below. Each script is "
                      "shown with its SHA-256 hash (a fingerprint "
                      "of the exact file); running needs your "
                      "confirmation and a safety restore point, "
                      "and a script that changed since listing is "
                      "refused. Only run scripts you wrote or "
                      "fully trust.").pack(anchor="w", padx=10)
        optin_var = tk.BooleanVar(
            value=_maint.CUSTOM_SCRIPTS_ENABLED_BY_DEFAULT)
        list_frame = tk.Frame(frame, bg=GUI_COLORS["background"])
        list_frame.pack(fill="x", padx=10, pady=4)
        script_state = {"scripts": [], "vars": {}}
        def refresh_scripts():
            for widget in list_frame.winfo_children():
                widget.destroy()
            script_state["vars"] = {}
            script_state["scripts"] = \
                _maint.discover_custom_scripts(folder)
            if not script_state["scripts"]:
                tk.Label(list_frame, font=("Segoe UI", 11),
                         bg=GUI_COLORS["background"],
                         fg=GUI_COLORS["muted"],
                         text="No scripts found in that folder yet."
                         ).pack(anchor="w")
            for script in script_state["scripts"]:
                var = tk.BooleanVar(value=False)
                script_state["vars"][script.path] = var
                tk.Checkbutton(
                    list_frame, variable=var, anchor="w",
                    font=("Segoe UI", 12), wraplength=720,
                    justify="left", bg=GUI_COLORS["background"],
                    fg=GUI_COLORS["text"],
                    activebackground=GUI_COLORS["background"],
                    state="normal" if optin_var.get() else "disabled",
                    text=f"{script.name}  (SHA-256 "
                         f"{script.short_hash}…)").pack(anchor="w")
            run_btn.config(state="normal" if optin_var.get()
                           else "disabled")
        def run_scripts():
            ticked = [s for s in script_state["scripts"]
                      if script_state["vars"][s.path].get()]
            if not ticked:
                messagebox.showinfo("Nothing ticked",
                                    "Tick at least one script.")
                return
            names = "\n".join(f"• {s.name}\n  SHA-256 {s.sha256}"
                              for s in ticked)
            if not messagebox.askyesno(
                    "Run your scripts?",
                    f"Run {len(ticked)} script(s)?\n\n{names}\n\n"
                    "A safety restore point will be made first; "
                    "if that fails, nothing runs. A script whose "
                    "hash no longer matches is refused."):
                return
            def work():
                results = [_maint.run_custom_script(
                    s.path, folder, s.sha256, confirmed=True,
                    enabled=optin_var.get(),
                    restore_point=_ms_restore_point)
                    for s in ticked]
                root.after(0, lambda: show_text_window(
                    "Your scripts", _maint.wrapup_text(results),
                    geometry="760x520"))
            threading.Thread(target=work, daemon=True).start()
        tk.Checkbutton(
            frame, variable=optin_var, anchor="w",
            font=("Segoe UI", 12, "bold"), wraplength=720,
            justify="left", bg=GUI_COLORS["background"],
            fg=GUI_COLORS["text"],
            activebackground=GUI_COLORS["background"],
            text="I understand: enable running my own scripts",
            command=refresh_scripts).pack(anchor="w", padx=10,
                                          pady=(6, 0))
        btns = tk.Frame(frame, bg=GUI_COLORS["background"])
        btns.pack(anchor="w", padx=10, pady=(4, 10))
        tk.Button(btns, text="Refresh script list",
                  font=("Segoe UI", 12),
                  command=refresh_scripts).pack(side="left", ipady=3)
        run_btn = tk.Button(btns, text="Run ticked scripts",
                            font=("Segoe UI", 12, "bold"),
                            state="disabled", command=run_scripts)
        run_btn.pack(side="left", padx=6, ipady=3)
        refresh_scripts()
        return frame

    # --- Protect: security hardening checklist ---
    # Plain status per item (Good / Needs attention / Can't check).
    # Only safe reversible fixes are tickable; risky/admin items are
    # report-only with guidance. Applying needs confirmation AND a
    # successful safety restore point (enforced in hardening.py).
    import hardening as _hardening
    tk.Label(protect_tab, text="Make this PC safer",
             font=("Segoe UI", 14, "bold"), bg=GUI_COLORS["background"],
             fg=GUI_COLORS["text"]).pack(anchor="w", padx=14, pady=(10, 2))
    tk.Label(protect_tab, font=("Segoe UI", 12), wraplength=800,
             justify="left", bg=GUI_COLORS["background"],
             fg=GUI_COLORS["muted"],
             text="Tick a safe fix and press the big button below. "
                  "Items you cannot tick are check-only: we explain "
                  "what to do, but we never change Defender, firewall, "
                  "encryption, or administrator settings for you.").pack(
                      anchor="w", padx=14, pady=(0, 6))
    hardening_outer = tk.Frame(protect_tab, relief="groove", borderwidth=1,
                               bg=GUI_COLORS["background"])
    hardening_outer.pack(fill="both", expand=True, padx=14, pady=4)
    hardening_canvas = tk.Canvas(hardening_outer, height=240,
                                 highlightthickness=0,
                                 bg=GUI_COLORS["background"])
    hardening_scroll = ttk.Scrollbar(hardening_outer, orient="vertical",
                                     command=hardening_canvas.yview)
    hardening_canvas.configure(yscrollcommand=hardening_scroll.set)
    hardening_scroll.pack(side="right", fill="y")
    hardening_canvas.pack(side="left", fill="both", expand=True)
    hardening_frame = tk.Frame(hardening_canvas, bg=GUI_COLORS["background"])
    hardening_window = hardening_canvas.create_window(
        (0, 0), window=hardening_frame, anchor="nw")
    hardening_frame.bind("<Configure>", lambda e: hardening_canvas.configure(
        scrollregion=hardening_canvas.bbox("all")))
    hardening_canvas.bind("<Configure>", lambda e: hardening_canvas.itemconfigure(
        hardening_window, width=e.width))
    hardening_canvas._plainclean_scroll_canvas = hardening_canvas
    hardening_frame._plainclean_scroll_canvas = hardening_canvas
    _status_colors = {_hardening.GOOD: "#137333",
                      _hardening.NEEDS_ATTENTION: "#B3261E",
                      _hardening.CANT_CHECK: GUI_COLORS["muted"]}
    hardening_vars, hardening_rows = {}, {}
    for item in _hardening.ITEMS:
        row = tk.Frame(hardening_frame, bg=GUI_COLORS["background"])
        row.pack(fill="x", padx=8, pady=5)
        row.columnconfigure(0, weight=1)
        var = tk.BooleanVar(value=False)
        hardening_vars[item.key] = var
        cb = tk.Checkbutton(
            row, variable=var, text=item.label, anchor="w",
            font=("Segoe UI", 13), wraplength=520, justify="left",
            bg=GUI_COLORS["background"], fg=GUI_COLORS["text"],
            activebackground=GUI_COLORS["background"],
            state="disabled")  # enabled after check, safe items only
        cb.grid(row=0, column=0, sticky="w")
        status_label = tk.Label(row, text="Checking\u2026",
                                font=("Segoe UI", 12, "bold"),
                                bg=GUI_COLORS["background"],
                                fg=GUI_COLORS["muted"])
        status_label.grid(row=0, column=1, sticky="e", padx=(8, 4))
        detail_label = tk.Label(
            row, text=item.help, font=("Segoe UI", 11), anchor="w",
            wraplength=620, justify="left", bg=GUI_COLORS["background"],
            fg=GUI_COLORS["muted"])
        detail_label.grid(row=1, column=0, columnspan=2, sticky="w",
                          padx=(28, 0))
        hardening_rows[item.key] = (cb, status_label, detail_label)
    hardening_previous = {}
    def refresh_hardening():
        def work():
            try:
                results = _hardening.check_all()
            except Exception:
                results = []
            def done():
                for result in results:
                    item = _hardening.ITEMS_BY_KEY[result.key]
                    cb, status_label, detail_label = hardening_rows[result.key]
                    status_label.config(
                        text=result.status_text,
                        fg=_status_colors[result.status])
                    detail_label.config(
                        text=f"{result.detail} {item.help}")
                    tickable = item.tickable and result.status != _hardening.GOOD
                    cb.config(state="normal" if tickable else "disabled")
                    if not tickable:
                        hardening_vars[result.key].set(False)
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()
    def _hardening_restore_point():
        return ensure_restore_point("before", log_file_path(),
                                    required=True)
    def confirm_and_apply_hardening():
        keys = [k for k, v in hardening_vars.items() if v.get()]
        if not keys:
            messagebox.showinfo(
                "Nothing ticked",
                "Tick at least one safe fix first. Check-only items "
                "cannot be changed by this app.")
            return
        names = "\n".join(
            "\u2022 " + _hardening.ITEMS_BY_KEY[k].label for k in keys)
        if not messagebox.askyesno(
                "Apply these safety fixes?",
                f"Apply {len(keys)} safe fix(es)?\n\n{names}\n\n"
                "A safety restore point will be made first. If that "
                "fails, nothing will be changed. These fixes can be "
                "undone afterwards."):
            return
        set_busy(True)
        def work():
            outcome = _hardening.apply_selected(
                keys, confirmed=True,
                restore_point=_hardening_restore_point)
            def done():
                set_busy(False)
                if outcome.refused:
                    messagebox.showwarning("Nothing was changed",
                                           outcome.refused)
                    return
                hardening_previous.clear()
                hardening_previous.update(outcome.previous)
                undo_hardening_btn.config(
                    state="normal" if hardening_previous else "disabled")
                msg = (f"Applied {len(outcome.applied)} safety fix(es).")
                if outcome.errors:
                    msg += "\nCould not apply: " + ", ".join(
                        f"{k} ({e})" for k, e in outcome.errors.items())
                messagebox.showinfo("Safety fixes", msg)
                refresh_hardening()
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()
    def confirm_and_undo_hardening():
        if not hardening_previous:
            return
        if not messagebox.askyesno(
                "Undo safety fixes?",
                "Put the ticked safety settings back how they were?\n\n"
                "A safety restore point will be made first. If that "
                "fails, nothing will be changed."):
            return
        set_busy(True)
        previous = dict(hardening_previous)
        def work():
            outcome = _hardening.undo_selected(
                previous, confirmed=True,
                restore_point=_hardening_restore_point)
            def done():
                set_busy(False)
                if outcome.refused:
                    messagebox.showwarning("Nothing was changed",
                                           outcome.refused)
                    return
                hardening_previous.clear()
                undo_hardening_btn.config(state="disabled")
                messagebox.showinfo(
                    "Safety fixes",
                    f"Undid {len(outcome.applied)} safety fix(es).")
                refresh_hardening()
            root.after(0, done)
        threading.Thread(target=work, daemon=True).start()
    apply_hardening_btn = tk.Button(
        protect_tab, text="Apply ticked safety fixes",
        font=("Segoe UI", 14, "bold"), height=2,
        bg=GUI_COLORS["primary_background"], fg=GUI_COLORS["primary_text"],
        activebackground=GUI_COLORS["primary_background"],
        activeforeground=GUI_COLORS["primary_text"],
        command=confirm_and_apply_hardening)
    apply_hardening_btn.pack(fill="x", padx=14, pady=(6, 4))
    hardening_btns = tk.Frame(protect_tab, bg=GUI_COLORS["background"])
    hardening_btns.pack(pady=(0, 8))
    check_hardening_btn = tk.Button(
        hardening_btns, text="Check again", font=("Segoe UI", 12),
        command=refresh_hardening)
    check_hardening_btn.pack(side="left", padx=4, ipady=3)
    undo_hardening_btn = tk.Button(
        hardening_btns, text="Undo last safety fixes",
        font=("Segoe UI", 12), state="disabled",
        command=confirm_and_undo_hardening)
    undo_hardening_btn.pack(side="left", padx=4, ipady=3)
    hardening_buttons = [apply_hardening_btn, check_hardening_btn]
    refresh_hardening()
    # --- Protect: second-opinion scans (official links only) ---
    # Tickboxes + one action button that only opens the vendor's
    # official download page in the default browser. This app never
    # downloads, bundles, installs, or runs these tools; the user
    # downloads from the vendor themselves (see second_opinion.py,
    # whose exact URL allowlist is enforced before opening).
    import second_opinion as _second
    tk.Label(protect_tab, text="Second opinion scans",
             font=("Segoe UI", 14, "bold"), bg=GUI_COLORS["background"],
             fg=GUI_COLORS["text"]).pack(anchor="w", padx=14,
                                         pady=(10, 2))
    tk.Label(protect_tab, font=("Segoe UI", 12), wraplength=800,
             justify="left", bg=GUI_COLORS["background"],
             fg=GUI_COLORS["muted"],
             text=_second.INTRO).pack(anchor="w", padx=14, pady=(0, 4))
    tk.Label(protect_tab, font=("Segoe UI", 12, "bold"),
             wraplength=800, justify="left",
             bg=GUI_COLORS["background"], fg=GUI_COLORS["text"],
             text="\u26a0 " + _second.WARNINGS).pack(
                 anchor="w", padx=14, pady=(0, 6))
    second_frame = tk.Frame(protect_tab, relief="groove",
                            borderwidth=1, bg=GUI_COLORS["background"])
    second_frame.pack(fill="x", padx=14, pady=4)
    second_vars = {}
    for tool in _second.TOOLS:
        row = tk.Frame(second_frame, bg=GUI_COLORS["background"])
        row.pack(fill="x", padx=8, pady=5)
        var = tk.BooleanVar(value=False)  # never pre-ticked
        second_vars[tool.key] = var
        tk.Checkbutton(
            row, variable=var, text=tool.label, anchor="w",
            font=("Segoe UI", 13), wraplength=760, justify="left",
            bg=GUI_COLORS["background"], fg=GUI_COLORS["text"],
            activebackground=GUI_COLORS["background"]).pack(
                anchor="w")
        tk.Label(row, font=("Segoe UI", 11), anchor="w",
                 wraplength=760, justify="left",
                 bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"],
                 text=f"{tool.help} ({tool.domain_note})").pack(
                     anchor="w", padx=(28, 0))
    def open_second_opinion_pages():
        keys = [k for k, v in second_vars.items() if v.get()]
        if not keys:
            messagebox.showinfo(
                "Nothing ticked",
                "Tick at least one second-opinion tool first.")
            return
        names = "\n".join(
            "\u2022 " + _second.TOOLS_BY_KEY[k].label + " - " +
            _second.TOOLS_BY_KEY[k].url for k in keys)
        if not messagebox.askyesno(
                "Open official download page(s)?",
                "Open these official download page(s) in your "
                f"browser?\n\n{names}\n\nThis app will not download, "
                "install, or run anything. You download from the "
                "maker yourself. Run only one scan at a time, and "
                "do not install more than one always-on antivirus."):
            return
        outcome = _second.open_selected(keys)
        if outcome.refused:
            messagebox.showwarning("No page was opened",
                                   outcome.refused)
            return
        msg = (f"Opened {len(outcome.opened)} official download "
               "page(s) in your browser. Download from the maker "
               "yourself, then run one scan at a time.")
        if outcome.errors:
            msg += "\nCould not open: " + ", ".join(
                f"{_second.TOOLS_BY_KEY[k].label} ({e})"
                for k, e in outcome.errors.items())
        messagebox.showinfo("Second opinion scans", msg)
    open_second_btn = tk.Button(
        protect_tab,
        text="Open official download page(s) in my browser",
        font=("Segoe UI", 14, "bold"), height=2,
        bg=GUI_COLORS["primary_background"],
        fg=GUI_COLORS["primary_text"],
        activebackground=GUI_COLORS["primary_background"],
        activeforeground=GUI_COLORS["primary_text"],
        command=open_second_opinion_pages)
    open_second_btn.pack(fill="x", padx=14, pady=(6, 8))
    # Edge blocking lives in Protect (see microsoft_apps.py): it
    # deletes nothing and frees no space; it changes link/default
    # behaviour, so it belongs with the safety settings, with the
    # WebView2/default-browser warnings up front.
    build_ms_apps_frame(
        protect_tab, _msapps.PROTECT_KEYS,
        "Microsoft Edge",
        "Blocking Edge is a safety/defaults choice, not cleaning: "
        "nothing is deleted, Edge and WebView2 stay installed, and "
        "apps that use WebView2 keep working. Tick it, confirm the "
        "warnings, and a safety restore point is made first. You "
        "can undo afterwards.",
        "Block Edge for my account")
    refresh_ms_apps()
    # Patch/backup/USB check-up items live in Protect: updates and
    # USB startup files are security-facing, and event-log backup
    # is evidence for a technician. All report-only / copy-only.
    build_maintenance_frame(
        protect_tab, _maint.PROTECT_KEYS,
        "Updates, log backup, and USB check",
        "Tick what to check, then press the button. Update checks "
        "only list what is waiting (nothing is downloaded or "
        "installed), event logs are copied and never cleared, and "
        "USB drives are only listed, never cleaned.",
        "Run ticked safety checks")
    build_custom_scripts_frame(protect_tab)

    btns = tk.Frame(clean_tab, bg=GUI_COLORS["background"])
    btns.pack(pady=8)
    scan_btn = tk.Button(btns, text="Scan again", font=("Segoe UI", 12),
                         command=do_scan)
    scan_btn.pack(side="left", padx=4, ipady=3)
    safe_btn = tk.Button(btns, text="Tick safe choices", font=("Segoe UI", 12),
                         command=lambda: ([tick_vars[c.key].set(c.key in default_ticked(cats))
                                           for c in cats], update_total()))
    safe_btn.pack(side="left", padx=4, ipady=3)
    clear_btn = tk.Button(btns, text="Untick all", font=("Segoe UI", 12),
                          command=lambda: ([v.set(False) for v in tick_vars.values()],
                                           update_total()))
    clear_btn.pack(side="left", padx=4, ipady=3)
    advanced_shown = {"on": False}
    def toggle_advanced():
        advanced_shown["on"] = not advanced_shown["on"]
        if advanced_shown["on"]:
            advanced_frame.pack(fill="x", padx=14, pady=(0, 8))
            advanced_btn.config(text="Hide advanced details")
        else:
            advanced_frame.pack_forget()
            advanced_btn.config(text="Show advanced details")
    advanced_btn = tk.Button(clean_tab, text="Show advanced details",
                             font=("Segoe UI", 11), command=toggle_advanced)
    advanced_btn.pack(pady=(0, 8))
    tk.Label(root, text=TRADEMARK_DISCLAIMER, font=("Segoe UI", 9),
             wraplength=840, justify="center",
             bg=GUI_COLORS["background"], fg=GUI_COLORS["muted"]).pack(
                 padx=14, pady=(0, 10))
    refresh_primary()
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
