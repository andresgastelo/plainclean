"""Tron-inspired check-up tickboxes for Clean / Protect (plain language).

Inspired by the stages of the Tron script (Prep / Repair / Patch /
Optimize / Wrap-up), rebuilt to this app's safety rules instead of
Tron's run-everything-as-admin model:

- **Report first.** Checks are read-only: SFC ``/verifyonly`` (not
  ``/scannow``), DISM ``/CheckHealth`` (not ``/RestoreHealth``),
  ``chkdsk`` with no ``/f``, ``winget upgrade`` listing only (never
  ``winget upgrade --all``), Windows Update search only (nothing is
  downloaded or installed), USB scan that deletes nothing.
- **Repairs/optimization are separate tickboxes** and are never run
  automatically: they need explicit confirmation AND administrator
  rights AND a successful safety restore point first (enforced in
  run_selected(), not just in the GUI). ``chkdsk /f`` is guidance
  only: it schedules a disk fix at restart, so this app explains it
  instead of forcing it.
- **Backups only add files.** Registry export and event-log export
  write new copies into the report folder; nothing is imported,
  cleared, or deleted. Event logs are never cleared here.
- **Optimize by drive type.** SSDs get TRIM (``-ReTrim``), spinning
  hard drives get defrag (``-Defrag``), unknown types are skipped
  and reported, never guessed. The pagefile is report-only; this
  app never changes pagefile settings.
- **Custom scripts are opt-in and off by default.** Scripts in the
  user's own custom-scripts folder are listed with their SHA-256
  hash; running one needs the opt-in switched on, explicit
  confirmation showing the full hash, the hash re-checked at run
  time (so a swapped file is refused), and a restore point first.
- Every item reports "Good", "Needs attention", or "Can't check"
  (never guessed), like hardening.py. Nothing is pre-ticked.

Placement: Prep/Repair/Optimize/Wrap-up live in **Clean** (PC
check-up); Patch (updates), event-log backup, USB report, and custom
scripts live in **Protect** (security-facing).
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

GOOD = "good"
NEEDS_ATTENTION = "needs_attention"
CANT_CHECK = "cant_check"
STATUS_TEXT = {
    GOOD: "Good",
    NEEDS_ATTENTION: "Needs attention",
    CANT_CHECK: "Can't check",
}

REPORT = "report"  # read-only check, or backup that only adds files
ACTION = "action"  # changes the PC: confirm + admin + restore point

ADMIN_GUIDANCE = (
    "This needs administrator rights. Close Magic Eraser, right-click "
    "it, choose \"Run as administrator\", then tick this again. "
    "Nothing was changed.")

CUSTOM_SCRIPTS_ENABLED_BY_DEFAULT = False
CUSTOM_SCRIPT_EXTENSIONS = (".ps1", ".bat", ".cmd")
CUSTOM_SCRIPT_CAP = 50
USB_SCAN_CAP = 5000
# Files in a USB drive root that should make a person pause.
USB_SUSPICIOUS_EXTENSIONS = (".exe", ".scr", ".vbs", ".js", ".jse",
                             ".wsf", ".bat", ".cmd", ".lnk", ".hta")


@dataclass(frozen=True)
class MaintenanceItem:
    key: str
    section: str        # "Clean" | "Protect"
    group: str          # Prep | Repair | Patch | Optimize | Wrap-up...
    label: str          # plain language tickbox label
    help: str           # one plain explanation under the tickbox
    kind: str           # REPORT | ACTION
    needs_admin: bool = False


ITEMS = (
    # --- Clean: Prep ---
    MaintenanceItem(
        "registry_backup", "Clean", "Prep",
        "Save a backup copy of Windows settings (registry)",
        "Exports a copy of your Windows settings to the report "
        "folder, so they can be put back later if needed. Nothing "
        "is changed or imported.", REPORT),
    MaintenanceItem(
        "smart_health", "Clean", "Prep",
        "Check drive health (SMART)",
        "Asks each drive how healthy it thinks it is. A warning "
        "here means back up important files soon.", REPORT),
    MaintenanceItem(
        "time_sync", "Clean", "Prep",
        "Check the clock is in sync",
        "A wrong clock breaks updates and sign-ins. We check when "
        "Windows last synced the time and with what.", REPORT),
    # --- Clean: Repair (report first) ---
    MaintenanceItem(
        "repair_check", "Clean", "Repair",
        "Check Windows system files and disk (report only)",
        "Read-only checks (SFC verify, DISM health check, chkdsk "
        "scan). Nothing is repaired or changed. Needs administrator "
        "rights to read everything.", REPORT, needs_admin=True),
    MaintenanceItem(
        "repair_fix", "Clean", "Repair",
        "Repair Windows system files (SFC + DISM)",
        "Only tick this if the check above found problems. Runs "
        "the real repair, which can take a long time. Needs "
        "administrator rights, your confirmation, and a safety "
        "restore point first. Disk repair (chkdsk /f) is explained, "
        "never forced.", ACTION, needs_admin=True),
    # --- Clean: Optimize ---
    MaintenanceItem(
        "optimize_check", "Clean", "Optimize",
        "Check drives (SSD TRIM / hard-drive defrag need)",
        "Lists each drive, whether it is an SSD or a spinning "
        "hard drive, and how full it is. Changes nothing.", REPORT),
    MaintenanceItem(
        "optimize_run", "Clean", "Optimize",
        "Optimize drives (TRIM SSDs, defrag hard drives)",
        "SSDs get TRIM and spinning hard drives get defrag, "
        "matched to each drive. Unknown drive types are skipped. "
        "Needs administrator rights, your confirmation, and a "
        "safety restore point first.", ACTION, needs_admin=True),
    MaintenanceItem(
        "pagefile_report", "Clean", "Optimize",
        "Report the pagefile (virtual memory) setup",
        "Shows how Windows is using disk space as extra memory. "
        "Report only: we never change pagefile settings.", REPORT),
    # --- Clean: Wrap-up ---
    MaintenanceItem(
        "wrapup_report", "Clean", "Wrap-up",
        "Save a wrap-up report file of everything run",
        "Writes one plain-language text report of this run into "
        "your Documents folder, so you (or a technician) can see "
        "exactly what was checked and found.", REPORT),
    # --- Protect: Patch ---
    MaintenanceItem(
        "windows_updates", "Protect", "Patch",
        "Check for Windows updates (report only)",
        "Asks Windows Update what is waiting. Nothing is "
        "downloaded or installed; install from Settings > "
        "Windows Update when you are ready.", REPORT),
    MaintenanceItem(
        "app_updates", "Protect", "Patch",
        "Check common apps for updates (report only)",
        "Uses winget to list apps with updates waiting. Nothing "
        "is updated for you; the report shows the command you can "
        "run yourself if you want.", REPORT),
    # --- Protect: backups / USB ---
    MaintenanceItem(
        "event_log_backup", "Protect", "Backup",
        "Save a backup copy of Windows event logs",
        "Copies the System and Application logs to the report "
        "folder for a technician to read later. Logs are never "
        "cleared here.", REPORT),
    MaintenanceItem(
        "usb_report", "Protect", "USB",
        "Check USB drives for suspicious startup files (report only)",
        "Looks at removable drives for autorun files and "
        "shortcut/program files sitting in the open. Nothing is "
        "deleted; you decide what to do.", REPORT),
)
ITEMS_BY_KEY = {item.key: item for item in ITEMS}
CLEAN_KEYS = tuple(i.key for i in ITEMS if i.section == "Clean")
PROTECT_KEYS = tuple(i.key for i in ITEMS if i.section == "Protect")


@dataclass
class MaintenanceResult:
    key: str
    status: str                 # GOOD | NEEDS_ATTENTION | CANT_CHECK
    detail: str = ""            # plain-language explanation
    lines: tuple = ()           # extra plain lines for the report
    artifacts: tuple = ()       # files written (backups, report)

    @property
    def status_text(self):
        return STATUS_TEXT[self.status]


@dataclass
class RunOutcome:
    results: list = field(default_factory=list)
    refused: str = ""           # why nothing at all was run
    report_path: str = ""       # wrap-up report, if written


def _result(key, status, detail, lines=(), artifacts=()):
    return MaintenanceResult(key, status, detail, tuple(lines),
                             tuple(str(a) for a in artifacts))


def is_elevated(platform=None):
    """True/False, or None if unknown (never guessed)."""
    platform = platform or sys.platform
    try:
        if platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        import os
        return os.geteuid() == 0
    except Exception:
        return None


def default_report_folder(home=None):
    return Path(home or Path.home()) / "Documents" / "Magic-Eraser-Reports"


def default_custom_scripts_folder(home=None):
    return (Path(home or Path.home()) / "Documents"
            / "Magic-Eraser-Custom-Scripts")


def _run(runner, cmd, timeout=300):
    """(returncode, combined output) or (None, error text)."""
    try:
        proc = runner(cmd, capture_output=True, text=True,
                      timeout=timeout)
    except Exception as exc:  # tool missing, timeout, etc.
        return None, str(exc)
    out = ((getattr(proc, "stdout", "") or "") + "\n" +
           (getattr(proc, "stderr", "") or "")).strip()
    return getattr(proc, "returncode", 1), out


def _powershell(script):
    return ["powershell.exe", "-NoProfile", "-ExecutionPolicy",
            "Bypass", "-Command", script]


def _json_list(text):
    """Parse PowerShell ConvertTo-Json output into a list of dicts.

    A single object comes back as a dict, none as empty output.
    Returns None when the text is not usable JSON.
    """
    text = (text or "").strip()
    if not text:
        return []
    # PowerShell may print warnings before the JSON; take the JSON part.
    start = min((i for i in (text.find("["), text.find("{"))
                 if i >= 0), default=-1)
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except Exception:
        return None
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    return None


# ---------------- pure parsers (testable, never guessed) ----------------

def _admin_denied(text):
    low = (text or "").lower()
    return ("must be an administrator" in low or "access is denied" in low
            or "access denied" in low or "requires elevation" in low
            or "run as administrator" in low)


def parse_sfc(text, repair=False):
    low = (text or "").lower()
    if _admin_denied(text):
        return CANT_CHECK, ADMIN_GUIDANCE
    if "did not find any integrity violations" in low:
        return GOOD, "System files look intact."
    if "successfully repaired" in low or "repaired them" in low:
        return GOOD, "System files were repaired."
    if "found corrupt files" in low or "integrity violations" in low:
        if repair:
            return (NEEDS_ATTENTION,
                    "Some system files could not be repaired. "
                    "Restart, then run the check again; if it still "
                    "fails, a technician may need to help.")
        return (NEEDS_ATTENTION,
                "Some Windows system files are damaged. Tick the "
                "repair option (with a restore point) or ask a "
                "technician.")
    if "could not perform" in low or "pending system repair" in low:
        return (CANT_CHECK,
                "Windows could not finish the check (a restart may "
                "be pending). Restart and try again.")
    return CANT_CHECK, "Windows gave an answer we could not read."


def parse_dism(text, repair=False):
    low = (text or "").lower()
    if _admin_denied(text):
        return CANT_CHECK, ADMIN_GUIDANCE
    if "no component store corruption detected" in low:
        return GOOD, "The Windows component store looks healthy."
    if "restore operation completed successfully" in low:
        return GOOD, "The Windows component store was repaired."
    if "component store is repairable" in low or "corruption" in low:
        if repair:
            return (NEEDS_ATTENTION,
                    "The repair did not fully succeed. Restart and "
                    "run the check again.")
        return (NEEDS_ATTENTION,
                "The Windows component store needs repair. Tick "
                "the repair option (with a restore point).")
    if "error" in low:
        return (CANT_CHECK,
                "DISM reported an error we could not interpret. "
                "Nothing was changed.")
    return CANT_CHECK, "DISM gave an answer we could not read."


def parse_chkdsk(text):
    low = (text or "").lower()
    if _admin_denied(text):
        return CANT_CHECK, ADMIN_GUIDANCE
    if "found no problems" in low or "no further action is required" in low:
        return GOOD, "The disk scan found no problems."
    if ("errors found" in low or "found problems" in low
            or "file system errors" in low):
        return (NEEDS_ATTENTION,
                "The disk scan found file-system problems. This "
                "app will not force a disk fix: as administrator, "
                "run  chkdsk C: /f  in a terminal and answer Y to "
                "schedule it at the next restart. Back up "
                "important files first.")
    return CANT_CHECK, "chkdsk gave an answer we could not read."


def parse_smart(drives):
    """Get-PhysicalDisk JSON list -> (status, detail, lines)."""
    if not drives:
        return CANT_CHECK, "Windows did not list any drives.", ()
    lines, bad = [], []
    for d in drives:
        if not isinstance(d, dict):
            continue
        name = d.get("FriendlyName") or "Drive"
        media = d.get("MediaType") or "unknown type"
        health = str(d.get("HealthStatus") or "unknown")
        size = d.get("SizeGB")
        lines.append(f"{name} ({media}"
                     + (f", {size} GB" if size else "")
                     + f"): health {health}")
        if health.lower() not in ("healthy", "ok"):
            bad.append(name)
    if not lines:
        return CANT_CHECK, "Windows did not list any drives.", ()
    if bad:
        return (NEEDS_ATTENTION,
                "Drive health warning for: " + ", ".join(bad) +
                ". Back up important files now and consider "
                "replacing the drive.", tuple(lines))
    return GOOD, "All drives report healthy.", tuple(lines)


def parse_w32tm(text):
    fields = {}
    for line in (text or "").splitlines():
        if ":" in line:
            name, _, value = line.partition(":")
            fields[name.strip().lower()] = value.strip()
    source = fields.get("source", "")
    stratum = fields.get("stratum", "")
    last = fields.get("last successful sync time", "")
    if not source and not stratum:
        return (CANT_CHECK,
                "Windows did not report the time service status. "
                "Check Settings > Time & language > Date & time.")
    low = source.lower()
    if ("local cmos clock" in low or "unspecified" in low
            or stratum.startswith("0")):
        return (NEEDS_ATTENTION,
                "The clock is not syncing with a time server "
                f"(source: {source or 'unknown'}). Turn on "
                "\"Set time automatically\" in Settings > Time & "
                "language > Date & time.")
    detail = f"Clock is syncing from {source}."
    if last:
        detail += f" Last successful sync: {last}."
    return GOOD, detail


def parse_windows_updates(titles):
    """List of pending update titles (or None if unreadable)."""
    if titles is None:
        return (CANT_CHECK,
                "Windows Update did not answer. Check Settings > "
                "Windows Update yourself.", ())
    titles = [str(t) for t in titles if str(t).strip()]
    if not titles:
        return GOOD, "No Windows updates are waiting.", ()
    lines = tuple("Waiting: " + t for t in titles[:10])
    if len(titles) > 10:
        lines += (f"...and {len(titles) - 10} more.",)
    return (NEEDS_ATTENTION,
            f"{len(titles)} Windows update(s) waiting. Install "
            "them from Settings > Windows Update when ready; "
            "nothing was downloaded or installed here.", lines)


def parse_winget_upgrade(text):
    low = (text or "").lower()
    if ("no installed package found" in low
            or "no available upgrade found" in low
            or "no newer package versions are available" in low):
        return GOOD, "No app updates are waiting (winget).", ()
    if "winget" in low and ("not recognized" in low
                             or "not found" in low):
        return (CANT_CHECK,
                "winget (App Installer) is not available on this "
                "PC, so app updates can't be listed.", ())
    rows = []
    in_table = False
    for line in (text or "").splitlines():
        stripped = line.strip()
        if (stripped and set(stripped) <= {"-", " "}
                and stripped.count("-") >= 5):
            in_table = True
            continue
        if in_table and line.strip():
            if re.match(r"^\d+ upgrades? available", line.strip()):
                continue
            rows.append(line.strip())
    if rows:
        lines = tuple(rows[:15])
        return (NEEDS_ATTENTION,
                f"{len(rows)} app update(s) waiting (winget list "
                "only; nothing was updated). To update them "
                "yourself, run  winget upgrade --all  in a "
                "terminal after checking the list.", lines)
    return (CANT_CHECK,
            "winget gave an answer we could not read, so app "
            "updates can't be listed.", ())


def optimize_plan(drives):
    """Drive JSON -> [(letter, action)] ; action ReTrim|Defrag|skip.

    Unknown media types are skipped, never guessed: defragging an
    SSD is pointless wear and TRIM does nothing for a hard drive.
    """
    plan = []
    for d in drives or []:
        if not isinstance(d, dict):
            continue
        letter = str(d.get("DriveLetter") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]", letter):
            continue
        media = str(d.get("MediaType") or "").strip().lower()
        if media == "ssd":
            action = "ReTrim"
        elif media == "hdd":
            action = "Defrag"
        else:
            action = "skip"
        plan.append((letter, action, d))
    return plan


def parse_pagefile(rows, automatic=None):
    if rows is None:
        return (CANT_CHECK,
                "Windows did not report the pagefile setup.", ())
    if not rows:
        return (NEEDS_ATTENTION,
                "No pagefile is in use. That is usually fine with "
                "lots of RAM, but some apps expect one. Windows "
                "managing it automatically (Settings > System > "
                "About > Advanced system settings) is the safe "
                "default. We changed nothing.", ())
    lines = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        lines.append(
            f"{r.get('Name') or 'Pagefile'}: "
            f"{r.get('AllocatedBaseSize', '?')} MB allocated, "
            f"{r.get('CurrentUsage', '?')} MB in use, "
            f"peak {r.get('PeakUsage', '?')} MB")
    detail = "Pagefile is in use."
    if automatic is True:
        detail += " Windows manages its size automatically (good)."
    elif automatic is False:
        detail += (" Its size is set manually; automatic is the "
                   "safer default unless a technician set it.")
    return GOOD, detail, tuple(lines)


# ---------------- USB report (report only, deletes nothing) ----------------

def scan_usb_roots(roots):
    """(status, detail, lines) for removable-drive roots.

    Flags autorun.inf and program/shortcut files sitting in the
    drive root (a classic USB-malware pattern). Read-only: names
    and attributes only, file contents are never opened.
    """
    roots = [Path(r) for r in (roots or [])]
    roots = [r for r in roots if r.is_dir()]
    if not roots:
        return (CANT_CHECK,
                "No USB/removable drive was found to check. Plug "
                "one in and run this again.", ())
    lines, suspicious = [], 0
    for root in roots:
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError as exc:
            lines.append(f"{root}: could not read ({exc})")
            continue
        seen = 0
        for entry in entries[:USB_SCAN_CAP]:
            seen += 1
            name = entry.name
            if name.lower() == "autorun.inf":
                suspicious += 1
                lines.append(
                    f"{root}: autorun.inf found - programs should "
                    "not start by themselves from USB. Do not open "
                    "anything it points to; scan the drive with "
                    "Windows Security.")
            elif entry.is_file() and entry.suffix.lower() in \
                    USB_SUSPICIOUS_EXTENSIONS:
                suspicious += 1
                lines.append(
                    f"{root}: {name} sits in the open on the USB "
                    "drive. If you do not recognise it, do not "
                    "open it; scan the drive first.")
        lines.append(f"{root}: {seen} item(s) in the drive root "
                     "were listed; nothing was deleted.")
    if suspicious:
        return (NEEDS_ATTENTION,
                f"{suspicious} suspicious item(s) on USB drives. "
                "Nothing was deleted; scan the drive with Windows "
                "Security before opening anything.", tuple(lines))
    return (GOOD,
            "No autorun or suspicious startup files in USB drive "
            "roots. Nothing was deleted.", tuple(lines))


def _removable_roots(runner, platform):
    """Removable drive roots on Windows via PowerShell, else []."""
    if platform != "win32":
        return []
    rc, out = _run(runner, _powershell(
        "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | "
        "ForEach-Object { $_.DeviceID }"), timeout=60)
    if rc != 0:
        return []
    roots = []
    for line in out.splitlines():
        line = line.strip()
        if re.fullmatch(r"[A-Za-z]:", line):
            roots.append(Path(line + "\\"))
    return roots


# ---------------- custom scripts (opt-in, off by default) ----------------

@dataclass(frozen=True)
class CustomScript:
    name: str
    path: str
    sha256: str
    size: int

    @property
    def short_hash(self):
        return self.sha256[:16]


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def discover_custom_scripts(folder):
    """Scripts in the user's folder, with hashes. Listing only.

    Symlinks are skipped (a link could point outside the folder)
    and only .ps1/.bat/.cmd files are listed.
    """
    folder = Path(folder)
    if not folder.is_dir():
        return []
    scripts = []
    for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
        if len(scripts) >= CUSTOM_SCRIPT_CAP:
            break
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.suffix.lower() not in CUSTOM_SCRIPT_EXTENSIONS:
            continue
        try:
            scripts.append(CustomScript(entry.name, str(entry),
                                        sha256_of(entry),
                                        entry.stat().st_size))
        except OSError:
            continue
    return scripts


def run_custom_script(path, folder, expected_sha256, confirmed,
                      enabled=CUSTOM_SCRIPTS_ENABLED_BY_DEFAULT,
                      restore_point=None, runner=None, platform=None):
    """Run one of the user's own scripts, with every gate enforced.

    Refuses unless: the opt-in is on, the user confirmed, the file
    is really inside the custom-scripts folder, its extension is
    allowed, its SHA-256 still matches the hash that was shown,
    and a safety restore point succeeds first.
    """
    platform = platform or sys.platform
    name = Path(path).name
    if not enabled:
        return _result("custom_script", CANT_CHECK,
                       "Custom scripts are turned off (the default), "
                       "so nothing was run.")
    if not confirmed:
        return _result("custom_script", CANT_CHECK,
                       "Not confirmed, so the script was not run.")
    if platform != "win32":
        return _result("custom_script", CANT_CHECK,
                       "Custom scripts run on Windows only.")
    folder_resolved = Path(folder).resolve()
    path_resolved = Path(path).resolve()
    if folder_resolved not in path_resolved.parents:
        return _result("custom_script", CANT_CHECK,
                       f"{name} is not inside the custom-scripts "
                       "folder, so it was not run.")
    if path_resolved.suffix.lower() not in CUSTOM_SCRIPT_EXTENSIONS:
        return _result("custom_script", CANT_CHECK,
                       f"{name} is not a .ps1/.bat/.cmd script, so "
                       "it was not run.")
    try:
        actual = sha256_of(path_resolved)
    except OSError as exc:
        return _result("custom_script", CANT_CHECK,
                       f"Could not read {name} ({exc}); not run.")
    if actual.lower() != str(expected_sha256).lower():
        return _result("custom_script", NEEDS_ATTENTION,
                       f"{name} changed since its hash was shown "
                       f"(now {actual}), so it was NOT run. "
                       "Refresh the list and check it again.")
    if restore_point is None:
        return _result("custom_script", CANT_CHECK,
                       "No safety restore point was arranged, so "
                       "the script was not run.")
    ok = restore_point()
    if isinstance(ok, tuple):
        ok = ok[0]
    if not ok:
        return _result("custom_script", CANT_CHECK,
                       "Safety restore point was not created, so "
                       "the script was not run.")
    if path_resolved.suffix.lower() == ".ps1":
        # The user's own script, hash-confirmed above; Bypass only
        # lifts the local script policy for this one file.
        cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy",
               "Bypass", "-File", str(path_resolved)]
    else:
        cmd = ["cmd.exe", "/c", str(path_resolved)]
    rc, out = _run(runner or subprocess.run, cmd, timeout=1800)
    if rc is None:
        return _result("custom_script", CANT_CHECK,
                       f"{name} could not be started ({out}).")
    tail = tuple(out.splitlines()[-10:]) if out else ()
    if rc == 0:
        return _result("custom_script", GOOD,
                       f"{name} finished (hash {actual}).", tail)
    return _result("custom_script", NEEDS_ATTENTION,
                   f"{name} finished with exit code {rc} "
                   f"(hash {actual}).", tail)


# ---------------- wrap-up report ----------------

def wrapup_text(results, when=None):
    when = when or datetime.now()
    lines = [
        "Magic Eraser for PC - check-up wrap-up report",
        when.strftime("%Y-%m-%d %H:%M:%S"),
        "",
        "What was run, and what was found. Checks are read-only "
        "unless a repair/optimize box was ticked and confirmed "
        "with a safety restore point first.",
        "",
    ]
    if not results:
        lines.append("Nothing else was run in this check-up.")
    for result in results:
        item = ITEMS_BY_KEY.get(result.key)
        title = item.label if item else result.key
        lines.append(f"[{result.status_text}] {title}")
        if result.detail:
            lines.append("  " + result.detail)
        for line in result.lines:
            lines.append("  - " + line)
        for artifact in result.artifacts:
            lines.append("  Saved: " + artifact)
        lines.append("")
    lines += [
        "Safety notes: nothing was downloaded or installed by the "
        "update checks; event logs were copied, never cleared; "
        "USB drives were only listed, never cleaned; registry "
        "backups are copies, nothing was imported.",
    ]
    return "\n".join(lines) + "\n"


def write_wrapup_report(results, output_dir, when=None):
    """Write the wrap-up text report; returns its Path."""
    when = when or datetime.now()
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / when.strftime(
        "magic-eraser-wrapup-%Y%m%d-%H%M%S.txt")
    path.write_text(wrapup_text(results, when), encoding="utf-8")
    return path


# ---------------- running ticked items ----------------

def _stamp(when):
    return when.strftime("%Y%m%d-%H%M%S")


def _registry_backup(runner, output_dir, when):
    output_dir.mkdir(parents=True, exist_ok=True)
    saved, lines = [], []
    for hive in ("HKCU", "HKLM"):
        target = output_dir / f"registry-{hive}-{_stamp(when)}.reg"
        rc, out = _run(runner, ["reg", "export", hive, str(target),
                                "/y"], timeout=900)
        if rc == 0 and target.is_file():
            saved.append(str(target))
            lines.append(f"{hive} settings backed up.")
        else:
            lines.append(
                f"{hive} backup did not finish"
                + (" (some machine settings need administrator "
                   "rights)." if hive == "HKLM" else "."))
    if saved:
        return _result(
            "registry_backup", GOOD,
            "Settings backup saved. To put settings back, a "
            "technician can import the .reg file; this app never "
            "imports it for you.", lines, saved)
    return _result("registry_backup", CANT_CHECK,
                   "The settings backup could not be saved. "
                   "Nothing was changed.", lines)


def _event_log_backup(runner, output_dir, when):
    output_dir.mkdir(parents=True, exist_ok=True)
    saved, lines = [], []
    for log in ("System", "Application"):
        target = output_dir / f"eventlog-{log}-{_stamp(when)}.evtx"
        rc, out = _run(runner, ["wevtutil", "epl", log, str(target)],
                       timeout=300)
        if rc == 0:
            saved.append(str(target))
            lines.append(f"{log} log copied.")
        else:
            lines.append(f"{log} log could not be copied.")
    lines.append("The Security log needs administrator rights and "
                 "was not copied. Logs were copied only, never "
                 "cleared.")
    if saved:
        return _result("event_log_backup", GOOD,
                       "Event log backup saved for a technician "
                       "to read.", lines, saved)
    return _result("event_log_backup", CANT_CHECK,
                   "Event logs could not be copied. Nothing was "
                   "changed.", lines)


def _drives(runner):
    rc, out = _run(runner, _powershell(
        "Get-Volume | Where-Object DriveLetter | ForEach-Object { "
        "$part = Get-Partition -DriveLetter $_.DriveLetter "
        "-ErrorAction SilentlyContinue; "
        "$disk = if ($part) { Get-Disk -Number $part.DiskNumber "
        "-ErrorAction SilentlyContinue }; "
        "$phys = if ($disk) { Get-PhysicalDisk | Where-Object "
        "{ $_.UniqueId -eq $disk.UniqueId } | Select-Object -First 1 }; "
        "[pscustomobject]@{ DriveLetter = [string]$_.DriveLetter; "
        "FileSystem = $_.FileSystem; "
        "MediaType = [string]$phys.MediaType; "
        "HealthStatus = [string]$_.HealthStatus; "
        "SizeGB = [math]::Round($_.Size / 1GB, 1); "
        "FreeGB = [math]::Round($_.SizeRemaining / 1GB, 1) } } | "
        "ConvertTo-Json"), timeout=120)
    if rc != 0:
        return None
    return _json_list(out)


def _run_one(key, ctx):
    runner, output_dir, when = ctx["runner"], ctx["output_dir"], ctx["when"]
    if key == "registry_backup":
        return _registry_backup(runner, output_dir, when)
    if key == "smart_health":
        rc, out = _run(runner, _powershell(
            "Get-PhysicalDisk | Select-Object FriendlyName, "
            "MediaType, HealthStatus, OperationalStatus, "
            "@{Name='SizeGB';Expression="
            "{[math]::Round($_.Size / 1GB, 1)}} | ConvertTo-Json"),
            timeout=120)
        drives = _json_list(out) if rc == 0 else None
        if drives is None:
            return _result(key, CANT_CHECK,
                           "Windows did not report drive health.")
        status, detail, lines = parse_smart(drives)
        return _result(key, status, detail, lines)
    if key == "time_sync":
        rc, out = _run(runner, ["w32tm", "/query", "/status"],
                       timeout=60)
        if rc is None:
            return _result(key, CANT_CHECK,
                           "The time service did not answer.")
        status, detail = parse_w32tm(out)
        return _result(key, status, detail)
    if key == "repair_check":
        parts = []
        rc, out = _run(runner, ["sfc", "/verifyonly"], timeout=1800)
        parts.append(("System files (SFC verify only)",
                      parse_sfc(out)))
        rc, out = _run(runner, ["DISM", "/Online", "/Cleanup-Image",
                                "/CheckHealth"], timeout=600)
        parts.append(("Component store (DISM check only)",
                      parse_dism(out)))
        rc, out = _run(runner, ["chkdsk", "C:"], timeout=1800)
        parts.append(("Disk scan (chkdsk, read-only)",
                      parse_chkdsk(out)))
        lines = tuple(f"{name}: {detail}" for name, (_, detail)
                      in parts)
        statuses = [status for _, (status, _) in parts]
        if NEEDS_ATTENTION in statuses:
            overall = NEEDS_ATTENTION
            detail = ("Problems were found (details below). "
                      "Nothing was repaired; tick the repair "
                      "option only if you want that, with a "
                      "restore point first.")
        elif CANT_CHECK in statuses:
            overall = CANT_CHECK
            detail = ("Some checks could not be read (details "
                      "below). Nothing was changed.")
        else:
            overall = GOOD
            detail = "System files and disk look healthy."
        return _result(key, overall, detail, lines)
    if key == "repair_fix":
        lines, statuses = [], []
        rc, out = _run(runner, ["sfc", "/scannow"], timeout=3600)
        status, detail = parse_sfc(out, repair=True)
        statuses.append(status)
        lines.append("System files (SFC repair): " + detail)
        rc, out = _run(runner, ["DISM", "/Online", "/Cleanup-Image",
                                "/RestoreHealth"], timeout=3600)
        status, detail = parse_dism(out, repair=True)
        statuses.append(status)
        lines.append("Component store (DISM repair): " + detail)
        lines.append("Disk repair was not forced: if the disk "
                     "scan found problems, run  chkdsk C: /f  as "
                     "administrator and answer Y to schedule it "
                     "at restart, after backing up.")
        if NEEDS_ATTENTION in statuses:
            return _result(key, NEEDS_ATTENTION,
                           "Repair ran but did not fix everything "
                           "(details below). Restart, then run "
                           "the check again.", lines)
        if CANT_CHECK in statuses:
            return _result(key, CANT_CHECK,
                           "Repair could not be confirmed "
                           "(details below).", lines)
        return _result(key, GOOD, "Repair finished successfully.",
                       lines)
    if key == "optimize_check":
        drives = _drives(runner)
        if drives is None:
            return _result(key, CANT_CHECK,
                           "Windows did not list the drives.")
        lines = []
        for letter, action, d in optimize_plan(drives):
            media = d.get("MediaType") or "unknown type"
            lines.append(
                f"Drive {letter}: ({media}, {d.get('SizeGB', '?')} "
                f"GB, {d.get('FreeGB', '?')} GB free): "
                + {"ReTrim": "SSD - TRIM is the right optimize.",
                   "Defrag": "hard drive - defrag is the right "
                             "optimize.",
                   "skip": "type unknown - would be skipped, "
                           "never guessed."}[action])
        if not lines:
            return _result(key, CANT_CHECK,
                           "No drives with letters were found.")
        return _result(key, GOOD,
                       "Drive list ready; nothing was optimized "
                       "by this check.", lines)
    if key == "optimize_run":
        drives = _drives(runner)
        if drives is None:
            return _result(key, CANT_CHECK,
                           "Windows did not list the drives, so "
                           "nothing was optimized.")
        lines, failures = [], 0
        for letter, action, _d in optimize_plan(drives):
            if action == "skip":
                lines.append(f"Drive {letter}: skipped (drive "
                             "type unknown, never guessed).")
                continue
            rc, out = _run(runner, _powershell(
                f"Optimize-Volume -DriveLetter {letter} -{action}"),
                timeout=3600)
            if rc == 0:
                lines.append(f"Drive {letter}: "
                             + ("TRIM done (SSD)." if action == "ReTrim"
                                else "defrag done (hard drive)."))
            else:
                failures += 1
                lines.append(f"Drive {letter}: optimize did not "
                             "finish.")
        if failures:
            return _result(key, NEEDS_ATTENTION,
                           "Some drives could not be optimized "
                           "(details below).", lines)
        return _result(key, GOOD, "Drives optimized by type.",
                       lines)
    if key == "pagefile_report":
        rc, out = _run(runner, _powershell(
            "Get-CimInstance Win32_PageFileUsage | Select-Object "
            "Name, AllocatedBaseSize, CurrentUsage, PeakUsage | "
            "ConvertTo-Json"), timeout=120)
        rows = _json_list(out) if rc == 0 else None
        rc2, out2 = _run(runner, _powershell(
            "(Get-CimInstance Win32_ComputerSystem)."
            "AutomaticManagedPagefile"), timeout=60)
        automatic = None
        if rc2 == 0:
            low = out2.strip().lower()
            automatic = True if low.endswith("true") else \
                False if low.endswith("false") else None
        status, detail, lines = parse_pagefile(rows, automatic)
        return _result(key, status, detail, lines)
    if key == "windows_updates":
        rc, out = _run(runner, _powershell(
            "$session = New-Object -ComObject "
            "Microsoft.Update.Session; "
            "$searcher = $session.CreateUpdateSearcher(); "
            "$found = $searcher.Search("
            "'IsInstalled=0 and IsHidden=0'); "
            "@($found.Updates | ForEach-Object { $_.Title }) | "
            "ConvertTo-Json"), timeout=900)
        if rc != 0:
            return _result(key, CANT_CHECK,
                           "Windows Update did not answer. Check "
                           "Settings > Windows Update yourself.")
        titles = _json_list(out)
        if titles is not None:
            titles = [t if isinstance(t, str) else
                      (t.get("Title") if isinstance(t, dict) else t)
                      for t in titles]
        status, detail, lines = parse_windows_updates(titles)
        return _result(key, status, detail, lines)
    if key == "app_updates":
        rc, out = _run(runner, ["winget", "upgrade",
                                "--include-unknown"], timeout=600)
        if rc is None:
            return _result(key, CANT_CHECK,
                           "winget (App Installer) is not "
                           "available on this PC, so app updates "
                           "can't be listed.")
        status, detail, lines = parse_winget_upgrade(out)
        return _result(key, status, detail, lines)
    if key == "event_log_backup":
        return _event_log_backup(runner, output_dir, when)
    if key == "usb_report":
        roots = ctx["usb_roots"]
        if roots is None:
            roots = _removable_roots(runner, ctx["platform"])
        status, detail, lines = scan_usb_roots(roots)
        return _result(key, status, detail, lines)
    raise KeyError(key)


def run_selected(keys, confirmed, restore_point=None, runner=None,
                 platform=None, output_dir=None, elevated=None,
                 usb_roots=None, when=None):
    """Run ticked check-up items in Prep->Wrap-up order.

    Report/backup items only read or add files. ACTION items
    (repair/optimize) run only when ALL of these hold, enforced
    here: explicit confirmation, administrator rights, and a
    successful safety restore point (created once, before the
    first action). If a gate fails, the action is reported as
    "Can't check" with plain guidance and the read-only items
    still run. The wrap-up report, if ticked, is written last and
    covers everything that ran.
    """
    platform = platform or sys.platform
    when = when or datetime.now()
    chosen = [item for item in ITEMS if item.key in set(keys or ())]
    outcome = RunOutcome()
    if not chosen:
        outcome.refused = "Nothing was ticked."
        return outcome
    ctx = {
        "runner": runner or subprocess.run,
        "output_dir": Path(output_dir) if output_dir
        else default_report_folder(),
        "when": when,
        "platform": platform,
        "usb_roots": usb_roots,
    }
    if elevated is None:
        elevated = is_elevated(platform)
    restore_state = {"tried": False, "ok": False}

    def action_gate(item):
        """None if the action may run, else a refusal result."""
        if not confirmed:
            return _result(item.key, CANT_CHECK,
                           "Not confirmed, so this repair/optimize "
                           "step was not run. Nothing was changed.")
        if elevated is not True:
            return _result(item.key, CANT_CHECK, ADMIN_GUIDANCE)
        if not restore_state["tried"]:
            restore_state["tried"] = True
            if restore_point is not None:
                ok = restore_point()
                restore_state["ok"] = ok[0] if isinstance(ok, tuple) \
                    else bool(ok)
        if not restore_state["ok"]:
            return _result(item.key, CANT_CHECK,
                           "Safety restore point was not created, "
                           "so this repair/optimize step was not "
                           "run. Nothing was changed.")
        return None

    for item in chosen:
        if item.key == "wrapup_report":
            continue  # written last, covering the other results
        if platform != "win32" and item.key != "usb_report":
            outcome.results.append(_result(
                item.key, CANT_CHECK,
                "This check is for Windows PCs; nothing was run."))
            continue
        if item.kind == ACTION:
            refusal = action_gate(item)
            if refusal is not None:
                outcome.results.append(refusal)
                continue
        try:
            outcome.results.append(_run_one(item.key, ctx))
        except Exception as exc:  # one bad check must not sink the run
            outcome.results.append(_result(
                item.key, CANT_CHECK,
                f"This check could not finish ({exc}). "
                "Nothing was changed by it."))
    if any(item.key == "wrapup_report" for item in chosen):
        try:
            path = write_wrapup_report(outcome.results,
                                       ctx["output_dir"], when)
            outcome.report_path = str(path)
            outcome.results.append(_result(
                "wrapup_report", GOOD,
                "Wrap-up report saved.", (), (path,)))
        except OSError as exc:
            outcome.results.append(_result(
                "wrapup_report", CANT_CHECK,
                f"The wrap-up report could not be saved ({exc})."))
    return outcome
