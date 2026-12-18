"""Trust layer (ChatGPT assessment 2026-12-17): protection-status panel
data, positioning copy, least-privilege audit, repair/reinstall.

Rules: never claim "fully protected"; stale/failed/unknown update state
is shown as a warning, not green. Ordinary scans/cleanup run unelevated;
elevation is requested only for restore points / system report-only
commands the user runs themselves.
"""
from __future__ import annotations
import re, subprocess, time
from datetime import datetime
from pathlib import Path

POSITIONING = ("On-demand malware scanner and system cleaner powered by "
               "ClamAV. Not a replacement for Microsoft Defender or a "
               "complete endpoint-protection suite - keep Defender on.")
STALE_WARN_HOURS = 24
STALE_CRITICAL_HOURS = 72

def engine_version(tools=None, runner=None):
    """ClamAV engine version string or None (unknown != current)."""
    import antivirus
    tools = tools or antivirus.find_clamav_tools()
    exe = tools.get("clamscan") or tools.get("freshclam")
    if not exe:
        return None
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True,
                                                text=True, timeout=30))
    try:
        r = run([str(exe), "--version"])
        m = re.search(r"ClamAV\s+([0-9][\w.\-]*)", (r.stdout or "") + (r.stderr or ""))
        return m.group(1) if m else None
    except Exception:
        return None

def protection_status(directory=None, tools=None, runner=None, now=None):
    """Panel data. status: operational|stale|critical|unavailable."""
    import antivirus
    now = time.time() if now is None else now
    tools = tools or antivirus.find_clamav_tools()
    db = antivirus.db_status(directory)
    age = db["age_hours"]
    last = None
    if age is not None:
        last = datetime.fromtimestamp(now - age * 3600).strftime("%Y-%m-%d %H:%M")
    if not tools.get("installed") or not db["protection_available"]:
        status, headline = "unavailable", "Protection unavailable"
    elif age is None or age > STALE_CRITICAL_HOURS:
        status, headline = "critical", "Definitions critically stale - update now"
    elif age > STALE_WARN_HOURS:
        status, headline = "stale", "Definitions stale - update recommended"
    else:
        status, headline = "operational", "Scanner operational (on-demand)"
    return {
        "status": status, "headline": headline,
        "engine_version": engine_version(tools, runner),
        "engine_source": tools.get("source"),
        "db_files": db["files"], "total_signatures": db["total_signatures"],
        "db_age_hours": age, "last_updated": last,
        "stale": db["stale"], "positioning": POSITIONING,
        # Explicitly never True: on-demand scanner, no real-time shield.
        "fully_protected": False,
    }

def protection_status_text(st):
    vers = ", ".join(f"{f['name']} v{f['version']}" for f in st["db_files"]
                     if f.get("version")) or "no database yet"
    age = "unknown" if st["db_age_hours"] is None else f"{st['db_age_hours']:.1f}h old"
    return (f"{st['headline']}\n"
            f"Engine: ClamAV {st['engine_version'] or 'unknown'}"
            f" ({st['engine_source'] or 'not found'})\n"
            f"Virus definitions: {vers} ({st['total_signatures']:,} signatures)\n"
            f"Last updated: {st['last_updated'] or 'never'} ({age})\n"
            f"{st['positioning']}")

# Least-privilege audit: every operation and the privilege it needs.
# Anything not listed must not request elevation.
PRIVILEGE_AUDIT = [
    ("Junk scan / erase ticked user categories", "standard user"),
    ("Virus scan (built-in + clamscan subprocess)", "standard user"),
    ("FreshClam database update (per-user DB dir)", "standard user"),
    ("Quarantine / restore (per-user folder)", "standard user"),
    ("App self-update check/download/verify", "standard user; never auto-runs"),
    ("Create restore point", "admin + System Protection (explained, optional)"),
    ("System junk (hiberfil/Windows.old/WinSxS/...)", "report-only; exact admin command shown, user runs it"),
    ("Drive TRIM/defrag", "not done by app; admin command documented only"),
    ("Background service / Defender changes / credentials", "never"),
]

def repair(directory=None):
    """Repair/reinstall per-user state without touching user data:
    re-extract bundled ClamAV, rewrite FreshClam config, drop stale
    hash cache + update-throttle state. Quarantine and DB are kept
    (DB re-verified by FreshClam on next update). Returns actions."""
    import antivirus
    actions = []
    r = antivirus.ensure_bundled_clamav()
    actions.append(f"bundled ClamAV: {r.get('status')}")
    try:
        cfg = antivirus.write_freshclam_config(directory)
        actions.append(f"freshclam config rewritten: {cfg}")
    except Exception as e:
        actions.append(f"freshclam config failed: {e}")
    base = antivirus.db_dir().parent
    for name in ("hash_cache.sqlite3", "hash-cache.sqlite3",
                 "update_state.json", ".update-state.json"):
        p = base / name
        if p.exists():
            p.unlink(); actions.append(f"removed stale {name}")
    actions.append("quarantine and virus database kept")
    return actions
