"""Trust layer (ChatGPT assessment 2026-12-17): protection-status panel
data, positioning copy, least-privilege audit, repair/reinstall.

Rules: never claim "fully protected"; stale/failed/unknown update state
is shown as a warning, not green. Ordinary scans/cleanup run unelevated;
elevation is requested only for restore points / system report-only
commands the user runs themselves.
"""
from __future__ import annotations
import json, os, re, subprocess, sys, time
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
    ("Safe hardening fixes (SmartScreen/AutoRun, per-user)",
     "standard user; confirmation + restore point; reversible"),
    ("Risky/admin hardening (Defender/firewall/UAC/BitLocker/"
     "Secure Boot/RDP/SMBv1)", "report-only; never changed by app"),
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

# --- Admin-privilege transparency (ChatGPT gap 1) ---
def is_elevated():
    """True/False, or None if it cannot be determined (shown as unknown,
    never guessed)."""
    try:
        if sys.platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return None

def privilege_status(elevated=None):
    """What privilege the app is running with, and what (if anything)
    ever needs admin. The app is designed for a standard user; running
    elevated is unnecessary and is flagged, not celebrated."""
    if elevated is None:
        elevated = is_elevated()
    if elevated is True:
        headline = ("Running as ADMINISTRATOR - not required. Scans, "
                    "cleanup, quarantine and updates all work as a "
                    "standard user; consider restarting without admin.")
        level = "elevated-unnecessary"
    elif elevated is False:
        headline = ("Running as standard user (recommended). Admin is "
                    "only requested for the optional restore point, "
                    "with an explanation first.")
        level = "standard"
    else:
        headline = ("Privilege level unknown. This app is designed to "
                    "run as a standard user; admin is only for the "
                    "optional restore point.")
        level = "unknown"
    return {"elevated": elevated, "level": level, "headline": headline,
            "audit": list(PRIVILEGE_AUDIT),
            "never": ("Never asks for your password, never installs a "
                      "background service, never changes Defender "
                      "settings, never runs silently elevated.")}

def privilege_status_text(st=None):
    st = st or privilege_status()
    lines = [st["headline"], "", "What needs which privilege:"]
    lines += [f"  - {op}: {priv}" for op, priv in st["audit"]]
    lines += ["", st["never"]]
    return "\n".join(lines)

# --- Trust & Safety first-run onboarding (ChatGPT gap 4) ---
ONBOARDING_VERSION = 2
ONBOARDING_TITLE = "Trust & Safety - please read first"
ONBOARDING_POINTS = [
    ("What this is", POSITIONING),
    ("You choose what gets cleaned",
     "Threats are quarantined, never automatically deleted. "
     "Junk is previewed first and erased only for categories you tick "
     "and confirm. Detected malware is quarantined (reversible), "
     "never auto-deleted. Permanent deletion is always a separate, "
     "explicit choice."),
    ("Admin rights",
     "Runs as a standard user. Administrator rights are requested "
     "only for the optional restore point (and system items are "
     "report-only with the exact command shown for you to run). "
     "It never asks for your password."),
    ("Updates you can verify",
     "Virus definitions come from official ClamAV via FreshClam. "
     "App updates come only from the project's GitHub Releases and "
     "are blocked (hard stop) unless checksum and signature "
     "verification pass. Nothing updates or runs silently."),
    ("Privacy",
     "No telemetry, no account, no file uploads. Scans stay on this "
     "PC. The only network traffic is definition/app update checks "
     "and the bloatware list, which you can see in the status panel."),
    ("About the name",
     "Magic Eraser for PC is an independent open-source project. "
     "It is not affiliated with, sponsored by, or endorsed by "
     "The Procter & Gamble Company (P&G). MAGIC ERASER and "
     "MR. CLEAN are trademarks of P&G; this software is not a "
     "P&G product."),
    ("Honest limits",
     "On-demand scanning only: no real-time shield, firewall or "
     "ransomware rollback. Keep Microsoft Defender on. If the "
     "database is stale or missing the app says 'Protection "
     "unavailable' instead of pretending you are protected."),
]

def onboarding_text():
    return "\n\n".join(f"{h}\n{b}" for h, b in ONBOARDING_POINTS)

def _onboarding_state_path(state_path=None):
    if state_path:
        return Path(state_path)
    import antivirus
    return antivirus.db_dir().parent / "onboarding.json"

def should_show_onboarding(state_path=None):
    """First run, or onboarding content version bumped. Corrupt state
    re-shows it (fail toward informing the user, not hiding)."""
    p = _onboarding_state_path(state_path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return int(data.get("version", 0)) < ONBOARDING_VERSION
    except Exception:
        return True

def mark_onboarding_seen(state_path=None):
    p = _onboarding_state_path(state_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"version": ONBOARDING_VERSION,
                               "seen_at": time.strftime("%Y-%m-%dT%H:%M:%S")}),
                   encoding="utf-8")
    os.replace(tmp, p)  # atomic: crash mid-write re-shows onboarding
    return p
