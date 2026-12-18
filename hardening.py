"""Security hardening checklist for the Protect tab (plain language).

Every item reports one of three plain statuses: "Good",
"Needs attention", or "Can't check" (never guessed).

Apply policy (safety-first):
- Only SAFE items can be applied by this app: per-user, reversible
  registry settings that need no administrator rights (SmartScreen
  app checks, AutoRun off).
- RISKY/ADMIN items are report-only: Defender tamper/cloud
  protection, firewall, UAC, Windows Update policy, BitLocker,
  Secure Boot/TPM, Remote Desktop, SMBv1, browser protections.
  This app never changes Defender, firewall, encryption, or
  admin/policy settings; it explains what to check instead.
- Password/2FA is guidance only; we cannot check it for you.
- Applying requires BOTH explicit user confirmation AND a
  successful safety restore point first (enforced in
  apply_selected(), not just in the GUI). Previous values are
  captured so every applied fix can be undone.
"""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

GOOD = "good"
NEEDS_ATTENTION = "needs_attention"
CANT_CHECK = "cant_check"
STATUS_TEXT = {
    GOOD: "Good",
    NEEDS_ATTENTION: "Needs attention",
    CANT_CHECK: "Can't check",
}

SAFE = "safe"          # per-user, reversible, no admin: app may apply
REPORT = "report"      # risky/admin: report-only, never applied here
GUIDANCE = "guidance"  # advice only, cannot be checked or applied


@dataclass(frozen=True)
class HardeningItem:
    key: str
    label: str          # plain language, main view
    help: str           # one plain sentence: why it matters / what to do
    kind: str           # SAFE | REPORT | GUIDANCE
    # For SAFE items: (hive, registry path, value name, apply value).
    registry: tuple | None = None

    @property
    def tickable(self):
        """Only safe reversible fixes can be ticked for applying."""
        return self.kind == SAFE


ITEMS = (
    HardeningItem(
        "defender_tamper", "Defender tamper protection",
        "Stops other programs turning your antivirus off. "
        "Turn it on in Windows Security if it is off.", REPORT),
    HardeningItem(
        "defender_cloud", "Defender cloud protection",
        "Lets Defender check new threats online quickly. "
        "Turn it on in Windows Security if it is off.", REPORT),
    HardeningItem(
        "firewall", "Firewall on for all networks",
        "Blocks unwanted incoming connections. "
        "Turn it on in Windows Security if any network is off.", REPORT),
    HardeningItem(
        "uac", "Ask before apps make big changes (UAC)",
        "Windows should ask for permission before important changes. "
        "Set it to always notify in User Account Control settings.",
        REPORT),
    HardeningItem(
        "smartscreen", "SmartScreen app checks",
        "Warns you before running apps Windows does not recognise. "
        "Safe fix: we can turn this on for your account.", SAFE,
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\AppHost",
         "EnableWebContentEvaluation", 1)),
    HardeningItem(
        "auto_updates", "Automatic Windows updates",
        "Updates fix security holes. If they are paused or turned "
        "off by policy, turn them back on in Windows Update.", REPORT),
    HardeningItem(
        "bitlocker", "Drive encryption (BitLocker)",
        "Protects your files if the PC is lost or stolen. "
        "Turning it on is a big change, so we only report it.", REPORT),
    HardeningItem(
        "secure_boot_tpm", "Secure Boot and TPM chip",
        "Helps make sure only trusted software starts with Windows. "
        "These are set in the PC firmware (BIOS/UEFI).", REPORT),
    HardeningItem(
        "rdp_off", "Remote Desktop off",
        "Remote Desktop lets other people sign in to this PC. "
        "Leave it off unless you really use it.", REPORT),
    HardeningItem(
        "smbv1_off", "Old file sharing (SMBv1) off",
        "SMBv1 is an old, unsafe way of sharing files. "
        "It should stay off.", REPORT),
    HardeningItem(
        "autorun_off", "AutoRun off for USB drives",
        "Stops programs starting by themselves from USB drives. "
        "Safe fix: we can turn AutoRun off for your account.", SAFE,
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
         "NoDriveTypeAutoRun", 0xFF)),
    HardeningItem(
        "browser_protections", "Browser safety checks",
        "Your browser should warn about dangerous sites and downloads "
        "(Edge SmartScreen / Chrome Safe Browsing). Turn those on in "
        "the browser settings if they are off.", REPORT),
    HardeningItem(
        "password_2fa", "Strong password and two-step sign-in (2FA)",
        "We can't check this for you. Use a long, unique password "
        "and turn on two-step verification (2FA) for your Microsoft, "
        "email, and bank accounts.", GUIDANCE),
)
ITEMS_BY_KEY = {item.key: item for item in ITEMS}


@dataclass
class HardeningResult:
    key: str
    status: str                 # GOOD | NEEDS_ATTENTION | CANT_CHECK
    detail: str = ""            # plain-language explanation

    @property
    def status_text(self):
        return STATUS_TEXT[self.status]


def _result(key, status, detail):
    return HardeningResult(key, status, detail)


def evaluate_item(key, values):
    """Pure evaluation from a semantic values dict (testable).

    Missing/None values mean "Can't check" - never guessed as Good.
    """
    v = values or {}
    if key == "defender_tamper":
        val = v.get("tamper_protection")
        if val is None:
            return _result(key, CANT_CHECK,
                           "Windows did not tell us. Check Windows "
                           "Security > Virus & threat protection settings.")
        # TamperProtection: 5 = on, 4 = off (other values = unknown).
        if val == 5:
            return _result(key, GOOD, "Tamper protection is on.")
        if val == 4:
            return _result(key, NEEDS_ATTENTION,
                           "Tamper protection is off. Turn it on in "
                           "Windows Security.")
        return _result(key, CANT_CHECK,
                       "Windows reported an unusual value, so we "
                       "can't be sure. Check Windows Security.")
    if key == "defender_cloud":
        val = v.get("spynet_reporting")
        if val is None:
            return _result(key, CANT_CHECK,
                           "Windows did not tell us. Check Windows "
                           "Security > Cloud-delivered protection.")
        if val in (1, 2):
            return _result(key, GOOD, "Cloud protection is on.")
        return _result(key, NEEDS_ATTENTION,
                       "Cloud protection is off. Turn it on in "
                       "Windows Security.")
    if key == "firewall":
        profiles = v.get("firewall_profiles") or {}
        if any(profiles.get(name) is None
               for name in ("Domain", "Private", "Public")):
            return _result(key, CANT_CHECK,
                           "We could not read every firewall profile. "
                           "Check Windows Security > Firewall.")
        off = [name for name, on in profiles.items() if not on]
        if off:
            return _result(key, NEEDS_ATTENTION,
                           "Firewall is off for: " + ", ".join(off) +
                           ". Turn it on in Windows Security.")
        return _result(key, GOOD, "Firewall is on for all networks.")
    if key == "uac":
        enabled, prompt = v.get("enable_lua"), v.get("consent_prompt")
        if enabled is None:
            return _result(key, CANT_CHECK,
                           "Windows did not tell us. Check User "
                           "Account Control settings.")
        if not enabled:
            return _result(key, NEEDS_ATTENTION,
                           "Windows will not ask before big changes. "
                           "Turn User Account Control on.")
        if prompt == 0:
            return _result(key, NEEDS_ATTENTION,
                           "Windows asks too rarely (elevate without "
                           "prompting). Raise the UAC slider.")
        return _result(key, GOOD, "Windows asks before big changes.")
    if key == "smartscreen":
        val = v.get("enable_web_content_evaluation")
        if val is None:
            return _result(key, CANT_CHECK,
                           "Not set for your account yet. Ticking the "
                           "safe fix turns SmartScreen checks on.")
        if val:
            return _result(key, GOOD, "SmartScreen app checks are on.")
        return _result(key, NEEDS_ATTENTION,
                       "SmartScreen app checks are off. The safe fix "
                       "turns them on for your account.")
    if key == "auto_updates":
        no_auto, paused = v.get("no_auto_update"), v.get("updates_paused")
        if paused:
            return _result(key, NEEDS_ATTENTION,
                           "Windows updates are paused. Resume them "
                           "in Windows Update.")
        if no_auto:
            return _result(key, NEEDS_ATTENTION,
                           "Automatic updates are turned off by "
                           "policy. Turn them on in Windows Update.")
        if no_auto is None and paused is None:
            return _result(key, CANT_CHECK,
                           "No update policy found either way. Check "
                           "Windows Update shows updates are automatic.")
        return _result(key, GOOD, "Automatic updates are allowed.")
    if key == "bitlocker":
        val = v.get("bitlocker_protection")
        if val is None:
            return _result(key, CANT_CHECK,
                           "We could not read drive encryption (it "
                           "often needs administrator rights). Check "
                           "Settings > Privacy & security > Device "
                           "encryption.")
        if val:
            return _result(key, GOOD, "Drive encryption is on.")
        return _result(key, NEEDS_ATTENTION,
                       "Drive encryption is off. Consider turning on "
                       "BitLocker/device encryption in Settings.")
    if key == "secure_boot_tpm":
        secure_boot, tpm = v.get("secure_boot"), v.get("tpm_ready")
        if secure_boot is None and tpm is None:
            return _result(key, CANT_CHECK,
                           "We could not read Secure Boot or the TPM "
                           "chip on this PC.")
        if secure_boot and tpm:
            return _result(key, GOOD, "Secure Boot is on and the TPM "
                                      "chip is ready.")
        missing = []
        if not secure_boot:
            missing.append("Secure Boot is off or unavailable")
        if not tpm:
            missing.append("TPM chip is not ready")
        return _result(key, NEEDS_ATTENTION,
                       "; ".join(missing) + ". These are changed in "
                       "the PC firmware (BIOS/UEFI), not here.")
    if key == "rdp_off":
        deny = v.get("f_deny_ts_connections")
        if deny is None:
            return _result(key, CANT_CHECK,
                           "Windows did not tell us. Check Settings > "
                           "System > Remote Desktop.")
        if deny:
            return _result(key, GOOD, "Remote Desktop is off.")
        return _result(key, NEEDS_ATTENTION,
                       "Remote Desktop is on, so other people may be "
                       "able to sign in. Turn it off in Settings "
                       "unless you really use it.")
    if key == "smbv1_off":
        val = v.get("smb1")
        if val is None:
            return _result(key, CANT_CHECK,
                           "No explicit SMBv1 setting found, and the "
                           "default depends on the Windows version, "
                           "so we can't be sure.")
        if val:
            return _result(key, NEEDS_ATTENTION,
                           "Old SMBv1 file sharing is on. Turn off "
                           "SMB 1.0/CIFS in Windows Features.")
        return _result(key, GOOD, "Old SMBv1 file sharing is off.")
    if key == "autorun_off":
        val = v.get("no_drive_type_autorun")
        if val is None:
            return _result(key, CANT_CHECK,
                           "Not set for your account yet. Ticking the "
                           "safe fix turns AutoRun off.")
        if val == 0xFF:
            return _result(key, GOOD, "AutoRun is off for all drives.")
        return _result(key, NEEDS_ATTENTION,
                       "Programs can still start by themselves from "
                       "some drives. The safe fix turns AutoRun off.")
    if key == "browser_protections":
        edge, chrome = v.get("edge_smartscreen"), v.get("chrome_safe_browsing")
        known = [x for x in (edge, chrome) if x is not None]
        if not known:
            return _result(key, CANT_CHECK,
                           "We could not read Edge or Chrome safety "
                           "settings. Check them in the browser.")
        if any(x is False for x in known):
            return _result(key, NEEDS_ATTENTION,
                           "A browser safety check is off. Turn on "
                           "Edge SmartScreen / Chrome Safe Browsing "
                           "in the browser settings.")
        return _result(key, GOOD, "Browser safety checks we could "
                                  "read are on.")
    if key == "password_2fa":
        return _result(key, CANT_CHECK,
                       "We can't check this for you. Use a long, "
                       "unique password and two-step verification "
                       "(2FA) on important accounts.")
    raise KeyError(key)


# ---------------- reading real values (Windows, best effort) ----------------

def _default_reader(hive, path, name):
    """Registry value or None. None on non-Windows / missing / error."""
    if sys.platform != "win32":
        return None
    try:
        import winreg
        root = {"HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive]
        with winreg.OpenKey(root, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except Exception:
        return None


def _default_writer(hive, path, name, value):
    """Set a per-user registry value; value None deletes it.

    Only ever called for SAFE items (HKCU). Raises on failure.
    """
    if sys.platform != "win32":
        raise OSError("Safety fixes can only be applied on Windows.")
    import winreg
    root = {"HKCU": winreg.HKEY_CURRENT_USER,
            "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive]
    with winreg.CreateKey(root, path) as key:
        if value is None:
            try:
                winreg.DeleteValue(key, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def _chrome_safe_browsing(home=None):
    """Chrome Safe Browsing from its Preferences file, or None."""
    try:
        prefs = (Path(home or Path.home()) / "AppData/Local/Google/Chrome"
                 / "User Data/Default/Preferences")
        data = json.loads(prefs.read_text(encoding="utf-8"))
        return bool(data["safebrowsing"]["enabled"])
    except Exception:
        return None


def parse_bitlocker_status(text):
    """manage-bde -status output -> True/False/None (never guessed)."""
    low = (text or "").lower()
    if "protection status:" in low:
        if "protection on" in low:
            return True
        if "protection off" in low:
            return False
    if "conversion status:" in low and "fully encrypted" in low:
        return True
    return None


def _bitlocker_via_runner(runner):
    try:
        proc = runner(["manage-bde", "-status", "C:"],
                      capture_output=True, text=True, timeout=30)
        return parse_bitlocker_status(
            (getattr(proc, "stdout", "") or "") +
            (getattr(proc, "stderr", "") or ""))
    except Exception:
        return None


def collect_values(reader=None, runner=None, platform=None, home=None):
    """Semantic values dict for evaluate_item(), best effort."""
    reader = reader or _default_reader
    platform = platform or sys.platform
    if platform != "win32" and reader is _default_reader:
        return {}
    r = reader
    fw_base = (r"SYSTEM\CurrentControlSet\Services\SharedAccess"
               r"\Parameters\FirewallPolicy")
    profiles = {}
    for label, sub in (("Domain", "DomainProfile"),
                       ("Private", "StandardProfile"),
                       ("Public", "PublicProfile")):
        val = r("HKLM", fw_base + "\\" + sub, "EnableFirewall")
        profiles[label] = None if val is None else bool(val)
    edge = r("HKCU", r"Software\Policies\Microsoft\Edge",
             "SmartScreenEnabled")
    if edge is None:
        edge = r("HKLM", r"Software\Policies\Microsoft\Edge",
                 "SmartScreenEnabled")
    values = {
        "tamper_protection": r(
            "HKLM", r"SOFTWARE\Microsoft\Windows Defender\Features",
            "TamperProtection"),
        "spynet_reporting": r(
            "HKLM", r"SOFTWARE\Microsoft\Windows Defender\Spynet",
            "SpynetReporting"),
        "firewall_profiles": profiles,
        "enable_lua": r(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA"),
        "consent_prompt": r(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "ConsentPromptBehaviorAdmin"),
        "enable_web_content_evaluation": r(
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\AppHost",
            "EnableWebContentEvaluation"),
        "no_auto_update": r(
            "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate"),
        "updates_paused": None,
        "secure_boot": (lambda val: None if val is None else bool(val))(
            r("HKLM", r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
              "UEFISecureBootEnabled")),
        "tpm_ready": None,  # needs admin/WMI; reported as can't check
        "f_deny_ts_connections": r(
            "HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections"),
        "smb1": r(
            "HKLM",
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "SMB1"),
        "no_drive_type_autorun": r(
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoDriveTypeAutoRun"),
        "edge_smartscreen": None if edge is None else bool(edge),
        "chrome_safe_browsing": _chrome_safe_browsing(home),
    }
    if platform == "win32":
        values["bitlocker_protection"] = _bitlocker_via_runner(
            runner or subprocess.run)
    return values


def check_all(reader=None, runner=None, platform=None, home=None):
    """[HardeningResult] for every item, in ITEMS order."""
    values = collect_values(reader=reader, runner=runner,
                            platform=platform, home=home)
    return [evaluate_item(item.key, values) for item in ITEMS]


# ---------------- applying safe fixes (gated, reversible) ----------------

@dataclass
class ApplyOutcome:
    applied: list = field(default_factory=list)   # keys applied
    previous: dict = field(default_factory=dict)  # key -> old value/None
    refused: str = ""                             # why nothing was done
    errors: dict = field(default_factory=dict)    # key -> error text


def apply_selected(keys, confirmed, restore_point, reader=None,
                   writer=None):
    """Apply ticked SAFE fixes only, with confirmation + restore point.

    `restore_point` is a callable returning (ok, message) or bool; it
    is called BEFORE any change and a failure aborts everything.
    Report-only/guidance/unknown keys are never applied.
    """
    keys = [k for k in keys if k in ITEMS_BY_KEY
            and ITEMS_BY_KEY[k].kind == SAFE]
    outcome = ApplyOutcome()
    if not keys:
        outcome.refused = "No safe fixes were ticked."
        return outcome
    if not confirmed:
        outcome.refused = "Not confirmed, so nothing was changed."
        return outcome
    ok = restore_point()
    if isinstance(ok, tuple):
        ok = ok[0]
    if not ok:
        outcome.refused = ("Safety restore point was not created, "
                           "so nothing was changed.")
        return outcome
    reader = reader or _default_reader
    writer = writer or _default_writer
    for key in keys:
        hive, path, name, value = ITEMS_BY_KEY[key].registry
        try:
            outcome.previous[key] = reader(hive, path, name)
            writer(hive, path, name, value)
            outcome.applied.append(key)
        except Exception as exc:  # report, keep going with the rest
            outcome.errors[key] = str(exc)
    return outcome


def undo_selected(previous, confirmed, restore_point, writer=None):
    """Undo fixes applied earlier, restoring their previous values.

    Same gates as applying: confirmation + restore point first.
    """
    outcome = ApplyOutcome()
    if not previous:
        outcome.refused = "Nothing to undo."
        return outcome
    if not confirmed:
        outcome.refused = "Not confirmed, so nothing was changed."
        return outcome
    ok = restore_point()
    if isinstance(ok, tuple):
        ok = ok[0]
    if not ok:
        outcome.refused = ("Safety restore point was not created, "
                           "so nothing was changed.")
        return outcome
    writer = writer or _default_writer
    for key, old_value in previous.items():
        item = ITEMS_BY_KEY.get(key)
        if item is None or item.kind != SAFE:
            continue
        hive, path, name, _value = item.registry
        try:
            writer(hive, path, name, old_value)  # None deletes the value
            outcome.applied.append(key)
        except Exception as exc:
            outcome.errors[key] = str(exc)
    return outcome
