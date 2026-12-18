"""Tickbox options to turn off Copilot, Edge, and OneDrive (plain language).

Placement (by design):
- Copilot and OneDrive live in **Clean**: they are unwanted
  pre-installed Microsoft apps/startup items, like bloatware.
- Edge lives in **Protect**, not Clean: nothing is deleted or freed;
  blocking a browser changes what happens when you click links, so it
  belongs with the safety settings, with its warnings up front.

Safety rules (enforced here, not just in the GUI):
- Per-user only (HKCU). This module never writes HKLM, never needs
  administrator rights, and never deletes program files. In
  particular it never deletes Microsoft Edge or WebView2 binaries:
  WebView2 (msedgewebview2.exe) is a different program that other
  apps depend on, and it is left completely alone.
- Machine-wide/admin policies are report-only: e.g. OneDrive's
  DisableFileSyncNGSC policy and full Edge removal need an
  administrator, so we only report them and explain, never apply.
- Applying or undoing requires BOTH explicit user confirmation AND
  a successful safety restore point first; either gate failing means
  nothing is changed.
- Every previous registry value (and its type) is captured before
  writing, a failed write rolls back that item, and the captured
  values can be saved so Undo still works after restarting the app.
- OneDrive: user files are never deleted or moved. Before applying,
  the GUI shows a sync/placeholder report (cloud-only files, known
  folders pointing into OneDrive) and warns to let sync finish and
  keep a backup first.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

OFF = "off"
ON = "on"
PARTLY = "partly"
CANT_CHECK = "cant_check"

DWORD = "REG_DWORD"
SZ = "REG_SZ"

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
EDGE_POLICY_KEY = r"Software\Policies\Microsoft\Edge"
EXPLORER_POLICY_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer")
DISALLOW_RUN_KEY = EXPLORER_POLICY_KEY + r"\DisallowRun"
COPILOT_POLICY_KEY = r"Software\Policies\Microsoft\Windows\WindowsCopilot"
ONEDRIVE_POLICY_KEY = r"Software\Policies\Microsoft\Windows\OneDrive"
ONEDRIVE_CLSID_KEY = (
    r"Software\Classes\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}")
USER_SHELL_FOLDERS_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
DEFAULT_BROWSER_KEY = (
    r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations"
    r"\http\UserChoice")

# Cloud-only placeholder attributes (Files On-Demand): reading such a
# file downloads it, so we only ever stat() them, never open them.
CLOUD_ONLY_ATTRS = 0x00400000 | 0x00040000  # RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN
ONEDRIVE_WALK_CAP = 200_000


@dataclass(frozen=True)
class Change:
    """One registry write. value None deletes the value (undoable)."""
    path: str
    name: str
    value: object = None
    reg_type: str | None = None
    hive: str = "HKCU"  # this module only ever writes HKCU


@dataclass(frozen=True)
class MsAppItem:
    key: str
    section: str        # "Clean" | "Protect"
    label: str          # plain language tickbox label
    help: str           # one plain explanation shown under the tickbox
    warning: str        # extra plain warning shown in the confirmation
    changes: tuple = ()  # static Change tuple; dynamic ones resolved


ITEMS = (
    MsAppItem(
        "copilot_off", "Clean",
        "Turn off Microsoft Copilot",
        "Turns off Windows Copilot for your account, hides its "
        "taskbar button, and hides the Edge sidebar where Copilot "
        "lives in Edge. It does not uninstall the separate Copilot "
        "app or Copilot in Microsoft 365. Sign out and back in (or "
        "restart) for it to take full effect. You can undo this.",
        "Copilot will be turned off for your account only. The "
        "separate Copilot app and Copilot in Microsoft 365/Office "
        "are not removed. Sign out and back in afterwards.",
        (
            Change(COPILOT_POLICY_KEY, "TurnOffWindowsCopilot", 1, DWORD),
            Change(r"Software\Microsoft\Windows\CurrentVersion\Explorer"
                   r"\Advanced", "ShowCopilotButton", 0, DWORD),
            Change(EDGE_POLICY_KEY, "HubsSidebarEnabled", 0, DWORD),
        )),
    MsAppItem(
        "onedrive_off", "Clean",
        "Turn off OneDrive (stop it starting and syncing)",
        "Stops OneDrive starting when you sign in and hides it in "
        "File Explorer, for your account only. Your files are never "
        "deleted or moved, and OneDrive stays installed. The "
        "machine-wide OneDrive block needs an administrator, so "
        "that part is report-only. You can undo this.",
        "IMPORTANT: let OneDrive finish syncing first (check its "
        "tray icon says everything is up to date) and keep a backup "
        "of anything important. Files that are cloud-only will not "
        "open on this PC while OneDrive is off, and Desktop/"
        "Documents may live inside OneDrive. Nothing is deleted.",
        (
            # Deleting the per-user startup entry; the old command is
            # captured first so Undo can put it back exactly.
            Change(RUN_KEY, "OneDrive", None, None),
            Change(ONEDRIVE_CLSID_KEY, "System.IsPinnedToNameSpaceTree",
                   0, DWORD),
        )),
    MsAppItem(
        "edge_off", "Protect",
        "Block Microsoft Edge from opening (keep it installed)",
        "This is in Protect, not Clean, because nothing is deleted "
        "or freed: it stops Edge opening the usual ways for your "
        "account (Start, taskbar, shortcuts, links) and stops it "
        "running at sign-in/in the background. Edge stays installed "
        "and WebView2 - a different program other apps need - is "
        "not touched. Removing Edge completely needs an "
        "administrator and can break Windows features, so that is "
        "report-only here. You can undo this.",
        "Make another browser your default first (Settings > Apps > "
        "Default apps), or links and PDFs that point to Edge will "
        "fail to open. Some Windows features (widgets, search, help "
        "links) may try Edge and fail. Edge and WebView2 files are "
        "NOT deleted, and other apps that use WebView2 keep working.",
        (
            Change(EXPLORER_POLICY_KEY, "DisallowRun", 1, DWORD),
            # + a DisallowRun list entry "msedge.exe" (dynamic slot,
            # see resolve_changes) so existing blocked apps survive.
            Change(EDGE_POLICY_KEY, "StartupBoostEnabled", 0, DWORD),
            Change(EDGE_POLICY_KEY, "BackgroundModeEnabled", 0, DWORD),
            # + deleting MicrosoftEdgeAutoLaunch* startup entries
            # (dynamic names, see resolve_changes).
        )),
)
ITEMS_BY_KEY = {item.key: item for item in ITEMS}
CLEAN_KEYS = [i.key for i in ITEMS if i.section == "Clean"]
PROTECT_KEYS = [i.key for i in ITEMS if i.section == "Protect"]

_STATUS_TEXT = {
    ("copilot_off", OFF): "Copilot is turned off",
    ("copilot_off", ON): "Copilot is still on",
    ("copilot_off", PARTLY): "Copilot is partly off",
    ("onedrive_off", OFF): "OneDrive auto-start is off",
    ("onedrive_off", ON): "OneDrive still starts and syncs",
    ("onedrive_off", PARTLY): "OneDrive is partly off",
    ("edge_off", OFF): "Edge is blocked for your account",
    ("edge_off", ON): "Edge can still open",
    ("edge_off", PARTLY): "Edge is partly blocked",
}


@dataclass
class MsAppResult:
    key: str
    status: str                 # OFF | ON | PARTLY | CANT_CHECK
    detail: str = ""            # plain-language explanation/report

    @property
    def status_text(self):
        if self.status == CANT_CHECK:
            return "Can't check"
        return _STATUS_TEXT[(self.key, self.status)]

    @property
    def tickable(self):
        """Tick to turn it off; already-off / unknown cannot be ticked."""
        return self.status in (ON, PARTLY)


# ---------------- reading real values (Windows, best effort) ----------------
# reader(hive, path, name) -> (value, reg_type) or None (missing).
# lister(hive, path) -> {name: (value, reg_type)}.
# writer(hive, path, name, value, reg_type); value None deletes.

def _default_reader(hive, path, name):
    if sys.platform != "win32":
        return None
    try:
        import winreg
        root = {"HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive]
        with winreg.OpenKey(root, path) as key:
            value, reg_type = winreg.QueryValueEx(key, name)
        type_name = {winreg.REG_DWORD: DWORD, winreg.REG_SZ: SZ,
                     winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ"}.get(
                         reg_type, str(reg_type))
        return value, type_name
    except Exception:
        return None


def _default_lister(hive, path):
    if sys.platform != "win32":
        return {}
    try:
        import winreg
        root = {"HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE}[hive]
        out = {}
        with winreg.OpenKey(root, path) as key:
            for idx in range(winreg.QueryInfoKey(key)[1]):
                name, value, reg_type = winreg.EnumValue(key, idx)
                type_name = {winreg.REG_DWORD: DWORD, winreg.REG_SZ: SZ,
                             winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ"}.get(
                                 reg_type, str(reg_type))
                out[name] = (value, type_name)
        return out
    except Exception:
        return {}


def _default_writer(hive, path, name, value, reg_type):
    """Write one HKCU value; value None deletes it. Raises on failure.

    HKLM is refused outright: admin/machine settings are report-only.
    """
    if hive != "HKCU":
        raise PermissionError(
            "Administrator settings are report-only in this app.")
    if sys.platform != "win32":
        raise OSError("These options can only be applied on Windows.")
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as key:
        if value is None:
            try:
                winreg.DeleteValue(key, name)
            except FileNotFoundError:
                pass
        else:
            winreg_type = {DWORD: winreg.REG_DWORD, SZ: winreg.REG_SZ,
                           "REG_EXPAND_SZ": winreg.REG_EXPAND_SZ}[reg_type]
            winreg.SetValueEx(key, name, 0, winreg_type, value)


def _value(reader, hive, path, name):
    got = reader(hive, path, name)
    return None if got is None else got[0]


# ---------------- OneDrive sync / placeholder report (read-only) ----------------

def onedrive_roots(environ=None, home=None):
    """Existing OneDrive folders for this account, de-duplicated."""
    environ = os.environ if environ is None else environ
    roots, seen = [], set()
    for var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        raw = environ.get(var)
        if raw and Path(raw).is_dir():
            key = str(Path(raw)).lower()
            if key not in seen:
                seen.add(key)
                roots.append(Path(raw))
    if not roots:
        fallback = Path(home or Path.home()) / "OneDrive"
        if fallback.is_dir():
            roots.append(fallback)
    return roots


def _default_attrs(path):
    try:
        return getattr(os.lstat(path), "st_file_attributes", 0) or 0
    except OSError:
        return None


def onedrive_report(roots, shell_folders=None, cap=ONEDRIVE_WALK_CAP,
                    attrs_fn=None, environ=None):
    """Count files / cloud-only placeholders. Never reads file contents.

    Returns a dict with a plain-language "text" report. Placeholder
    files are only stat()ed - opening one would download it.
    """
    attrs_fn = attrs_fn or _default_attrs
    environ = os.environ if environ is None else environ
    report = {"roots": [str(r) for r in roots], "files": 0,
              "cloud_only": 0, "errors": 0, "truncated": False,
              "known_folders_in_onedrive": []}
    if not roots:
        report["text"] = ("No OneDrive folder was found for your "
                          "account, so there is nothing to sync-check.")
        return report
    seen_entries = 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                seen_entries += 1
                if seen_entries > cap:
                    report["truncated"] = True
                    break
                attrs = attrs_fn(os.path.join(dirpath, name))
                if attrs is None:
                    report["errors"] += 1
                    continue
                report["files"] += 1
                if attrs & CLOUD_ONLY_ATTRS:
                    report["cloud_only"] += 1
            if report["truncated"]:
                break
        if report["truncated"]:
            break
    # Desktop/Documents/Pictures redirected into OneDrive (known
    # folder move) is the big surprise when OneDrive is turned off.
    for label, raw in (shell_folders or {}).items():
        if not raw:
            continue
        expanded = os.path.expandvars(str(raw)) if environ is os.environ \
            else str(raw).replace(
                "%USERPROFILE%", environ.get("USERPROFILE", ""))
        for root in roots:
            if expanded.lower().startswith(str(root).lower()):
                report["known_folders_in_onedrive"].append(label)
                break
    lines = [
        "OneDrive folder: " + "; ".join(report["roots"]) + ".",
        f"Files found: {report['files']:,}"
        + (" (stopped counting - very large folder)"
           if report["truncated"] else "")
        + f"; cloud-only files (not downloaded to this PC): "
          f"{report['cloud_only']:,}.",
    ]
    if report["cloud_only"]:
        lines.append(
            "Cloud-only files will NOT open on this PC while OneDrive "
            "is off. Download anything you need first (right-click > "
            "Always keep on this device) or keep a backup.")
    if report["known_folders_in_onedrive"]:
        lines.append(
            "These folders live inside OneDrive: "
            + ", ".join(report["known_folders_in_onedrive"])
            + ". Their files stay where they are, but they will stop "
              "syncing/backing up.")
    if report["errors"]:
        lines.append(f"{report['errors']:,} file(s) could not be "
                     "checked; treat the counts as a minimum.")
    lines.append("We never delete or move your files.")
    report["text"] = " ".join(lines)
    return report


def _onedrive_running(runner=None, platform=None):
    """True/False if OneDrive.exe is running, None if can't tell."""
    if (platform or sys.platform) != "win32" and runner is None:
        return None
    run = runner or (lambda cmd: subprocess.run(
        cmd, capture_output=True, text=True, timeout=30))
    try:
        proc = run(["tasklist", "/FI", "IMAGENAME eq OneDrive.exe",
                    "/NH"])
        return "onedrive.exe" in (getattr(proc, "stdout", "") or "").lower()
    except Exception:
        return None


# ---------------- status (pure evaluation from semantic values) ----------------

def evaluate_item(key, values):
    v = values or {}
    if key == "copilot_off":
        turn_off = v.get("turn_off")
        button = v.get("show_button")
        sidebar = v.get("edge_sidebar")
        notes = []
        if v.get("managed_turn_off") is not None or \
                v.get("managed_sidebar") is not None:
            notes.append("An administrator policy also sets Copilot "
                         "on this PC; that can override your account "
                         "setting.")
        if turn_off == 1 and button == 0 and sidebar == 0:
            status, detail = OFF, (
                "Windows Copilot is off for your account, its taskbar "
                "button is hidden, and the Edge sidebar is hidden. "
                "The separate Copilot app / Microsoft 365 Copilot "
                "are not removed.")
        elif turn_off == 1 or button == 0 or sidebar == 0:
            status, detail = PARTLY, (
                "Some Copilot switches are off but not all. Ticking "
                "this finishes the job for your account.")
        else:
            status, detail = ON, (
                "Copilot is still available for your account. "
                "Ticking this turns it off (sign out and back in "
                "afterwards).")
        return MsAppResult(key, status, " ".join([detail] + notes))
    if key == "onedrive_off":
        notes = []
        if v.get("running") is True:
            notes.append("OneDrive is running now. We can't tell if "
                         "sync has finished - check its tray icon "
                         "says everything is up to date, and keep a "
                         "backup, before turning it off.")
        elif v.get("running") is False:
            notes.append("OneDrive does not appear to be running.")
        if v.get("report_text"):
            notes.append(v["report_text"])
        if v.get("admin_block") == 1:
            status, detail = OFF, (
                "An administrator policy already blocks OneDrive "
                "file storage on this PC (report-only; only an "
                "administrator can change that).")
        elif v.get("run_value") is None and v.get("nav_pinned") == 0:
            status, detail = OFF, (
                "OneDrive does not start when you sign in and is "
                "hidden in File Explorer. It is still installed and "
                "your files are untouched; opening OneDrive "
                "manually would start syncing again.")
        elif v.get("run_value") is None or v.get("nav_pinned") == 0:
            status, detail = PARTLY, (
                "OneDrive is partly off for your account. Ticking "
                "this stops it starting at sign-in and hides it in "
                "File Explorer. Your files are never deleted.")
        else:
            status, detail = ON, (
                "OneDrive starts when you sign in and syncs your "
                "files. Ticking this stops that for your account; "
                "your files are never deleted.")
        return MsAppResult(key, status, " ".join([detail] + notes))
    if key == "edge_off":
        blocked = (v.get("disallow_run") == 1
                   and any(str(x).lower() == "msedge.exe"
                           for x in v.get("disallow_list") or []))
        quiet = (v.get("startup_boost") == 0
                 and v.get("background_mode") == 0
                 and not v.get("autolaunch"))
        notes = []
        prog = v.get("default_prog_id")
        if prog and "msedge" in str(prog).lower():
            notes.append("Edge is still your default browser. Change "
                         "it in Settings > Apps > Default apps first, "
                         "or links will fail to open.")
        elif prog:
            notes.append(f"Default browser setting: {prog} (not Edge).")
        if v.get("managed"):
            notes.append("An administrator policy also sets Edge "
                         "startup/background behaviour on this PC; "
                         "that can override your account setting.")
        notes.append("Edge and WebView2 files are never deleted; "
                     "apps that use WebView2 keep working.")
        if blocked and quiet:
            status, detail = OFF, (
                "Edge is blocked from opening the usual ways for "
                "your account and does not run at sign-in or in the "
                "background. It is still installed.")
        elif blocked or quiet or v.get("disallow_run") == 1:
            status, detail = PARTLY, (
                "Edge is partly blocked/quieted for your account. "
                "Ticking this finishes the job.")
        else:
            status, detail = ON, (
                "Edge can still open and may run at sign-in/in the "
                "background. Ticking this blocks it for your "
                "account without deleting it.")
        return MsAppResult(key, status, " ".join([detail] + notes))
    raise KeyError(key)


def collect_values(reader=None, lister=None, platform=None, environ=None,
                   home=None, runner=None):
    """Semantic values dict for evaluate_item(), best effort."""
    reader = reader or _default_reader
    lister = lister or _default_lister
    platform = platform or sys.platform
    if platform != "win32" and reader is _default_reader:
        return None  # can't check anything on this OS
    r = reader
    disallow = lister("HKCU", DISALLOW_RUN_KEY)
    run_values = lister("HKCU", RUN_KEY)
    shell = {}
    for label, name in (("Desktop", "Desktop"), ("Documents", "Personal"),
                        ("Pictures", "My Pictures")):
        shell[label] = _value(r, "HKCU", USER_SHELL_FOLDERS_KEY, name)
    roots = onedrive_roots(environ=environ, home=home)
    report = onedrive_report(roots, shell_folders=shell, environ=environ)
    return {
        "copilot_off": {
            "turn_off": _value(r, "HKCU", COPILOT_POLICY_KEY,
                               "TurnOffWindowsCopilot"),
            "show_button": _value(
                r, "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer"
                r"\Advanced", "ShowCopilotButton"),
            "edge_sidebar": _value(r, "HKCU", EDGE_POLICY_KEY,
                                   "HubsSidebarEnabled"),
            "managed_turn_off": _value(r, "HKLM", COPILOT_POLICY_KEY,
                                       "TurnOffWindowsCopilot"),
            "managed_sidebar": _value(r, "HKLM", EDGE_POLICY_KEY,
                                      "HubsSidebarEnabled"),
        },
        "onedrive_off": {
            "run_value": _value(r, "HKCU", RUN_KEY, "OneDrive"),
            "nav_pinned": _value(r, "HKCU", ONEDRIVE_CLSID_KEY,
                                 "System.IsPinnedToNameSpaceTree"),
            "admin_block": _value(r, "HKLM", ONEDRIVE_POLICY_KEY,
                                  "DisableFileSyncNGSC"),
            "running": _onedrive_running(runner=runner, platform=platform),
            "report_text": report["text"],
            "report": report,
        },
        "edge_off": {
            "disallow_run": _value(r, "HKCU", EXPLORER_POLICY_KEY,
                                   "DisallowRun"),
            "disallow_list": [val for val, _t in disallow.values()],
            "startup_boost": _value(r, "HKCU", EDGE_POLICY_KEY,
                                    "StartupBoostEnabled"),
            "background_mode": _value(r, "HKCU", EDGE_POLICY_KEY,
                                      "BackgroundModeEnabled"),
            "autolaunch": [name for name in run_values
                           if name.lower().startswith(
                               "microsoftedgeautolaunch")],
            "default_prog_id": _value(r, "HKCU", DEFAULT_BROWSER_KEY,
                                      "ProgId"),
            "managed": any(
                _value(r, "HKLM", EDGE_POLICY_KEY, name) is not None
                for name in ("StartupBoostEnabled",
                             "BackgroundModeEnabled")),
        },
    }


def check_all(reader=None, lister=None, platform=None, environ=None,
              home=None, runner=None):
    """[MsAppResult] for every item, in ITEMS order."""
    values = collect_values(reader=reader, lister=lister,
                            platform=platform, environ=environ,
                            home=home, runner=runner)
    if values is None:
        return [MsAppResult(item.key, CANT_CHECK,
                            "This can only be checked on Windows.")
                for item in ITEMS]
    return [evaluate_item(item.key, values[item.key]) for item in ITEMS]


# ---------------- applying (gated, reversible, rollback) ----------------

def resolve_changes(key, lister=None):
    """Static changes plus dynamic ones (Edge block list / startup).

    The DisallowRun list is shared with any apps the user already
    blocks, so Edge gets the first free numbered slot and existing
    entries are never overwritten. Edge auto-launch startup entries
    have generated names, so they are found by prefix.
    """
    item = ITEMS_BY_KEY[key]
    changes = list(item.changes)
    if key == "edge_off":
        lister = lister or _default_lister
        existing = lister("HKCU", DISALLOW_RUN_KEY)
        if not any(str(val).lower() == "msedge.exe"
                   for val, _t in existing.values()):
            slot = 1
            while str(slot) in existing:
                slot += 1
            changes.append(Change(DISALLOW_RUN_KEY, str(slot),
                                  "msedge.exe", SZ))
        for name in sorted(lister("HKCU", RUN_KEY)):
            if name.lower().startswith("microsoftedgeautolaunch"):
                changes.append(Change(RUN_KEY, name, None, None))
    return changes


@dataclass
class ApplyOutcome:
    applied: list = field(default_factory=list)    # item keys applied
    previous: list = field(default_factory=list)   # captured old values
    refused: str = ""                              # why nothing was done
    errors: dict = field(default_factory=dict)     # key -> error text


def _gate(confirmed, restore_point):
    """None if both gates pass, else the plain refusal reason."""
    if not confirmed:
        return "Not confirmed, so nothing was changed."
    ok = restore_point()
    if isinstance(ok, tuple):
        ok = ok[0]
    if not ok:
        return ("Safety restore point was not created, so nothing "
                "was changed.")
    return None


def apply_selected(keys, confirmed, restore_point, reader=None,
                   writer=None, lister=None):
    """Apply ticked options only, with confirmation + restore point.

    `restore_point` is a callable returning (ok, message) or bool; it
    is called BEFORE any change and a failure aborts everything.
    """
    keys = [k for k in dict.fromkeys(keys) if k in ITEMS_BY_KEY]
    outcome = ApplyOutcome()
    if not keys:
        outcome.refused = "Nothing was ticked."
        return outcome
    refused = _gate(confirmed, restore_point)
    if refused:
        outcome.refused = refused
        return outcome
    reader = reader or _default_reader
    writer = writer or _default_writer
    captured = {}  # (path, name) -> previous entry, first capture wins
    for key in keys:
        changes = resolve_changes(key, lister=lister)
        if any(c.hive != "HKCU" for c in changes):  # defence in depth
            outcome.errors[key] = ("Administrator settings are "
                                   "report-only in this app.")
            continue
        written = []
        try:
            for change in changes:
                ident = (change.path, change.name)
                if ident not in captured:
                    old = reader("HKCU", change.path, change.name)
                    captured[ident] = {
                        "key": key, "hive": "HKCU", "path": change.path,
                        "name": change.name,
                        "value": None if old is None else old[0],
                        "reg_type": None if old is None else old[1],
                    }
                writer("HKCU", change.path, change.name,
                       change.value, change.reg_type)
                written.append(change)
            outcome.applied.append(key)
        except Exception as exc:
            # Roll this item back to exactly how it was; keep going
            # with other ticked items and report plainly.
            for change in reversed(written):
                old = captured[(change.path, change.name)]
                try:
                    writer("HKCU", change.path, change.name,
                           old["value"], old["reg_type"])
                except Exception:
                    pass
            outcome.errors[key] = (
                f"Could not finish ({exc}); this item was put back "
                "how it was.")
    applied = set(outcome.applied)
    outcome.previous = [entry for entry in captured.values()
                        if entry["key"] in applied]
    return outcome


# Undo entries are persisted so Undo survives an app restart, but the
# file is user-writable, so only entries this module itself could
# have written are ever honoured (allowlist, HKCU only).
_ALLOWED_UNDO = {
    (COPILOT_POLICY_KEY, "TurnOffWindowsCopilot"),
    (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
     "ShowCopilotButton"),
    (EDGE_POLICY_KEY, "HubsSidebarEnabled"),
    (EDGE_POLICY_KEY, "StartupBoostEnabled"),
    (EDGE_POLICY_KEY, "BackgroundModeEnabled"),
    (RUN_KEY, "OneDrive"),
    (ONEDRIVE_CLSID_KEY, "System.IsPinnedToNameSpaceTree"),
    (EXPLORER_POLICY_KEY, "DisallowRun"),
}


def _undo_entry_allowed(entry):
    if not isinstance(entry, dict) or entry.get("hive") != "HKCU":
        return False
    path, name = entry.get("path"), entry.get("name")
    if entry.get("key") not in ITEMS_BY_KEY:
        return False
    if entry.get("reg_type") not in (None, DWORD, SZ, "REG_EXPAND_SZ"):
        return False
    if (path, name) in _ALLOWED_UNDO:
        return True
    if path == DISALLOW_RUN_KEY and str(name).isdigit():
        return entry.get("value") is None or \
            str(entry.get("value")).lower() == "msedge.exe"
    if path == RUN_KEY and str(name).lower().startswith(
            "microsoftedgeautolaunch"):
        return True
    return False


def undo_selected(previous, confirmed, restore_point, writer=None):
    """Undo applied options, restoring captured previous values.

    Same gates as applying: confirmation + restore point first.
    Entries outside the allowlist are ignored, never written.
    """
    outcome = ApplyOutcome()
    entries = [e for e in (previous or []) if _undo_entry_allowed(e)]
    if not entries:
        outcome.refused = "Nothing to undo."
        return outcome
    refused = _gate(confirmed, restore_point)
    if refused:
        outcome.refused = refused
        return outcome
    writer = writer or _default_writer
    for entry in reversed(entries):
        try:
            writer("HKCU", entry["path"], entry["name"],
                   entry["value"], entry["reg_type"])
            if entry["key"] not in outcome.applied:
                outcome.applied.append(entry["key"])
        except Exception as exc:
            outcome.errors[entry["key"]] = str(exc)
    return outcome


def undo_file_path(environ=None, home=None):
    environ = os.environ if environ is None else environ
    if environ.get("LOCALAPPDATA"):
        base = Path(environ["LOCALAPPDATA"])
    elif sys.platform == "win32":
        base = Path(home or Path.home()) / "AppData" / "Local"
    else:
        base = Path(home or Path.home()) / ".local" / "share"
    folder = base / "Magic-Eraser"
    legacy = base / "PC-Junk-Cleaner-Antivirus"  # pre-rename folder
    if not folder.exists() and legacy.exists():
        folder = legacy
    return folder / "microsoft-apps-undo.json"


def save_previous(previous, path=None):
    """Persist captured previous values for Undo after a restart."""
    path = Path(path) if path else undo_file_path()
    entries = [e for e in (previous or []) if _undo_entry_allowed(e)]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries, indent=1), encoding="utf-8")
    tmp.replace(path)
    return path


def load_previous(path=None):
    """Persisted undo entries (allowlisted only), [] if none/bad."""
    path = Path(path) if path else undo_file_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    return [e for e in data if _undo_entry_allowed(e)]


def confirmation_text(keys, details=None):
    """Plain confirmation listing ticked options, warnings, gates."""
    details = details or {}
    lines = ["Turn these off?", ""]
    for key in keys:
        item = ITEMS_BY_KEY[key]
        lines.append("\u2022 " + item.label)
        lines.append("  " + item.warning)
        if details.get(key):
            lines.append("  " + details[key])
        lines.append("")
    lines.append(
        "A safety restore point will be made first. If that fails, "
        "nothing will be changed. Only your account is affected, no "
        "program files or personal files are deleted, and you can "
        "undo this afterwards.")
    return "\n".join(lines)
