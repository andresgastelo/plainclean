# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: single-file all-in-one PlainClean.

Build (on Windows):
    pip install pyinstaller
    pyinstaller plainclean.spec
    -> dist/PlainClean.exe   (one file, no installer)

The exe embeds an unmodified official ClamAV for Windows tree from
vendor/clamav (binaries, DLLs, certs, GPL license texts) at
vendor/clamav inside the bundle, so at runtime it is found at
sys._MEIPASS\\vendor\\clamav, extracted on first run to
%LOCALAPPDATA%\\PlainClean\\vendor\\clamav, and used
before any system ClamAV (see antivirus.ensure_bundled_clamav /
find_clamav_tools). FreshClam then auto-downloads the virus database
on first open - signature databases (*.cvd/*.cld) are deliberately
NOT bundled, they would be stale on arrival.

Populating vendor/clamav (build machine only; binaries are gitignored
and never committed - see vendor/README.md):
    1. Download the official portable zip for your arch, e.g.
       clamav-<version>.win.x64.zip, from https://www.clamav.net/downloads
       (official site only, no mirrors).
    2. Verify it: Authenticode signature Valid with a Cisco signer,
       and/or the published .sig PGP signature / SHA256.
    3. Unzip its contents into vendor/clamav/ so that
       vendor/clamav/freshclam.exe and vendor/clamav/clamscan.exe
       exist, keeping ALL DLLs and license files (COPYING etc.).
       Do not modify or rebrand anything (GPLv2, Cisco Talos).

This spec fails the build loudly if vendor/clamav is missing or
incomplete, rather than silently shipping an exe with no antivirus
engine. Set ALLOW_NO_CLAMAV=1 only for a deliberate cleaner-only /
CI smoke build; such a build must not be released as the antivirus
edition. UPX is disabled: compressing ClamAV DLLs risks breakage and
antivirus false positives, and the signed exe must stay intact
(see SIGNING.md).
"""
import os
import sys
from pathlib import Path

ROOT = Path(SPECPATH)
VENDOR = ROOT / "vendor" / "clamav"

REQUIRED = ("freshclam.exe", "clamscan.exe")
LICENSE_NAMES = ("COPYING", "COPYING.txt", "LICENSE", "LICENSE.txt",
                 "COPYING.md", "LICENSE.md")

datas = []
missing = [name for name in REQUIRED if not (VENDOR / name).is_file()]
has_license = any((VENDOR / name).is_file() for name in LICENSE_NAMES) or \
    any(p.name.upper().startswith(("COPYING", "LICENSE"))
        for p in VENDOR.rglob("*") if p.is_file()) if VENDOR.is_dir() else False

if missing or not has_license:
    if os.environ.get("ALLOW_NO_CLAMAV") == "1":
        print("WARNING: building WITHOUT bundled ClamAV "
              f"(missing={missing}, license={has_license}); "
              "cleaner-only build, do not release as antivirus edition.",
              file=sys.stderr)
    else:
        raise SystemExit(
            "Bundled ClamAV not found/incomplete in vendor/clamav "
            f"(missing={missing}, GPL license file present={has_license}).\n"
            "Populate it from the official portable zip at "
            "https://www.clamav.net/downloads - see vendor/README.md. "
            "Refusing to build an 'antivirus' exe with no engine. "
            "(ALLOW_NO_CLAMAV=1 overrides for cleaner-only smoke builds.)")
else:
    # Whole vendor tree -> vendor/clamav in the bundle (datas, so the
    # exact layout incl. DLLs/certs/licenses is preserved under
    # sys._MEIPASS). Databases excluded: FreshClam fetches current
    # ones on first run.
    for path in sorted(VENDOR.rglob("*")):
        if path.is_file() and path.suffix.lower() not in (".cvd", ".cld"):
            rel_dir = path.parent.relative_to(VENDOR)
            dest = Path("vendor") / "clamav" / rel_dir
            datas.append((str(path), str(dest)))

# Our own notices travel with the exe (About dialog shows the same
# GPL source offer in-app; these files are the on-disk copy).
for doc in ("LICENSE", "THIRD_PARTY_NOTICES.md", "INSTALL.md", "bloatware_db.json", "TRUST.md"):
    if (ROOT / doc).is_file():
        datas.append((str(ROOT / doc), "."))

a = Analysis(
    ["gui.py"],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

# ONEDIR=1: one-folder build (ChatGPT trust #2: fewer PyInstaller
# one-file heuristic false positives; also the repair-friendly layout).
ONEDIR = os.environ.get("ONEDIR") == "1"
exe = EXE(
    pyz,
    a.scripts,
    [] if ONEDIR else a.binaries,
    [] if ONEDIR else a.datas,
    [],
    name="PlainClean",
    version="version_info.txt",  # ProductName/version metadata (SignPath artifact config)
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,  # never UPX ClamAV DLLs / the signed exe
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # windowed GUI, double-click to run
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    # icon="app.ico",  # TODO(Percy): add icon before release
)

if ONEDIR:
    coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False,
                   name="PlainClean")
