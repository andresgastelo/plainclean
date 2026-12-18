#!/usr/bin/env python3
"""Double-click / PyInstaller entry point: checkbox GUI.

All-in-one build (pc-junk-cleaner-antivirus.spec): a single exe with
bundled ClamAV under vendor/clamav - no installer steps for users.
On first open the GUI background thread extracts the bundled ClamAV
to %LOCALAPPDATA%\\PC-Junk-Cleaner-Antivirus\\vendor\\clamav and
auto-downloads the virus database via bundled FreshClam
(antivirus.first_run_setup); see About / licenses in the GUI for the
ClamAV GPLv2 notices and source offer.
"""
from junk_cleaner import run_gui

if __name__ == "__main__":
    raise SystemExit(run_gui())
