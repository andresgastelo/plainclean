# Installing Magic Eraser for PC

> Magic Eraser for PC is an independent open-source project. It is not affiliated with, sponsored by, or endorsed by The Procter & Gamble Company (P&G). MAGIC ERASER and MR. CLEAN are trademarks of P&G; this software is not a P&G product.

Magic Eraser for PC (MIT, see `LICENSE`) is a junk-file cleaner
plus a second-opinion virus scanner. Antivirus database updates and
the optional real-engine scan use **ClamAV** — a separate program by
Cisco Talos, licensed under GPLv2 (see `THIRD_PARTY_NOTICES.md`).
Keep Microsoft Defender on — this app does not replace it.

## Recommended: single-file all-in-one exe (no install steps)

Download `Magic-Eraser.exe` and double-click it. That
is all: the exe bundles an unmodified official ClamAV under
`vendor/clamav`, so there is nothing to install and no separate
ClamAV setup.

- **First open:** the app extracts its bundled ClamAV to
  `%LOCALAPPDATA%\Magic-Eraser\vendor\clamav`
  (stable copy; the exe's own temp extraction is deleted on exit)
  and automatically downloads the virus database via bundled
  FreshClam from the official mirror (first download ~200 MB, needs
  internet). The status line shows progress; until the database
  arrives it honestly reports protection as unavailable.
- **Later opens:** the extracted bundled copy is detected first
  (before any system ClamAV in `C:\Program Files\ClamAV`), and the
  database is refreshed when stale (>24h).
- **Licenses:** Help yourself to **About / licenses** in the app for
  the ClamAV GPLv2 notices and source-code offer
  (https://www.clamav.net). ClamAV is not rebranded or modified.
- **Removing it:** delete the exe; optionally delete
  `%LOCALAPPDATA%\Magic-Eraser\` (extracted ClamAV,
  database, quarantine, logs). A system ClamAV, if you have one, is
  untouched.
- SmartScreen may warn until releases are code-signed and reputation
  builds (see `SIGNING.md`); only run the exe from the project's
  official release page.

The installer options below are secondary, for managed deployment or
builds made without the bundled engine. In those, ClamAV is not
bundled: the installer detects an existing ClamAV and, only with
your explicit consent, downloads the official ClamAV installer from
https://www.clamav.net/downloads.

## Option 1 (secondary): Windows installer (Inno Setup)

1. Run `Magic-Eraser-Setup.exe` (administrator rights are
   required; it installs to `C:\Program Files\Magic Eraser for PC
   Antivirus` by default).
2. Read the MIT license page and the third-party notices page
   (ClamAV GPLv2 summary).
3. On the tasks page:
   - If ClamAV is already installed (detected via
     `C:\Program Files\ClamAV\freshclam.exe`, the 32-bit/portable
     locations, or the `HKLM\SOFTWARE\ClamAV` registry values),
     nothing is offered or downloaded.
   - If ClamAV is missing, an **unchecked** checkbox offers to
     "Download and install ClamAV (official installer from
     clamav.net, GPLv2, by Cisco Talos)". Tick it only if you agree.
     Unticked = nothing is downloaded; the app will report
     "Protection unavailable" until ClamAV is present.
4. If you ticked the box, setup downloads the current official
   Windows MSI linked from https://www.clamav.net/downloads
   (x64 / ARM64 / win32 matched to your PC), verifies its
   Authenticode signature (valid, Cisco signer — the MSI is not run
   if verification fails), and runs it with `msiexec /passive`.
   ClamAV's own first database download (~200 MB via FreshClam)
   happens later, when the app first updates signatures.

### Silent / unattended install

```powershell
# App only - downloads nothing:
.\Magic-Eraser-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

# App + official ClamAV. /TASKS=installclamav is the explicit consent;
# without it, a silent install never downloads anything:
.\Magic-Eraser-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS=installclamav
```

## Option 2 (secondary): PowerShell fallback (`installer\install.ps1`)

For machines where you only have the built exe, or for scripted
deployment. Review the script before running it; then:

```powershell
# Interactive: installs the app, asks before downloading ClamAV
powershell -ExecutionPolicy Bypass -File installer\install.ps1

# Unattended app-only (downloads nothing):
powershell -ExecutionPolicy Bypass -File installer\install.ps1 -Silent -SkipClamAV

# Unattended with explicit consent to fetch official ClamAV:
powershell -ExecutionPolicy Bypass -File installer\install.ps1 -Silent -InstallClamAV

# Same, with a pinned SHA256 for the ClamAV MSI (fail-closed):
powershell -ExecutionPolicy Bypass -File installer\install.ps1 -Silent -InstallClamAV -ClamAVSha256 <64-hex-hash>

# Custom locations / dry run:
powershell -ExecutionPolicy Bypass -File installer\install.ps1 -AppExe C:\build\Magic-Eraser.exe -InstallDir "$env:LOCALAPPDATA\Magic Eraser for PC" -WhatIf
```

Notes:

- `-Silent` alone is **not** consent: without `-InstallClamAV` it
  downloads nothing and prints where to get ClamAV.
- Detection, official-domain-only download (host must be
  `clamav.net` / `www.clamav.net` over HTTPS), and verification match
  the Inno installer. Verification is fail-closed: Authenticode must
  be Valid with a Cisco signer, and a supplied `-ClamAVSha256` must
  match, or the MSI is not run. The script always prints the
  downloaded MSI's SHA256; to obtain a trustworthy pin, verify the
  `.sig` PGP signature published next to the MSI on clamav.net, or
  record the hash from a first Authenticode-verified download and
  pin it for later machines.
- Installing into `C:\Program Files\...` needs an elevated
  PowerShell. Use `-InstallDir` under your user profile to avoid
  elevation for the app itself (the ClamAV MSI still needs admin).

## Option 3: Install ClamAV yourself

Download ClamAV for Windows from https://www.clamav.net/downloads
(the `.win.x64.msi` for most PCs), run it as administrator, and
accept the default location `C:\Program Files\ClamAV`. The app
detects `freshclam.exe` / `clamscan.exe` there (also
`C:\Program Files (x86)\ClamAV`, portable `C:\ClamAV`, the
`HKLM\SOFTWARE\ClamAV` ConfDir/DataDir registry values, then PATH)
on next launch. Never use unofficial mirrors or "repacked" ClamAV
installers — only clamav.net.

## Building from source

```powershell
pip install pyinstaller
# 1. Populate vendor\clamav from the official portable zip (verified;
#    binaries + DLLs + COPYING license) - see vendor\README.md.
# 2. Build the single-file all-in-one exe:
pyinstaller magic-eraser.spec
# result: dist\Magic-Eraser.exe  (bundled ClamAV inside)

# Secondary: installer (Inno Setup 6.1+), needs dist\ exe first:
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" installer\Magic-Eraser.iss
# result: installer\Output\Magic-Eraser-Setup.exe
```

The spec fails loudly if `vendor\clamav` is missing/incomplete
rather than shipping an antivirus exe with no engine
(`ALLOW_NO_CLAMAV=1` = deliberate cleaner-only smoke build only).
Sign the exe (and Setup.exe, if used) before publishing — see
`SIGNING.md` — and record the exact bundled ClamAV version in the
release notes: bundling triggers GPLv2 redistribution duties
(license text, notices, corresponding-source offer) detailed in
`THIRD_PARTY_NOTICES.md`. Never commit ClamAV binaries to git.

## Uninstalling

- **This app:** Settings → Apps → "Magic Eraser for PC", or the
  uninstaller in its install folder. Your per-user data under
  `%LOCALAPPDATA%\Magic-Eraser\` (signature database,
  quarantine, logs) is left in place; delete that folder manually if
  you want it gone.
- **ClamAV:** it is a separate product with its own uninstaller
  (Settings → Apps → "ClamAV"). Removing this app never removes
  ClamAV, and vice versa.

## Troubleshooting

- **"Protection unavailable"** — ClamAV is not installed or no
  signature database has been downloaded yet. Install ClamAV (above),
  then let the app run FreshClam once (first download ~200 MB; needs
  internet access to the official database mirror).
- **ClamAV download failed during setup** — the app still installed.
  Check your connection, then install ClamAV manually from
  https://www.clamav.net/downloads; the app detects it automatically.
- **Authenticode/SHA256 verification failed** — the downloaded MSI
  was not run, on purpose. Do not bypass this; re-download from
  clamav.net only, and investigate if it persists.
- **SmartScreen warning on our Setup.exe** — expected until releases
  are code-signed and reputation builds (see `SIGNING.md`). Verify
  you got the file from the project's official release page.
