# PlainClean

> Independent open-source project.


PlainClean helps you review temporary files on this PC. It starts in
preview mode and shows files it may be able to remove. Nothing is deleted
unless you choose a category and confirm its removal.

The cleaner is designed to leave Documents, Desktop, Pictures, Music, and
Videos alone. It does not clean the Windows registry or send data over the
network. Items it cannot identify or safely access are skipped and reported.

Built by Percy's AI team, led by Alfred (Muse). Python 3, standard library
only — nothing to install.

See [CHANGELOG.md](CHANGELOG.md) for everything added since the project
started, and what is planned next under **Unreleased**.

## Safety first
- **Dry-run by default.** Scanning never deletes.
- Deleting requires `--apply` **and** typing each category's key to confirm.
- **Never touches** Documents, Desktop, Pictures, Music, or Videos.
- Symlinks/junctions are never followed. Every deletion is logged to `plainclean.log`.
- Skipped and reported, never forced: locked/in-use files, OneDrive/cloud
  placeholders, files changed since the preview, uncertain items, and
  locations outside the current user's folders (multi-user PCs).
- Large files (100 MB+) are flagged for review with path and size; size alone
  does not make a file safe to remove.
- No speed or SSD-life claims: Windows handles SSD trimming separately.
  Estimated space may differ from space actually reclaimed.
- Recycle Bin is size-reported only; empty it from Windows itself.

## Categories
User temp (>1 day), Windows Temp (>1 day), thumbnail/icon cache, crash dumps,
Downloads older than 90 days (review carefully), Brave/Chrome/Edge caches,
Recycle Bin size.

## Run on Percy's PC
```powershell
cd $HOME\Downloads\plainclean   # wherever the folder lands
python junk_cleaner.py               # scan + report (safe)
python junk_cleaner.py --verbose     # + 10 largest files per category
python junk_cleaner.py --gui         # graphical version
python junk_cleaner.py --apply       # delete, confirming each category
python junk_cleaner.py --apply --only user_temp brave_cache
```
Tip: close Brave/Chrome/Edge before cleaning their caches; locked files are
skipped and reported, never forced. Running as administrator is not recommended as a blanket fix; access limits are reported instead.

## Restore points (before / after cleanup)
The GUI has **"Create restore point before cleanup"** pre-ticked, plus an
optional "…and after cleanup" tickbox. CLI:
```powershell
python junk_cleaner.py --apply                              # restore point BEFORE (default)
python junk_cleaner.py --apply --restore-point both         # before + after
python junk_cleaner.py --apply --restore-point after        # only after
python junk_cleaner.py --apply --restore-point none         # none
python junk_cleaner.py --apply --require-restore-point      # abort if it fails, never ask
```
It runs PowerShell `Checkpoint-Computer -Description 'PlainClean
<timestamp>' -RestorePointType MODIFY_SETTINGS`. That needs **administrator
rights** and **System Protection turned on** for the system drive
(Settings > System > About > System protection; or admin PowerShell
`Enable-ComputerRestore -Drive "C:\"`). If creation fails, the app warns and
asks whether to continue without one — it never silently proceeds, and
"Keep them"/No stops the cleanup with nothing deleted. Every attempt is
logged to `plainclean.log`.

**24-hour frequency limit:** Windows normally creates at most one restore
point per 24 hours, so `Checkpoint-Computer` can fail/skip if a point was
made recently. The limit is the registry DWORD
`SystemRestorePointCreationFrequency` (minutes, default 1440) under
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore`.
Setting it to `0` (admin, then reboot) removes the limit — only do that if
you accept restore points eating more disk; capping shadow storage at 3–5%
(see report-only category) is the safer companion setting. Check existing
points with `Get-ComputerRestorePoint` in PowerShell.

## Tests
`python -m pytest tests -q` (or run the test functions directly — stdlib only).
Scan logic verified on Linux with fake directory trees: age filters, pattern
filters, protected-folder deny-list, exact-confirmation gate, deletion logging.

## Checkbox app (.exe)
Double-click `PlainClean.exe` (or `python gui.py`). There is one big
button: **Scan my PC** first, then **Clean now** once you have ticked what
to remove (safe choices are pre-ticked; Old Downloads and Recycle Bin
never are). Exactly two plain-language sections — **Clean** (junk files
plus unwanted pre-installed apps/bloatware, with the big action button)
and **Protect** (virus checking plus a security-hardening checklist) —
with large readable tickboxes, a progress bar, and technical details
tucked under **Show advanced details**.

**Protect hardening checklist:** Defender tamper/cloud protection,
firewall, UAC, SmartScreen, automatic updates, BitLocker, Secure
Boot/TPM, Remote Desktop off, SMBv1 off, AutoRun off, browser safety
checks, and password/2FA guidance — each shown as **Good**,
**Needs attention**, or **Can't check** in plain language. Only safe,
reversible, per-user fixes (SmartScreen app checks, AutoRun off) can
be ticked and applied, and only after confirmation plus a successful
safety restore point; they can be undone. Risky/administrator items
are report-only with guidance — the app never changes Defender,
firewall, encryption, or admin settings.

**Protect second opinion scans:** tickboxes for Malwarebytes Free,
AdwCleaner, Kaspersky Virus Removal Tool (KVRT), Sophos Scan &
Clean (now listed by Sophos as HitmanPro on its Free Tools page),
Microsoft Safety Scanner, and ESET Online Scanner, each explained
in plain language as a free, on-demand scan. The one action button
only opens the ticked tools' **official vendor download pages** in
your default browser (exact URL allowlist in `second_opinion.py`) —
this app never downloads, bundles, redistributes, installs, or runs
them; you download from the vendor yourself. Run only one scan at a
time, and do not install more than one always-on (real-time)
antivirus; these complement, and never replace, your normal
antivirus (keep Defender on).
A confirmation lists every ticked category and the total first; Recycle Bin
needs its own extra "I understand this is permanent" tickbox. Progress,
skipped items with reasons, and a deletion log next to the .exe.

Build the .exe on Windows:
```powershell
pip install pyinstaller
pyinstaller --onefile --windowed --name PlainClean gui.py
# result: dist\PlainClean.exe
```

## Antivirus edition (open source, MIT)
On-demand malware scanner and system cleaner powered by ClamAV. Not a replacement for Microsoft Defender or a complete endpoint-protection suite - keep Defender on. See TRUST.md / FALSE_POSITIVES.md.

The same app also includes a second-opinion virus scanner (`antivirus.py`):
hash signatures (MD5/SHA-1/SHA-256), byte patterns, built-in YARA-like rules,
PE/entropy heuristics, double-extension/autorun-location checks, and quarantine
(malware is never auto-deleted; restore from quarantine metadata).
Database updates use the **official FreshClam client** (integrated
2026-12-17 after database.clamav.net returned HTTP 403 to direct downloads).
**Single-file all-in-one exe (primary):** `pyinstaller
plainclean.spec` builds one exe bundling an unmodified
official ClamAV under `vendor/clamav` — no installer steps for users.
First open extracts it to
`%LOCALAPPDATA%\PlainClean\vendor\clamav` and
auto-downloads the database via bundled FreshClam; see `INSTALL.md`,
`vendor/README.md`, and the in-app About / licenses dialog (GPLv2
notices + source offer). Installer in `installer/` is secondary.
On open (and before scans) the app detects `freshclam.exe`/`clamscan.exe`
— bundled copy first (extracted, then `sys._MEIPASS\vendor\clamav`),
then system install paths (`C:\Program Files\ClamAV`, portable
`C:\ClamAV`, registry ConfDir/DataDir), then PATH — and, if the database is
stale (>24h, throttled to one attempt per 4h), runs FreshClam once with a
per-user `freshclam.conf` and database directory under
`%LOCALAPPDATA%\PlainClean\` (official mirror
database.clamav.net only, `TestDatabases yes`, so the engine verifies
signatures). First download is ~200 MB. The GUI shows database
age/version/signature count. If no bundled or system ClamAV exists, the app
fails closed — "Protection unavailable" plus a "Get ClamAV" button linking
only to https://www.clamav.net/downloads. Unofficial mirrors are never used.
Optional real-engine scanning: tick "Use ClamAV engine (bundled if present)"
(default) or CLI `--av-engine clamscan`; clamscan exit codes are
handled fail-closed (0 clean, 1 infected, 2/error/timeout = error, never
"clean"). FreshClam-produced `daily.cld` databases are loaded by the
built-in scanner too.
CLI: `python junk_cleaner.py --update-db`, `--av-scan <path> [--quarantine]
[--av-engine auto|builtin|clamscan]`.
Honest limits: NOT a replacement for Microsoft Defender or the full ClamAV
engine — no real-time monitoring, bytecode execution, archive recursion, or
code emulation. Keep Defender on.

Claude security-audit hardening (2026-12-17): CVD header MD5 is a corruption
check only, not an integrity control — downloads are HTTPS from the official
mirror; DB dir refuses unsigned local signature files; anti-rollback on DB
version; update throttling (CDN rate limits); fail-closed scan states
(clean/suspicious/malicious/not_scanned, "Protection unavailable" when DB
missing/corrupt, never "0 threats"); quarantine re-hashes at move time
(TOCTOU), XOR-wrapped `<uuid>.quar` payloads (obfuscation against accidental
execution, not security), restore refuses overwrite/system paths; system
locations are report-only; homemade heuristics are low-confidence
report-only indicators, never quarantine-eligible alone. Companion scanner,
not a replacement for Windows Security. No telemetry, never auto-uploads
samples. ClamAV and its databases are GPLv2 (Cisco Talos); this code is MIT,
never links ClamAV, and runs the bundled/system copy only as a separate
process (see THIRD_PARTY_NOTICES.md).

## Turn off Copilot, OneDrive, and Edge (tickboxes)
**Clean** section, "Microsoft apps you may not want": tickboxes to turn off
**Microsoft Copilot** (`TurnOffWindowsCopilot` policy + taskbar button off +
Edge sidebar hidden; the separate Copilot app / Microsoft 365 Copilot are not
removed) and **OneDrive** (per-user startup entry removed + hidden in File
Explorer). **Protect** section, "Microsoft Edge": a tickbox to block Edge from
opening for your account (`DisallowRun` + startup-boost/background policies +
auto-launch entries removed) — it lives in Protect, not Clean, because nothing
is deleted or freed and blocking a browser affects links/defaults. All three
are per-user (HKCU) only, never pre-ticked, show plain status (still on /
partly off / turned off / Can't check), and apply only after a confirmation
listing the warnings plus a successful safety restore point; if the restore
point fails, nothing changes. **Undo** restores the exact previous settings
and works after restarting the app (captured values are saved under
`%LOCALAPPDATA%\PlainClean\`). Edge and WebView2 binaries are never deleted
(WebView2 is a different program other apps need), full Edge removal and the
machine-wide OneDrive policy (`DisableFileSyncNGSC`, HKLM) need an
administrator and are report-only, and OneDrive files are never deleted or
moved — before turning OneDrive off, the app reports cloud-only placeholder
files and Desktop/Documents/Pictures folders living inside OneDrive, and warns
to let sync finish and keep a backup first. Sign out and back in for startup
changes to take full effect.

## PC check-up tickboxes (Tron-inspired, report-first)

Inspired by the Tron script's stages (Prep / Repair / Patch / Optimize /
Wrap-up), rebuilt to this app's safety rules. Nothing is pre-ticked.
**Clean → "PC check-up"**: Prep (registry settings backup export, drive
SMART health report, clock/time-sync check), Repair (read-only check
first: `sfc /verifyonly`, DISM `/CheckHealth`, `chkdsk` with no `/f`;
the separate repair box runs `sfc /scannow` + DISM `/RestoreHealth`
only after confirmation, administrator rights, and a successful safety
restore point — `chkdsk /f` is explained, never forced), Optimize
(drive list by type, then a separate gated box that TRIMs SSDs and
defrags spinning hard drives, skipping unknown types; pagefile is
report-only and never changed), and Wrap-up (one plain-language report
file). **Protect → "Updates, log backup, and USB check"**: Patch
(Windows Update search and `winget upgrade` listing only — nothing is
downloaded, installed, or auto-updated), event-log backup (System and
Application logs copied to the report folder, never cleared), and a
USB report (autorun/shortcut/program files in removable-drive roots
are flagged, never deleted). Backups and reports go to
`Documents\PlainClean-Reports`. **Protect → "Your own scripts"** is
opt-in and **off by default**: scripts (`.ps1`/`.bat`/`.cmd`) you put
in `Documents\PlainClean-Custom-Scripts` are listed with their
SHA-256 hash; running one needs the opt-in on, confirmation showing
the full hash, the hash re-checked at run time (a changed file is
refused), and a safety restore point first.

## Pre-installed bloatware (1-click)
**Clean** section, "Check for unwanted pre-installed apps": detects OEM/trial/adware Appx
packages + installed programs against `bloatware_db.json` (51 curated
entries: HP/Dell/Lenovo/ASUS/Acer, Candy Crush-class games, stubs,
trials). Known bloat is tickable; ambiguous items (security trials,
OEM support tools) are report-only; system-critical apps (Store,
Defender, runtimes, drivers) are never listed. Erase requires
confirmation + a restore point first; Appx removal is per-user,
desktop programs only via quiet/msiexec uninstallers. The database
auto-updates on open when stale (>7 days) from this repo's raw file,
host-allowlisted and Ed25519-signed once the manifest key is embedded.

## Privacy
No telemetry, no accounts, no uploads. The complete list of network
activity (ClamAV signature downloads, bloatware-definition update,
update check, second-opinion vendor pages) is in
[PRIVACY.md](PRIVACY.md).

## Uninstall
PlainClean is portable: delete `PlainClean.exe` (or the one-folder
build folder) and delete `%LOCALAPPDATA%\PlainClean\` to remove its
database, quarantine, logs, and settings. Reports in
`Documents\PlainClean-Reports` are yours to keep or delete. If you
used the installer build, use its uninstaller, then remove the same
`%LOCALAPPDATA%\PlainClean\` folder. Undo any Clean/Protect settings
changes from inside the app before deleting it.

## Code signing policy
Release builds are currently **unsigned** (personal open-source
project, no paid certificate — see [SIGNING.md](SIGNING.md)); verify
`SHA256SUMS.txt` and the GitHub build attestation before running.
Free code signing provided by SignPath.io, certificate by SignPath
Foundation — an application to the SignPath Foundation free OSS
program is being prepared; until it is approved, no release is signed
and this sentence describes the intended arrangement, not a current
certificate. Only release artifacts built by GitHub Actions from this
repository would be submitted for signing; locally built binaries are
never signed. Bundled upstream ClamAV binaries are not signed with
this project's certificate.
- Authors / Reviewers / Approvers: [@andresgastelo](https://github.com/andresgastelo) (sole maintainer)
- Privacy policy: [PRIVACY.md](PRIVACY.md)
