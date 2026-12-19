# Changelog

All notable changes to PlainClean are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> PlainClean is an independent open-source project. It is not

## [Unreleased]

## [0.2.1] - 2026-12-18

### Added

- **Scrollers everywhere they were missing.** The Clean tab and the
  Protect tab now each scroll as a whole page with a visible
  scrollbar on the right, so no tickbox, setting, or button is ever
  hidden below the window edge and the app never has to be resized
  to reach one. The junk list and the safety checklist keep their
  own nested scrollers, the "Check before cleaning" (Clean now)
  confirmation list scrolls with its acknowledgement tickbox and
  Keep them / Yes, clean now buttons fixed below it, and text
  dialogs gained visible scrollbars too. The mouse wheel scrolls
  whichever scrollable area is under the pointer (nested lists win
  over the page).

### Fixed

- `APP_VERSION` in `updater.py` now matches the released version
  (it still said 0.1.0 in the v0.2.0 build).

## [0.2.0] - 2026-12-17

First public GitHub Release. UNSIGNED build (no paid certificate;
free SignPath Foundation signing is being pursued — see SIGNING.md).
Ships SHA256SUMS.txt, build provenance attestation, and manifest.json.

### Added

- CI workflow (`.github/workflows/ci.yml`, Windows) as the required
  status check for branch protection on `main`.
- Release workflow now fetches the official ClamAV portable zip
  (pinned version + SHA-256 verified, `libclamunrar*` excluded) so the
  released exe bundles the antivirus engine; checksums cover both the
  one-file exe and the one-folder zip.
- Offline Ed25519 keygen hardening: refuses to overwrite an existing
  private key, writes the public key to `manifest-signing-key.pub`,
  documented Percy-only offline steps in SIGNING.md.

### Changed

- Renamed from "Magic Eraser for PC" to **PlainClean** (team trademark
  review: P&G/Google name collisions); exe is now `PlainClean.exe`,
  repository `andresgastelo/plainclean`, updater/bloatware URLs updated,
  legacy data folders still honoured.

### Fixed

- CI tests no longer write the EICAR test string to disk (Defender on
  GitHub Windows runners quarantined fixtures); synthetic payloads with
  custom hash signatures exercise the same detection/quarantine paths,
  and the EICAR hash is asserted in memory only.

### Security

## [0.1.0] - 2026-12-17

Initial development day. The project began as "PC Junk Cleaner Antivirus"
and was renamed to **PlainClean** later the same day (see
*Changed* below). Everything in this section was added on 2026-12-17,
across commits `8a19597` through `0dad02a`.

### Added

#### Junk cleaner (`junk_cleaner.py`)

- Preview-first (dry-run by default) Windows junk cleaner, Python 3
  standard library only — nothing to install. Scanning never deletes;
  deletion requires `--apply` plus typing each category's key to confirm,
  or ticking categories in the GUI and confirming the listed total.
- Cleanup categories:
  - User temp files (older than 1 day) and Windows Temp (older than 1 day).
  - Thumbnail/icon cache (`thumbcache_*` / `iconcache_*` `.db` files only).
  - Crash dumps (`.dmp` / `.mdmp` / `.hdmp` from CrashDumps, Minidump, and
    Windows Error Reporting locations).
  - Old Downloads (older than 90 days), always flagged "review carefully"
    and never pre-ticked.
  - Brave, Chrome, and Edge browser caches (Cache and Code Cache only).
  - GPU shader caches from the GitHub/Reddit research findings: DirectX
    (`D3DSCache`) plus NVIDIA, AMD, and Intel shader caches, with a note
    that games rebuild them and first launch may stutter.
  - User-level Windows Error Reporting archives/queues, also from the
    GitHub/Reddit findings.
  - Recycle Bin size reporting only — emptying is left to Windows itself,
    and the GUI requires its own extra "I understand this is permanent"
    tickbox.
- Report-only admin/system categories (measured and explained with the
  exact command to run, never deleted by the app): hibernation file
  (`hiberfil.sys`), previous Windows / upgrade leftovers (`Windows.old`,
  `$WINDOWS.~BT`, `$WINDOWS.~WS`, `$GetCurrent`), WinSxS component store
  (DISM), Windows Update download cache, Delivery Optimization cache,
  reserved storage (~7 GB), and System Restore shadow copies (with
  guidance to cap shadow storage at 3–5% instead of deleting all points).
- CLI options including `--verbose` (10 largest files per category),
  `--only KEY...`, `--json` reporting, and `--min-size BYTES`.
- Plain-language category labels and help text in the GUI, with technical
  details tucked under "Show advanced details".

#### Cleaner safety model

- Hard deny-list: Documents, Desktop, Pictures, Music, and Videos are
  never touched; the cleaner also never cleans the Windows registry and
  sends no data over the network.
- Symlinks, junctions, and other reparse points are never followed or
  deleted through; allowlist containment inside each category root is
  enforced (case-insensitive) with the deny-list as a second layer.
- User temp is resolved as `LOCALAPPDATA\Temp`; the spoofable `%TEMP%`
  environment variable is ignored.
- Every file is re-validated immediately before unlink (TOCTOU guard):
  files changed since the preview (size/mtime), locked/in-use files,
  OneDrive/cloud placeholders, uncertain items, and locations outside the
  current user's folders (multi-user PCs) are skipped and reported with a
  plain-language reason, never forced.
- Large files (100 MB+) are flagged for review with path and size; size
  alone never makes a file safe to remove.
- Every deletion is logged (`plainclean.log`, UTF-8, long paths and
  Unicode filenames preserved). Empty results are stated plainly.
- No speed or SSD-life claims; estimated space may differ from space
  actually reclaimed.

#### Restore points

- "Create restore point before cleanup" tickbox in the GUI (pre-ticked),
  plus an optional "…and after cleanup" tickbox.
- CLI: `--restore-point before|after|both|none` (default `before` with
  `--apply`) and `--require-restore-point` to abort instead of asking if
  creation fails.
- Uses PowerShell `Checkpoint-Computer` (`MODIFY_SETTINGS`); requires
  administrator rights and System Protection enabled. On failure the app
  warns and asks — it never silently proceeds, and declining stops the
  cleanup with nothing deleted. Every attempt is logged.
- Documentation of Windows' 24-hour restore-point frequency limit
  (`SystemRestorePointCreationFrequency`) and how to check existing points
  with `Get-ComputerRestorePoint`.

#### Antivirus scanner (`antivirus.py`)

- On-demand malware scanner, honestly positioned as a companion scanner —
  not a replacement for Microsoft Defender or a complete
  endpoint-protection suite, with no real-time monitoring, no telemetry,
  and samples never auto-uploaded.
- Built-in detection: MD5/SHA-1/SHA-256 hash signatures, byte-pattern
  signatures, built-in YARA-like multi-string/regex rules with severity
  levels (including EICAR test detection and rules for PowerShell download
  cradles, credential dumping, ransomware notes, macro auto-open, reverse
  shells, and anti-debug/VM checks), PE/entropy heuristics (packed
  detection, writable+executable sections, overlay, malformed/masquerade
  MZ), and location/filename heuristics (double-extension and RTLO
  masquerade, executables in Temp/Downloads/AppData, startup/autorun
  locations, hidden executable names).
- ClamAV integration: detection of bundled ClamAV first (extracted copy,
  then the PyInstaller bundle), then system installs
  (`C:\Program Files\ClamAV`, portable `C:\ClamAV`, registry
  ConfDir/DataDir), then PATH. Optional real-engine scanning via the
  "Use ClamAV engine" tickbox or `--av-engine auto|builtin|clamscan`,
  with fail-closed exit-code handling (0 clean, 1 infected, 2/error/
  timeout = error, never "clean").
- Database updates exclusively through the official **FreshClam** client
  against the official mirror (`database.clamav.net`) with a per-user
  `freshclam.conf` and database directory, `TestDatabases yes`, stale
  check (>24 h) throttled to one attempt per 4 h, and database
  age/version/signature count shown in the GUI. Direct CVD downloads were
  dropped after `database.clamav.net` returned HTTP 403 to non-FreshClam
  clients; unofficial mirrors are never used. FreshClam-produced
  `daily.cld` databases are also loaded by the built-in scanner.
- Fail-closed states throughout: clean / suspicious / malicious /
  not_scanned, "Protection unavailable" (plus a "Get ClamAV" button
  linking only to https://www.clamav.net/downloads) when the engine or
  database is missing/corrupt — never "0 threats" on failure. CVD header
  MD5 is treated as a corruption check only; anti-rollback on database
  version; unsigned local signature files in the DB directory are refused.
- **Quarantine, never auto-delete:** payloads stored as XOR-wrapped
  `<uuid>.quar` files (obfuscation against accidental execution, not
  security) with metadata; re-hash at move time (TOCTOU); restore refuses
  overwrite and system paths; system locations are report-only;
  homemade heuristics are low-confidence report-only indicators and are
  never quarantine-eligible on their own.
- CLI: `--update-db`, `--av-scan <path> [--quarantine]
  [--av-engine auto|builtin|clamscan]`, plus the extras flags below.
- Single-file all-in-one exe as the primary distribution: PyInstaller
  (`plainclean.spec`) bundles an unmodified official ClamAV under
  `vendor/clamav`, extracted on first open to
  `%LOCALAPPDATA%\PlainClean\vendor\clamav`, with the database
  auto-downloaded via bundled FreshClam (first download ~200 MB). The
  Inno Setup installer in `installer/` is secondary. GPLv2 notices and a
  source offer are in `THIRD_PARTY_NOTICES.md` and the in-app About /
  licenses dialog; this project's code is MIT and never links ClamAV —
  it runs it only as a separate process.

#### Top-50 skills research (`TOP50_SKILLS.md`)

- Researched the top 50 GitHub antivirus / malware-hunting skills (from
  ClamAV, YARA/YARA-X, Linux Malware Detect, and similar open-source
  projects) and recorded what is implemented (signatures, CVD parsing,
  rules, heuristics, quarantine, restore point, JSON reporting, checkbox
  GUI), what is partial/simplified (logical signatures via rules), and
  what remains roadmap (CDIFF updates, bytecode/phishing signatures,
  false-positive allowlists, full YARA, real-time monitoring,
  process/memory scanning, registry persistence audit beyond the
  report-only audit below, hosts-file/DNS checks, CISA KEV audit).

#### Extras (`extras.py`)

- Bounded archive scanning (zip/tar, in-memory, member/size/ratio limits
  and zip-bomb guard; limit hits report `not_scanned`, never "clean").
- Report-only persistence audit (Startup folder and Run/RunOnce keys) —
  never auto-removes persistence.
- Duplicate and large-file finder report.
- Browser extension check for Brave/Chrome/Edge with risky permissions
  flagged.
- Scheduled-scan `schtasks` command generator (explicit opt-in, never
  auto-created).
- VirusTotal hash-only lookup stub (opt-in, user's own API key, files
  never uploaded).
- Registry orphan report (Uninstall keys with missing InstallLocation;
  report-only, never auto-delete).
- Mark-of-the-Web (`Zone.Identifier`) reading as a risk multiplier.
- SQLite hash cache keyed by path/size/mtime/db_version (database bump
  invalidates), tamper-evident hash-chained JSON log with verification,
  self-integrity manifest with warn-not-crash verification, exact
  hash+path allowlist (no wildcards), "why flagged" explanations, and a
  Defender `MpCmdRun` handoff command.
- CLI flags: `--archive-scan`, `--persistence-audit`, `--duplicates`.

#### Bloatware removal (`bloatware.py`, `bloatware_db.json`)

- One-click detection of unwanted pre-installed apps against a curated
  database of 51 entries (HP/Dell/Lenovo/ASUS/Acer OEM apps, Candy
  Crush-class games, stubs, and trials).
- Known bloat is tickable; ambiguous items (security trials, OEM support
  tools) are report-only; system-critical apps (Store, Defender,
  runtimes, drivers) are never listed.
- Erasing requires confirmation plus a restore point first; Appx removal
  is per-user, and desktop programs are removed only via quiet/msiexec
  uninstallers.
- The database auto-updates on open when stale (>7 days) from the
  project's GitHub raw file, host-allowlisted, size-capped, and
  Ed25519-signed once the manifest key is embedded.

#### Trust fixes (`trust.py`, `TRUST.md`, `FALSE_POSITIVES.md`)

- Honest status panel: engine version, database versions/signature
  counts, last-updated time, stale (>24 h) / critical (>72 h) warnings,
  and "Protection unavailable" on any failure — it never claims "fully
  protected" (`fully_protected` is hard-coded `False`).
- Least-privilege audit: ordinary scan/clean/update/quarantine run as a
  standard user; admin is only for optional restore points and the
  report-only system commands shown for the user to run. No background
  services without consent, no Defender setting changes, no credential
  prompts.
- Admin-privilege transparency: always-visible privilege label (standard
  user recommended, elevated flagged as unnecessary) and a "Why admin
  rights?" window listing every operation's privilege.
- Quarantine recovery view: persistent list from disk with original path,
  reason, and timestamp; tick + confirm to restore; corrupt entries are
  shown as invalid, never hidden or restorable.
- Update transparency: "Check for app updates" shows installed vs. latest
  version and signature status; a failed check is never shown as
  up-to-date.
- Trust & Safety onboarding: first-run screen (once per version) covering
  positioning, no auto-delete, admin rights, verifiable updates, privacy,
  and honest limits; reopenable via the "Trust & Safety" button.
- "Repair / reinstall" action that re-extracts bundled ClamAV, rewrites
  the FreshClam config, and drops stale caches while keeping quarantine
  and the database.
- `FALSE_POSITIVES.md` process for handling antivirus false-positive
  detections of the app itself (never telling users to disable Defender).

#### Signing and updater — free path only (`updater.py`, `SIGNING.md`)

- GitHub Releases update checker that never auto-runs an update:
  downloads are verified by SHA-256 checksum and size, with host
  allowlisting, exact publisher pinning, timestamp checks, and
  re-verification immediately before launch (TOCTOU); any verification
  failure is a hard stop — the file is deleted, a BLOCKED dialog is
  shown, and it is never run.
- Ed25519-signed update manifest (`manifest.json` + `manifest.json.sig`,
  signed offline with `tools/sign_manifest.py`; the private key never
  enters the repo or CI), verified **before** the exe is downloaded, with
  anti-rollback, manifest expiry, minimum-version anti-replay, size caps,
  asset pinning, strict Ed25519 verification, and backup-key support.
  Until the public key is embedded, manifest checks are inactive and the
  checksum gates still apply; once set, releases without a valid signed
  manifest are never offered.
- Two-stage updater design: Stage 1 ships unsigned but verifiable —
  labelled UNSIGNED, with `SHA256SUMS.txt`, a GitHub build provenance
  attestation (`actions/attest-build-provenance`), and the Ed25519-signed
  manifest; Stage 2 optionally adds free SignPath Foundation OSS
  Authenticode signing (workflow support included, human approval,
  Authenticode verified after signing). `libclamunrar*.dll` (non-OSS
  freeware) is excluded from any signed package, and only the project's
  own exe is ever signed, never upstream ClamAV binaries.
- Release workflow (`.github/workflows/release.yml`): Windows build of
  one-file and one-folder (`--noupx`) artifacts, tests, checksums,
  manifest, and attestation. SmartScreen reality for unsigned builds is
  documented honestly, including verifying the hash before choosing
  "More info → Run anyway".

#### Clean / Protect GUI and hardening checklist (`hardening.py`)

- Exactly two plain-language sections with large tickboxes, a progress
  bar, accessible contrast, and one big action button (**Scan my PC**,
  then **Clean now** once items are ticked; safe choices pre-ticked, Old
  Downloads and Recycle Bin never pre-ticked):
  - **Clean** — junk-file tickboxes plus unwanted pre-installed
    apps/bloatware.
  - **Protect** — virus checking plus the security-hardening checklist.
- Hardening checklist covering Defender tamper/cloud protection,
  firewall, UAC, SmartScreen, automatic updates, BitLocker, Secure
  Boot/TPM, Remote Desktop off, SMBv1 off, AutoRun off, browser safety
  checks, and password/2FA guidance — each shown as **Good**, **Needs
  attention**, or **Can't check** in plain language.
- Only safe, reversible, per-user fixes (SmartScreen app checks, AutoRun
  off) are tickable, and only after confirmation plus a successful safety
  restore point, with undo. Risky/administrator items are report-only
  with guidance — the app never changes Defender, firewall, encryption,
  or admin settings.

#### Copilot / OneDrive / Edge tickboxes (`microsoft_apps.py`)

- **Clean → "Microsoft apps you may not want":** tickboxes to turn off
  Microsoft Copilot (`TurnOffWindowsCopilot` policy, taskbar button off,
  Edge sidebar hidden; the separate Copilot app / Microsoft 365 Copilot
  are not removed) and OneDrive (per-user startup entry removed, hidden
  in File Explorer).
- **Protect → "Microsoft Edge":** tickbox to block Edge from opening for
  the current account (`DisallowRun` with existing blocked apps preserved,
  startup-boost/background policies off, auto-launch entries removed).
  It lives in Protect because nothing is deleted or freed and blocking a
  browser affects links/defaults.
- All three are per-user (HKCU) only, never pre-ticked, show plain status
  (still on / partly off / turned off / Can't check), and apply only
  after a confirmation listing the warnings plus a successful safety
  restore point — if the restore point fails, nothing changes. Exact
  previous values are captured (persisted under
  `%LOCALAPPDATA%\PlainClean\` for Undo after restart, allowlisted) and
  failed writes are rolled back.
- Edge and WebView2 binaries are never deleted; full Edge removal and the
  machine-wide OneDrive policy (`DisableFileSyncNGSC`, HKLM) are
  report-only. OneDrive files are never deleted or moved — before
  turning OneDrive off, the app reports cloud-only placeholder files and
  Desktop/Documents/Pictures folders living inside OneDrive, and warns to
  let sync finish and keep a backup first.

#### Tron-inspired PC check-up (`maintenance.py`)

- Report-first check-up tickboxes inspired by the Tron script's stages
  (Prep / Repair / Patch / Optimize / Wrap-up), rebuilt to this app's
  safety rules; nothing is pre-ticked.
- **Clean → "PC check-up":** Prep (registry settings backup export, drive
  SMART health report, clock/time-sync check); Repair (read-only check
  first — `sfc /verifyonly`, DISM `/CheckHealth`, `chkdsk` without `/f` —
  with a separate gated repair box running `sfc /scannow` + DISM
  `/RestoreHealth` only after confirmation, administrator rights, and a
  successful safety restore point; `chkdsk /f` is explained, never
  forced); Optimize (drive list by type, then a separate gated box that
  TRIMs SSDs and defrags spinning hard drives, skipping unknown types;
  pagefile is report-only and never changed); Wrap-up (one plain-language
  report file).
- **Protect → "Updates, log backup, and USB check":** Patch (Windows
  Update search and `winget upgrade` listing only — nothing downloaded,
  installed, or auto-updated), event-log backup (System and Application
  logs copied to the report folder, never cleared), and a USB report
  (autorun/shortcut/program files in removable-drive roots flagged, never
  deleted). Backups and reports go to `Documents\PlainClean-Reports`.
- **Protect → "Your own scripts":** opt-in and off by default. Scripts
  (`.ps1`/`.bat`/`.cmd`) in `Documents\PlainClean-Custom-Scripts` are
  listed with their SHA-256 hash; running one requires the opt-in on,
  confirmation showing the full hash, the hash re-checked at run time (a
  changed file is refused), and a safety restore point first.

#### Second-opinion scans (`second_opinion.py`)

- **Protect** tickboxes for six free, on-demand second-opinion scanners,
  each explained in plain language: Malwarebytes Free, AdwCleaner,
  Kaspersky Virus Removal Tool (KVRT), Sophos Scan & Clean (listed by
  Sophos as HitmanPro on its Free Tools page), Microsoft Safety Scanner,
  and ESET Online Scanner.
- The one action button only opens the ticked tools' **official vendor
  download pages** in the default browser, enforced by an exact HTTPS URL
  allowlist (lookalikes and tampering refused). The app never downloads,
  bundles, redistributes, installs, or runs them.
- Guidance to run only one scan at a time, never install more than one
  always-on (real-time) antivirus, and keep Defender on — these
  complement, and never replace, the normal antivirus.

#### Documentation and project files

- `README.md`, `INSTALL.md`, `SIGNING.md`, `TRUST.md`,
  `FALSE_POSITIVES.md`, `THIRD_PARTY_NOTICES.md`, `FINDINGS.md` (team
  research/audit findings), `TEAM_PROMPTS.md`, `TOP50_SKILLS.md`,
  `ROADMAP.md`, `vendor/README.md`, and the MIT `LICENSE`.
- Test suite under `tests/` covering the cleaner, antivirus, bundled
  ClamAV, extras, bloatware, trust, trust gaps, updater, installer, GUI
  redesign, hardening, Microsoft apps, maintenance, and second-opinion
  modules (153 unit tests passing as of this entry).

### Changed

- Renamed from "PC Junk Cleaner Antivirus" to **PlainClean**:
  exe `PlainClean.exe`, PyInstaller spec `plainclean.spec`, installer
  `PlainClean.iss`, updater/bloatware repository
  `andresgastelo/plainclean`, and the P&G trademark disclaimer added
  to the README, INSTALL, third-party notices, About dialog, onboarding,
  and GUI footer. A legacy data-folder fallback keeps existing quarantine
  and database data from being orphaned by the rename.
- GUI redesigned from a single checkbox list into the two-section
  Clean/Protect layout described above, keeping all existing safety
  confirmations.
- Signing plan changed to the free path only (see *Removed*): unsigned
  but verifiable releases by default, optional SignPath Foundation OSS
  signing later, and a two-stage updater to match.

### Removed

- Azure Artifact Signing plan (paid, ~$9.99/month) dropped entirely —
  personal open-source project, no Azure, no paid certificate, no
  spending. Self-signed certificates are documented as not recommended
  for distribution.
- Direct CVD database downloads from `database.clamav.net` removed from
  the production update path (HTTP 403 for non-FreshClam clients, and a
  checksum is not an integrity control); FreshClam is the only production
  update path.

### Security

- Team review hardening across the day: reparse/junction pruning and
  allowlist containment in scan and apply, TOCTOU re-validation before
  unlink/quarantine/update launch, spoofable-environment-variable fixes,
  exact publisher pinning and host allowlisting for updates, strict
  Ed25519 verification with manifest expiry/backup key, bloatware
  removal safety gates, and fail-closed scan/update states throughout.
