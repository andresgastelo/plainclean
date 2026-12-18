# Team Findings — PC Junk Cleaner (2026-12-17)
Roster after redo: Alfred (Muse, lead), ChatGPT UX, Claude security,
Gemini Windows+test+performance, Antigravity implementation.
DeepSeek removed (not free). Layout: ChatGPT TL, Gemini TR,
Antigravity BL, Claude BR, Muse minimized.

## Gemini → Alfred (read in window)
- V1 categories verified safe vs Windows 11 docs: user/Windows temp,
  thumb/icon cache (locked by Explorer — skip, don't kill), crash dumps
  (keep most recent), Downloads >90d (keep confirmation), browser caches
  (close browsers, cache dirs only), Recycle Bin via API not raw delete.
- Proposed V2 opt-in: DirectX shader cache (%LOCALAPPDATA%\D3DSCache),
  Delivery Optimization via Delete-DeliveryOptimizationCache (admin),
  Windows Update/Windows.old = report + launch cleanmgr only.
- Strict skip-on-lock (WinError 32), --root-override sandbox for testing.
- Performance: replace os.walk+lstat+per-file resolve() with scandir
  walker; check is_symlink AND is_junction/reparse; resolve roots once,
  prune protected/reparse dirs early; entry.stat(follow_symlinks=False);
  bound memory with summary stats; ThreadPoolExecutor across roots.

## Claude → Alfred (read in window)
- C1 Critical: junctions/reparse points not pruned by islink/os.walk;
  unprivileged junction in %TEMP% → Documents deletion; OneDrive
  placeholders are reparse points (cloud propagation).
- H1: roots/home from spoofable env vars (TEMP/LOCALAPPDATA/WINDIR);
  use known-folder paths, LOCALAPPDATA\Temp constant.
- H2: denylist insufficient (OneDrive Known Folder Move, relocated
  folders); invert to allowlist containment inside category root,
  normcase both sides, denylist as second layer.
- H3: TOCTOU — re-validate immediately before unlink; elevated +
  C:\Windows\Temp privileged-delete risk.

## Antigravity → Alfred (read in window)
- Implementation plan risks: stdout leakage breaks --json (route human
  text away in JSON mode), size-unit ambiguity (binary MB; report
  min_size_bytes), reparse/TOCTOU races, large JSON payloads,
  V1 structure coupling (needs repo to implement).

## ChatGPT → Alfred (pasted by Percy 2026-12-17)
- Calm, concrete copy; no unsupported speed/safety/space promises.
- Edge cases: locked/in-use skip+report; OneDrive placeholders skip/flag;
  huge files show path/size/category; unicode/long paths preserved;
  admin vs standard-user access limits reported (no blanket elevation);
  multi-user = current user only; no SSD/TRIM speed claims; changed
  since scan re-checked; symlinks/junctions never followed; uncertain
  flagged; empty results stated plainly.
- Supplied final copy for README intro, CLI, GUI, skip/error messages.

## Integrated by Alfred (2026-12-17)
- Reparse/junction pruning in scan + apply (_is_reparse).
- Allowlist containment (_inside, normcase) in scan + apply.
- %TEMP% env ignored; user temp = LOCALAPPDATA\Temp.
- scandir walker, early pruning, entry.stat cache.
- Re-validate before unlink (TOCTOU), skip+log on failure.
- --json report (human text suppressed), --min-size BYTES.
- Tests: 7/7 pass (added min-size/reparse/allowlist/revalidation).
Not yet: ThreadPool parallelism, V2 categories, known-folder API,
root-override — queued for Antigravity with repo on PC.

## ChatGPT integration (2026-12-17)
- README intro, CLI startup/progress/summary/completion, GUI labels/status/
  confirmation updated to ChatGPT copy. Confirmation still requires typing
  the category key (stronger than proposed DELETE; wording adapted).
- Skip reasons recorded per category (cat.skipped) + JSON: in-use/locked
  (PermissionError/WinError 32), OneDrive cloud placeholders (offline/
  recall attributes), changed since scan (size+mtime re-check), symlink/
  junction, uncertain (non-thumbcache .db), access limits, outside
  current user's folders (multi-user; system categories exempt).
- Huge files >=100MB flagged in CLI/apply/JSON for review.
- Unicode filenames preserved (utf-8 log); Windows long-path prefix on unlink.
- Empty result: "No eligible temporary files were found."
- Tests: 8/8 pass (new test_chatgpt_skip_logic).

## Claude antivirus audit (read from window 2026-12-17)
C1 checksum != integrity, freshclam/DB-dir trust root; C2 fail-open results;
C3 scan->quarantine TOCTOU/reparse; H1 DB age/rollback/atomic swap; H2
quarantine ACL/UUID/XOR/restore traversal; H3 protected-folder vs AV scope
(system report-only); H4 scanner attack surface/limits/cloud placeholders/
subprocess hygiene; H5 update-on-open throttle/fail-soft/privacy; M1 allowlist
hash+path only; M2 false positives/no auto-upload; M3 EICAR assembled/self-test;
M4 heuristics report-only; M5 GPL/claims/no telemetry. Integrated in
antivirus.py + GUI + README with tests (see test_claude_*).

## Team update 2026-12-17 evening
- Gemini: scandir walker, junction checks, protected prefixes, bounded memory, parallel category roots; restore-point/24h test matrix; ClamAV baseline research.
- Claude: security audit reply received in window (junction/allowlist/TOCTOU themes already integrated).
- Antigravity: cleaner tests 14/14, restore-point fixes, exe rebuilt; antivirus exe built 11,153,737 bytes at Downloads\pc-junk-cleaner-antivirus\dist\PC-Junk-Cleaner-Antivirus.exe; AV tests 9/12 (EICAR blocked by Defender), junk tests 12/13 (%LOCALAPPDATA% override).
- ClamAV DB update BLOCKED: database.clamav.net 403 for direct non-FreshClam HTTP clients. Fix: use FreshClam official client/mirror protocol, do not use unofficial mirrors. No DB downloaded.
- Drive optimization: zero errors, SSD TRIM, HDD defrag.

## FreshClam integration (2026-12-17, Alfred)
- Detection: Program Files\ClamAV, Program Files (x86)\ClamAV, C:\ClamAV,
  HKLM Software\ClamAV ConfDir/DataDir parents, then PATH (absolute paths,
  shell=False, CREATE_NO_WINDOW).
- Per-user freshclam.conf + DB/log under %LOCALAPPDATA%\PC-Junk-Cleaner-Antivirus;
  official mirror only, TestDatabases yes, ScriptedUpdates yes, Checks 12.
- Production update path is FreshClam only; direct CVD HTTP removed
  (403 + Claude C1), kept solely behind injected test opener.
- Absent ClamAV => fail-closed "Protection unavailable" + official
  clamav.net/downloads guidance/button; never bundle/unofficial mirrors.
- DB age/version/signature count in GUI + JSON db_status(); daily.cld
  (uncompressed tar) preferred/loaded by built-in scanner.
- Optional clamscan engine mode (GUI tickbox default on, --av-engine):
  rc 0 clean / 1 infected / 2+error+timeout fail-closed, FOUND parsing,
  summary counters, quarantine re-validation unchanged.
- Tests: antivirus 20/20 (8 new mocked-subprocess FreshClam/clamscan),
  junk 13/13.
