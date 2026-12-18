# Team roadmap — Gemini + Claude + Alfred (2026-12-17)

## Implemented (extras.py + CLI flags, tests/test_extras.py)
- Archive recursion zip/tar, bounded members/size/ratio, in-memory, limits = not_scanned (Gemini #9)
- Persistence audit report-only: Startup folder + Run/RunOnce keys (Claude #9)
- Duplicate/large-file finder report
- Browser extension check Brave/Chrome/Edge, risky permissions flagged
- Scheduled scan: schtasks command generator (explicit opt-in, not auto-created)
- VirusTotal hash-only lookup stub, opt-in, user's own API key, never uploads files (Claude #8)
- Registry orphan report-only (Uninstall keys, missing InstallLocation; never auto-delete)
- Mark-of-the-Web Zone.Identifier reading as risk multiplier (Gemini #1)
- Hash cache sqlite3 keyed path/size/mtime_ns/db_version; DB bump invalidates (Gemini #2)
- Tamper-evident hash-chained JSON log + verify (Claude #5)
- Self-integrity manifest + verify, warn not hard-crash (Claude #2)
- Hash+path allowlist, no wildcards (Claude #7)
- Why-flagged + Defender MpCmdRun handoff command (Gemini #8, Claude #10)
- clamscan engine mode + FreshClam official updates (already landed)

## Documented only (needs cert/GitHub/infra)
- Code signing: Authenticode-sign exe, publish SHA-256 + minisign/Sigstore, reproducible builds, key offline/CI secrets (Claude #1, Gemini #4). Needs code-signing certificate + GitHub repo/CI.
- Auto-update: only with signed releases; never unsigned self-update (Claude).
- clamd persistent daemon opt-in (Gemini #3): RAM ~1GB+, socket permissions; clamscan subprocess stays V1 (Claude).
- Job Object sandbox for scanner (Claude #6): ctypes, test on real profile.
- Authenticode check of scanned binaries report-only (Gemini #6): PowerShell Get-AuthenticodeSignature bounded batch / WinVerifyTrust; score dampener never bypass.
- Fuzz/abuse CI corpus (Claude #4, Gemini #5): EICAR base64 fixtures, zip-bomb/junction/control-char, golden benchmark.
- Cleaner presets + exportable JSON summary (Gemini #7): keep destructive presets opt-in.

## Skip (Claude)
Real-time protection/kernel driver, clamd over TCP, auto-remediation,
auto-upload samples, unsigned self-update. Companion scanner, not Defender replacement.
