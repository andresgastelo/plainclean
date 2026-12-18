# Trust model

Positioning: on-demand malware scanner and system cleaner powered by
ClamAV. Not a replacement for Microsoft Defender or a complete
endpoint-protection suite - keep Defender on. No real-time monitoring,
no telemetry, samples never uploaded, malware quarantined never
auto-deleted, cleaning is preview-first and tick-to-erase.

## Least-privilege audit (trust.py PRIVILEGE_AUDIT)
Ordinary scan/clean/update/quarantine: standard user, no elevation.
Admin only for optional restore points (explained in UI) and system
junk commands shown report-only for the user to run. Never: background
services without consent, Defender setting changes, credential prompts.

## Update security (two independent mechanisms)
1. Authenticode (Azure Artifact Signing, SIGNING.md) - publisher identity.
2. Ed25519-signed manifest.json (updater.verify_manifest) - verified
   BEFORE the exe is downloaded; anti-rollback, size caps, asset pin,
   SHA-256 + size match after download, Authenticode re-verified before
   launch, never auto-run. Private manifest key stays offline
   (tools/sign_manifest.py); only the public key is embedded.
   Until MANIFEST_PUBLIC_KEY_HEX is set, manifest checks are inactive
   and Authenticode+checksum gates still apply; once set, releases
   without a valid signed manifest are never offered.

## Status honesty
Protection panel shows engine version, DB versions/signatures, last
updated, stale (>24h) / critical (>72h) warnings, and
"Protection unavailable" on any failure. It never says "fully
protected" (fully_protected is hard-coded False).

## Repair
GUI "Repair / reinstall" re-extracts bundled ClamAV, rewrites the
FreshClam config, drops stale caches; quarantine + DB are kept.

## ChatGPT gaps implemented (2026-12-17)
- **Admin-privilege transparency:** always-visible privilege label
  (standard user recommended; elevated flagged as unnecessary) plus
  "Why admin rights?" window listing every operation's privilege.
  Never password/service/Defender changes.
- **Quarantine recovery view:** persistent list from disk with
  original path, reason, timestamp; tick + confirm to restore;
  corrupt entries shown invalid, never hidden or restorable.
- **Update transparency:** "Check for app updates" shows installed
  vs latest version and signature status. Failed checksum/signature/
  manifest/host verification is a hard stop: file deleted, BLOCKED
  dialog, never run. Failed check is never shown as up-to-date.
- **Trust & Safety onboarding:** first-run screen (once per version)
  covering positioning, no auto-delete, admin, verifiable updates,
  privacy, honest limits; reopenable via "Trust & Safety" button.
