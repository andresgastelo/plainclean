# Code signing — free path only (no Azure, no spending)

Decision (Percy, 2026-12-17): personal open-source project. **No Azure, no paid
certificate, no spending.** This replaces the earlier Azure Artifact Signing plan.

## Chosen path (in order)

### 1. Ship unsigned, but verifiable (default, works today)
- Release exe is **unsigned** and labelled UNSIGNED in release notes.
- Every release ships `SHA256SUMS.txt`, a GitHub **build provenance attestation**
  (`actions/attest-build-provenance`), and `manifest.json` for the updater.
- Maintainer signs the update manifest **offline** with Ed25519
  (`tools/sign_manifest.py`); private key never in repo/CI. The app verifies
  manifest signature + SHA-256 + size before offering an update, anti-rollback,
  hard stop on failure. This protects updates even without Authenticode.
- SmartScreen reality: unsigned exe -> "Windows protected your PC" for many
  users; Smart App Control may block it outright. Mitigations: publish hashes,
  public source + CI build, one-folder zip alternative, false-positive
  submissions (FALSE_POSITIVES.md), honest README instructions
  (verify hash first, then More info -> Run anyway).

### 2. Apply for free SignPath Foundation OSS signing (optional upgrade)
SignPath Foundation provides free Authenticode signing to qualifying OSS
projects; certificate is issued to SignPath Foundation (publisher shows as
SignPath Foundation). Conditions: OSI-approved license, no malware/PUP, no
proprietary components, actively maintained, already released in the form to
be signed, documented functionality, MFA on GitHub + SignPath, named
author/reviewer/approver roles, published code-signing policy, sign only
binaries built from own source via trusted build system (GitHub Actions).
Apply at signpath.org after first public release exists. Bundled ClamAV
(GPLv2, separate subprocess, not own source) may need disclosure/clarification
with SignPath; the MIT-only build is the cleaner candidate. Never bundle
libclamunrar*.dll (non-OSS freeware) in a signed package (Gemini). Sign own
exe only, never upstream ClamAV binaries.
- Workflow already supports it: set repo variables `SIGNPATH_ORGANIZATION_ID`,
  `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_POLICY_SLUG`, `SIGNPATH_ARTIFACT_SLUG`
  and secret `SIGNPATH_API_TOKEN`; release.yml submits via
  `signpath/github-action-submit-signing-request@v2`, waits for human approval,
  verifies Authenticode Valid, credits: "Free code signing provided by
  SignPath.io, certificate by SignPath Foundation."
- Even signed, SmartScreen reputation builds over time/downloads.

### 3. Self-signed certificate — NOT recommended for distribution
Free but useless publicly: Windows doesn't trust it, SmartScreen still warns,
users would have to install your root cert (dangerous habit, looks like
malware). Only for local testing of signature-verification code paths.

## Release checklist (free)
1. Tag `vX.Y.Z`, push (needs workflow scope: `gh auth refresh -s workflow`).
2. CI builds one-file + one-folder, tests, checksums, manifest, attestation.
3. Sign manifest offline, upload `manifest.json.sig` to the release.
4. If SignPath approved: approve signing request when prompted.
5. Verify downloaded exe hash matches SHA256SUMS.txt before announcing.
