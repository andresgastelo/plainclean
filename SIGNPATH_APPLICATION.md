# SignPath Foundation application — DRAFT, do not submit yet

Researched 2026-12-17 (official terms: https://signpath.org/terms.html,
apply: https://signpath.org/apply). Free program; zero spend.

## Why not yet
SignPath requires the product to be **already released in the form to
be signed** and, for downloadable executables, "a certain verifiable
reputation". At first check PlainClean had 0 releases / 0 stars.
Applying at zero reputation risks a fast rejection. Sequence:
1. Publish unsigned v0.2.0 GitHub Release (exe + one-dir zip +
   SHA256SUMS + attestation) — done via release workflow.
2. Code-signing policy + PRIVACY.md + uninstall docs — in README now.
3. Percy: enable GitHub 2FA; later SignPath MFA.
4. Build real reputation: users, downloads, stars, external mentions.
5. Then Percy personally submits at https://signpath.org/apply
   (account creation + consent checkboxes + captcha are his steps),
   enables MFA, answers follow-ups, discloses ClamAV embedding.

## Packaging question to disclose
Terms allow unsigned upstream OSS binaries inside a signed package,
but forbid signing upstream binaries. PlainClean's one-file exe
embeds unmodified ClamAV, so the outer signature covers embedded
files. Disclose this and ask, or sign the one-folder layout with
ClamAV files excluded in the artifact configuration.

## Draft answers (verify every claim true at submit time)
- Project: PlainClean
- Repo/homepage: https://github.com/andresgastelo/plainclean
- Download: https://github.com/andresgastelo/plainclean/releases
- Privacy: https://github.com/andresgastelo/plainclean/blob/main/PRIVACY.md
- Tagline: Free, open-source Windows PC cleaner and antivirus
  companion scanner — preview-first, no telemetry.
- Description: two plain-language sections, Clean (preview-first
  junk/bloatware removal, per-category confirmation, restore points,
  never touches user document folders) and Protect (on-demand
  second-opinion scanning powered by unmodified official ClamAV,
  GPLv2, separate process, notices + source offer; report-first
  hardening, safe reversible per-user fixes with undo). Companion
  scanner, not a Defender replacement, stated in-app. No telemetry or
  sample uploads. Network: FreshClam signatures from
  database.clamav.net, bloatware definitions + update check from this
  GitHub repo, second-opinion vendor pages opened in the browser —
  all disclosed in PRIVACY.md. Releases built by GitHub Actions on
  GitHub-hosted runners from this public repo, ClamAV fetched in CI
  at a pinned version with SHA-256 verification; only PlainClean's
  own binaries would be signed.
- Reputation: fill with real download/star/mention evidence only.
- Maintainer: individual; Author/Reviewer/Approver Percy Andres
  Trujillo Gastelo (@andresgastelo), MFA on GitHub and SignPath.
- Build system: GitHub Actions (hosted runners), PyInstaller,
  upload-artifact + signpath/github-action-submit-signing-request.

## After approval
Install SignPath GitHub App on the repo, link Trusted Build System
GitHub.com, create project/policy/artifact configuration (sign only
PlainClean binaries, exclude ClamAV, enforce ProductName=PlainClean
and consistent version), store SIGNPATH_API_TOKEN secret + org/project
/policy/artifact variables (release.yml already reads them), manually
approve every signing request. SmartScreen reputation still accrues
over downloads even once signed.
