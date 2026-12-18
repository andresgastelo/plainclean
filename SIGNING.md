# Code signing + auto-update: activation guide

Everything in this repo is ready. Two external accounts must exist before
releases are signed — only Percy can create them (identity + payment).
Total cost: **$9.99/month** (Azure Artifact Signing Basic, 5,000 signatures/mo).
GitHub is free for public repos.

Why Azure Artifact Signing: cheapest legitimate route for an individual US
developer. No hardware token, no private key on disk — GitHub Actions signs
via OIDC. Certificate shows your validated legal name as publisher.
Note: reputation still builds over downloads/time; signing removes the
"unknown publisher" problem, SmartScreen warnings fade with reputation.

---

## Step 1 — GitHub repo (free, ~5 minutes)

1. github.com → sign in (or create account) → **New repository**
2. Name: `pc-junk-cleaner-antivirus`, **Public**, no README/license
   (this repo already has them)
3. On the PC / in this folder:
   ```
   git remote add origin https://github.com/YOUR_GITHUB_USERNAME/pc-junk-cleaner-antivirus.git
   git push -u origin main
   ```
4. In `updater.py` set `GITHUB_OWNER = "YOUR_GITHUB_USERNAME"`, commit, push.

## Step 2 — Azure account (pay-as-you-go)

1. portal.azure.com → create account. Choose **Pay-As-You-Go** subscription.
   - Artifact Signing does **not** work on free/trial/sponsored subscriptions.
   - Billing account type must be **Individual**, legal name + address exactly
     matching your government ID (you're US-based = eligible; individual
     developers are only eligible in the US and Canada).
2. Add a payment card. Nothing is charged until Step 3 creates the
   signing account ($9.99/mo, not prorated).

## Step 3 — Artifact Signing account + identity validation

1. Azure portal → search **Artifact Signing** → **Create**
   - SKU: **Basic** ($9.99/mo)
   - Region: pick one and note its endpoint, e.g. East US =
     `https://eus.codesigning.azure.net/`, West US 2 =
     `https://wus2.codesigning.azure.net/` (endpoint must match region)
   - Account name: e.g. `pcjunkcleaner` (globally unique-ish, lowercase)
2. Open the account → **Access control (IAM)** → assign yourself the
   **Artifact Signing Identity Verifier** role (needed or the next button
   is greyed out).
3. **Objects → Identity validations** → dropdown **Individual** →
   **New Identity → Public**. Verify with government photo ID + selfie via
   Microsoft Authenticator (Entra Verified ID). Takes **1–20 business
   days**, cannot be expedited — start this first, it's the long pole.
4. After validation shows **Completed**: **Objects → Certificate profiles**
   → **Create** → type **Public Trust**, name e.g. `public-trust`.
   Publisher name on the certificate = your validated legal name.

## Step 4 — OIDC: let GitHub Actions sign (no stored password)

1. Azure portal → **Microsoft Entra ID → App registrations → New**
   name: `pc-junk-cleaner-github`. Note the **Application (client) ID**
   and **Directory (tenant) ID**. Subscription ID is on the subscription page.
2. In that app → **Certificates & secrets → Federated credentials → Add**
   - Scenario: **GitHub Actions deploying Azure resources**
   - Organization: your GitHub username, Repository:
     `pc-junk-cleaner-antivirus`, Entity type: **Tag**, value: `v*`
     (if tag pattern is rejected, use Entity type **Environment** or add one
     credential per release tag; branch `main` also works for testing)
3. Artifact Signing account → **Access control (IAM)** → assign the app
   registration the **Artifact Signing Certificate Profile Signer** role.

## Step 5 — GitHub repo secrets + variables

Repo → **Settings → Secrets and variables → Actions**:

Secrets (identifiers, not passwords — OIDC does the auth):
- `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`

Variables:
- `SIGNING_ENDPOINT` = `https://eus.codesigning.azure.net/` (your region)
- `SIGNING_ACCOUNT` = your signing account name
- `SIGNING_PROFILE` = `public-trust`

Also set `EXPECTED_PUBLISHER_SUBJECT` in `updater.py` to the exact certificate subject from your first signed build
so the in-app updater rejects updates signed by anyone else.

## Step 6 — Cut a signed release

```
git tag v0.2.0
git push origin v0.2.0
```

`.github/workflows/release.yml` then: runs tests → PyInstaller build on a
Windows runner → Azure OIDC login → signs the exe → verifies the signature
is Valid → writes SHA256SUMS.txt → publishes the GitHub Release.
The in-app updater (`updater.py`) checks GitHub Releases, and only offers
an update after checksum **and** Authenticode verification pass. It never
auto-runs anything.

Until Step 5 variables exist, the same workflow publishes an explicitly
labelled **UNSIGNED** release so the pipeline can be tested end-to-end free.

## Ongoing

- Identity validation expires; Azure emails 60 days before — renew in portal.
- $9.99/mo continues while the signing account exists; delete the account
  to stop billing (releases already signed stay valid via timestamping).
- Never commit Azure secrets to the repo; OIDC means there are none to leak.

## Team review notes (Gemini + Claude + Antigravity, 2026-12-17)
- Billing starts the moment the signing account is created: finish the
  GitHub repo + unsigned dry-run release first, create Azure account last.
- Protect signing: repo Settings -> Environments -> create `release` with
  yourself as required reviewer, and scope the OIDC federated credential
  to tags/environment only, never branches or pull requests.
- Pin GitHub Actions to commit SHAs before first signed release.
- CI note: GitHub Windows runners have Defender on; live-EICAR-writing
  tests will fail there. Use synthetic payloads in CI, EICAR in-memory.
- Updater already enforces: exact publisher subject, anti-rollback
  (remote version must be higher), GitHub-only download hosts, re-verify
  signature immediately before launch, never auto-run.

## Signed update manifest (Ed25519, separate from Authenticode)
1. Once, offline: `python tools/sign_manifest.py keygen` -> embed the
   printed public key in `updater.MANIFEST_PUBLIC_KEY_HEX`; move
   `manifest-signing-key.hex` offline (never commit/CI). It is gitignored.
2. Per release: workflow emits `dist/manifest.json`; sign it offline
   (`python tools/sign_manifest.py sign manifest.json`) and upload
   `manifest.json` + `manifest.json.sig` to the GitHub Release.
3. App verifies the manifest signature BEFORE downloading the exe,
   then SHA-256/size, then Authenticode, re-verifying before launch.
   Once the public key is embedded, unsigned-manifest releases are
   never offered. Losing the private key = ship a new public key in a
   manually-downloaded signed release; treat it like a root key.
