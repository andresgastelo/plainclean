# vendor/clamav — bundled ClamAV (build-time only)

The all-in-one single-file exe bundles an **unmodified official
ClamAV for Windows** tree from this folder. The binaries are
**gitignored and never committed** — this README and
`clamav/.gitkeep` are the only tracked files here. Populate the
folder on the Windows build machine before running
`pyinstaller pc-junk-cleaner-antivirus.spec` (the spec refuses to
build an antivirus exe without it).

## Populate

1. Go to the official downloads page only:
   https://www.clamav.net/downloads — no mirrors, no repacks.
2. Download the portable zip for the target architecture, e.g.
   `clamav-<version>.win.x64.zip` (ARM64: `.win.arm64.zip`).
3. Verify before use (fail closed):
   - Authenticode: `Get-AuthenticodeSignature` on the extracted
     `freshclam.exe` / `clamscan.exe` must be **Valid** with a
     **Cisco** signer; and/or
   - the `.sig` PGP signature published next to the zip on
     clamav.net, and record the zip's SHA256
     (`Get-FileHash -Algorithm SHA256`) in the release notes.
4. Unzip the contents into `vendor/clamav/` so these exist:
   `vendor/clamav/freshclam.exe`, `vendor/clamav/clamscan.exe`,
   all supporting DLLs/certs, **and the license files**
   (`COPYING` / `LICENSE*` — GPLv2 text and ClamAV copyright
   notices must ship inside the exe; the spec checks for them).
5. Do not modify, rename, or rebrand anything. Do not add signature
   databases (`*.cvd` / `*.cld`): FreshClam downloads a current
   database on first run, and the spec/extraction exclude them.

## Licensing (why the care)

ClamAV is by Cisco Talos, licensed under GPLv2. Bundling it in our
exe is redistribution, so each release must: include the GPLv2 text
and ClamAV notices (step 4), present ClamAV as ClamAV (no
rebranding), and offer the corresponding source — the in-app
About / licenses dialog and `THIRD_PARTY_NOTICES.md` point to
https://www.clamav.net and https://github.com/Cisco-Talos/clamav.
Our own code stays MIT; ClamAV runs only as a separate process.
Record the exact bundled ClamAV version in each release's notes so
the source offer matches the shipped binary.
