# False positives: prevention + submission

PyInstaller one-file exes that self-extract (bundled ClamAV) can trip
antivirus heuristics (ChatGPT trust #2). Mitigations in place: no UPX,
no obfuscation, public source + build spec, SHA256SUMS + GitHub build
attestation per release, one-folder build published alongside one-file
(fewer heuristic triggers), Azure Artifact Signing planned (SIGNING.md).

If a vendor flags a release:
1. Confirm the file's SHA-256 matches the release SHA256SUMS.txt and
   (once signed) Authenticode status is Valid with our publisher.
2. Test the exact release exe on clean Windows 10 + 11 VMs; record
   vendor, detection name, product/engine versions.
3. Submit as false positive to the vendor (Microsoft:
   microsoft.com/wdsi/filesubmission as software developer; others via
   their FP portals / VirusTotal vendor contact list). Include source
   repo, build workflow run, attestation, and signing identity.
4. Track submissions in a GitHub issue; do not tell users to disable
   their antivirus or add exclusions as the fix.
5. If detections persist, prefer the one-folder build and expedite
   code signing; SmartScreen reputation builds per signed identity.
