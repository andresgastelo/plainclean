# Third-party notices

Magic Eraser for PC itself is licensed under the MIT License
(see `LICENSE`, Copyright (c) 2026 Percy Trujillo). The MIT license
covers only this project's own code. It does **not** relicense,
rebrand, or claim ownership of any third-party software below.

## Name / trademark disclaimer

Magic Eraser for PC is an independent open-source project. It is not affiliated with, sponsored by, or endorsed by The Procter & Gamble Company (P&G). MAGIC ERASER and MR. CLEAN are trademarks of P&G; this software is not a P&G product. The name is used
descriptively for software that cleans a PC; no P&G branding, logos,
or trade dress are used.

## ClamAV (bundled in the all-in-one exe; also usable if separately installed)

- **What it is:** ClamAV®, the open-source antivirus engine, including
  the `freshclam` database updater and the `clamscan` scanner, plus
  the ClamAV virus databases (CVD/CLD signature files) that FreshClam
  downloads.
- **Who makes it:** Cisco Talos (Cisco Systems, Inc.) and the ClamAV
  contributors. This project is not affiliated with, sponsored by, or
  endorsed by Cisco or the ClamAV project. "ClamAV" and related names
  are trademarks of their respective owners; they are used here only
  to identify the separate program this app can work with.
- **License:** GNU General Public License, version 2 (GPLv2). The
  full license text is available at
  https://www.gnu.org/licenses/old-licenses/gpl-2.0.html and is also
  included with every official ClamAV installation. The ClamAV virus
  databases are likewise GPL-licensed data.
- **Source code (written offer / source availability):** the complete
  corresponding source code for ClamAV is available from the official
  project site, https://www.clamav.net (see
  https://www.clamav.net/downloads for the source tarball matching
  each release), and from the official repository at
  https://github.com/Cisco-Talos/clamav. If you obtained ClamAV
  through this app's installer, you downloaded it directly from
  clamav.net, where the matching source is published alongside the
  binary.
- **How this app uses it:** as a **separate program**. The
  all-in-one single-file build bundles an unmodified official ClamAV
  tree under `vendor/clamav` (extracted on first run to
  `%LOCALAPPDATA%\Magic-Eraser\vendor\clamav`) and
  prefers it over any system install; builds without the bundle fall
  back to detecting a system ClamAV (e.g.
  `C:\Program Files\ClamAV\freshclam.exe`). Either way this app
  does not link against ClamAV libraries, does not include ClamAV
  code in its own source, and does not modify ClamAV; it runs
  `freshclam.exe` / `clamscan.exe` as subprocesses and reads the
  signature databases FreshClam maintains. This is mere aggregation
  of two independent programs, each under its own license: this app
  under MIT, ClamAV under GPLv2. The in-app About / licenses dialog
  repeats these notices and the source offer below.
- **No rebranding:** ClamAV is always presented as ClamAV by Cisco
  Talos, with its own installer, name, and notices intact. Nothing
  in this project renames, wraps, or passes off ClamAV (or its
  databases) as our own work, and no unofficial mirrors are used —
  the bundled copy and any downloads come only from clamav.net.

## Distribution options for ClamAV

**Primary (all-in-one exe): bundled binary.** The single-file build
(`magic-eraser.spec`) redistributes an unmodified
official ClamAV tree, which triggers GPLv2 redistribution duties.
Each such release must therefore:

1. Include the full GPLv2 license text and all ClamAV copyright and
   license notices, unmodified, inside the bundle (the spec refuses
   to build if `vendor/clamav` lacks a `COPYING`/`LICENSE` file, and
   first-run extraction copies the license files along with the
   binaries).
2. Provide the corresponding source code or a valid written offer
   for the exact bundled ClamAV version (GPLv2 section 3): the
   About / licenses dialog and this file offer the source at
   https://www.clamav.net (source tarball per release at
   https://www.clamav.net/downloads) and
   https://github.com/Cisco-Talos/clamav, and release notes must
   record the exact bundled version so the offer matches the binary.
3. Keep ClamAV clearly identified as ClamAV by Cisco Talos (no
   rebranding) and make no modifications (any future modification
   would need change marking under GPLv2 section 2).
4. Not impose further restrictions on recipients' GPL rights.
5. Take the vendor tree only from the official clamav.net portable
   zip, verified (Authenticode Cisco signer and/or published `.sig`
   / SHA256) before building — see `vendor/README.md`. Binaries are
   never committed to this repository; they are populated at build
   time and gitignored.

**Secondary (installer / fallback script): download-on-install.**
`installer/` contains no ClamAV binary. If ClamAV is missing and the
user explicitly consents (ticked checkbox / explicit flag), it
downloads the unmodified official ClamAV installer directly from
https://www.clamav.net/downloads, verifies its Authenticode
signature (Cisco signer), and runs it. In that path we do not
redistribute ClamAV, and the corresponding source is available from
the same official site the user downloads from.

## Other notices

- Microsoft Defender / Windows Security is a Microsoft product; this
  app is a companion second-opinion scanner, not a replacement for
  it. Keep Defender turned on.
- Second-opinion scan tools linked from the Protect tab
  (Malwarebytes Free and AdwCleaner by Malwarebytes, Kaspersky Virus
  Removal Tool by Kaspersky, Sophos Scan & Clean / HitmanPro by
  Sophos, Microsoft Safety Scanner by Microsoft, and ESET Online
  Scanner by ESET) are **linked only**: this app opens each vendor's
  official download page in the user's browser and does not bundle,
  redistribute, download, install, or run any of them. Users obtain
  them directly from the vendor under the vendor's own terms. The
  product and company names are trademarks of their respective
  owners, used only to identify the tools; this project is not
  affiliated with, sponsored by, or endorsed by any of them.
- Inno Setup (used to build the Windows installer) is by Jordan
  Russell / Martijn Laan; building with it does not make this app
  subject to Inno Setup's license.

*This file is a notices summary, not legal advice. The license texts
themselves govern.*
