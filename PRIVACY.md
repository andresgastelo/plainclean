# PlainClean privacy policy

PlainClean collects **no telemetry**, has no accounts, and never uploads
your files, file names, scan results, or samples anywhere.

## Network activity (complete list)
PlainClean only connects to the network for these disclosed downloads,
and only when the related feature runs:

1. **ClamAV signature updates** — the bundled official FreshClam tool
   downloads virus-database updates from `database.clamav.net`
   (Cisco Talos / ClamAV project). This happens on open when the local
   database is stale, and when you press the update button. Like any
   download, the server sees your IP address.
2. **Bloatware definitions** — when stale (older than 7 days), the app
   downloads `bloatware_db.json` from this project's GitHub repository
   (`raw.githubusercontent.com/andresgastelo/plainclean`). GitHub sees
   your IP address.
3. **App update check** — when you press "Check for app updates", the
   app queries the GitHub Releases API for this repository.
4. **Second-opinion scans** — ticking a tool and pressing the action
   button opens that vendor's official download page in your default
   browser. Nothing is downloaded by PlainClean itself; what happens
   on the vendor's site is under the vendor's privacy policy.

There is no other network activity. Cleaning, scanning, quarantine,
hardening checks, and reports all run locally.

## Local data
Logs, quarantine (with metadata), undo captures, settings, the ClamAV
database, and extracted bundled ClamAV files live under
`%LOCALAPPDATA%\PlainClean\`. Reports/backups you request go to
`Documents\PlainClean-Reports`. Deleting those folders deletes the
data; see "Uninstall" in the README.

## Third-party components
Bundled ClamAV (GPLv2, Cisco Talos) runs as a separate process; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). PlainClean's own
code is MIT-licensed.

## Contact
Questions: open an issue at
https://github.com/andresgastelo/plainclean/issues
