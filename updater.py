#!/usr/bin/env python3
"""Signed-release update checker for PC Junk Cleaner Antivirus.

Design rules (Claude security audit, 2026-12-17):
- Updates come only from the project's official GitHub Releases.
- A downloaded update is offered to the user only after BOTH checks pass:
  1. SHA-256 matches the SHA256SUMS.txt published with the release.
  2. Windows Authenticode signature status is "Valid" (and, when
     EXPECTED_PUBLISHER is set, the signer subject contains it).
- This module NEVER runs a downloaded file automatically. Launching is a
  separate, explicit user action via launch_verified_update(), which
  refuses anything that has not passed verification in this process.
- Fail closed: network errors, missing checksums, unsigned or tampered
  files all result in "no update offered", never a silent install.

Free-signing two-stage design (team consensus 2026-12-17, no Azure/spending):
Stage 1 (today): unsigned releases gated by SHA-256 + Ed25519-signed manifest
(once key embedded). Requiring Authenticode now would hard-block all updates.
Stage 2 (if SignPath Foundation OSS signing approved): set
EXPECTED_PUBLISHER_SUBJECT to the SignPath Foundation subject; Authenticode
Valid + exact publisher then becomes mandatory. See SIGNING.md.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

APP_VERSION = "0.1.0"
GITHUB_OWNER = "andresgastelo"
GITHUB_REPO = "pc-junk-cleaner-antivirus"
EXPECTED_PUBLISHER_SUBJECT = ""  # set to SignPath Foundation subject after OSS approval; empty = Stage 1 unsigned
REQUIRE_AUTHENTICODE = bool(EXPECTED_PUBLISHER_SUBJECT)  # two-stage: see docstring
ASSET_NAME = "PC-Junk-Cleaner-Antivirus.exe"
CHECKSUM_ASSET = "SHA256SUMS.txt"
MANIFEST_ASSET = "manifest.json"
MANIFEST_SIG_ASSET = "manifest.json.sig"
# Ed25519 public key for signed update manifests (ChatGPT trust #3):
# separate from Authenticode. Generate offline with
# tools/sign_manifest.py keygen, embed ONLY the public key here.
# Empty = manifest verification not yet activated; once set, a release
# without a valid signed manifest is never offered (fail closed).
MANIFEST_PUBLIC_KEY_HEX = ""
MANIFEST_BACKUP_PUBLIC_KEY_HEX = ""  # rotation/revocation (Claude)
MAX_MANIFEST_BYTES = 64 * 1024
MAX_UPDATE_BYTES = 500 * 1024 * 1024
_API = "https://api.github.com/repos/{owner}/{repo}/releases/latest"

_verified_paths: set[str] = set()


@dataclass
class UpdateInfo:
    version: str
    download_url: str
    checksum_url: str
    notes: str = ""
    manifest_url: str = ""
    manifest_sig_url: str = ""


def is_configured() -> bool:
    return GITHUB_OWNER not in ("", "YOUR_GITHUB_USERNAME")


def parse_version(text: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", text or "")
    return tuple(int(n) for n in nums[:4]) or (0,)


def is_newer(remote: str, local: str = APP_VERSION) -> bool:
    return parse_version(remote) > parse_version(local)


def check_for_update(opener=None) -> UpdateInfo | None:
    """Return UpdateInfo if a newer release exists, else None. Fail closed."""
    if not is_configured():
        return None
    url = _API.format(owner=GITHUB_OWNER, repo=GITHUB_REPO)
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": f"pc-junk-cleaner-antivirus/{APP_VERSION}",
    })
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None  # offline / rate-limited / no releases: no update offered
    tag = str(data.get("tag_name", ""))
    if not is_newer(tag):
        return None
    assets = {a.get("name"): a.get("browser_download_url")
              for a in data.get("assets", [])}
    if ASSET_NAME not in assets or CHECKSUM_ASSET not in assets:
        return None  # release without checksums is never offered
    if MANIFEST_PUBLIC_KEY_HEX and (MANIFEST_ASSET not in assets
                                    or MANIFEST_SIG_ASSET not in assets):
        return None  # signed manifest required once key is embedded
    return UpdateInfo(version=tag.lstrip("vV"),
                      download_url=assets[ASSET_NAME],
                      checksum_url=assets[CHECKSUM_ASSET],
                      notes=str(data.get("body", ""))[:2000],
                      manifest_url=assets.get(MANIFEST_ASSET, ""),
                      manifest_sig_url=assets.get(MANIFEST_SIG_ASSET, ""))


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_checksum(path: Path, sums_text: str) -> bool:
    """True only if SHA256SUMS.txt lists this exact file with matching hash."""
    digest = sha256_of(path)
    for line in sums_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == path.name:
            return parts[0].lower() == digest
    return False


def verify_authenticode_detailed(path: Path, runner=None) -> dict:
    """Signature status for the transparency UI. status is the raw
    Authenticode status (Valid/NotSigned/HashMismatch/...), or
    'Unverifiable' off Windows / on error. Never guessed."""
    if sys.platform != "win32" and runner is None:
        return {"valid": False, "status": "Unverifiable",
                "subject": "", "reason": "Authenticode can only be checked on Windows"}
    script = (
        "$s = Get-AuthenticodeSignature -LiteralPath $args[0]; "
        "Write-Output $s.Status; "
        "if ($s.SignerCertificate) { Write-Output $s.SignerCertificate.Subject }"
    )
    run = runner or (lambda cmd: subprocess.run(
        cmd, capture_output=True, text=True, timeout=60))
    try:
        result = run(["powershell", "-NoProfile", "-NonInteractive",
                      "-Command", script, str(path)])
    except Exception as e:
        return {"valid": False, "status": "Unverifiable", "subject": "",
                "reason": f"signature check failed: {e}"}
    lines = [ln.strip() for ln in (result.stdout or "").splitlines() if ln.strip()]
    status = lines[0] if lines else "Unverifiable"
    subject = lines[1] if len(lines) > 1 else ""
    if status != "Valid":
        return {"valid": False, "status": status, "subject": subject,
                "reason": f"signature status is {status}, not Valid"}
    if EXPECTED_PUBLISHER_SUBJECT and \
            subject.strip().lower() != EXPECTED_PUBLISHER_SUBJECT.strip().lower():
        return {"valid": False, "status": status, "subject": subject,
                "reason": "signer does not match the expected publisher"}
    return {"valid": True, "status": status, "subject": subject, "reason": ""}


def verify_authenticode(path: Path, runner=None) -> bool:
    """Windows-only: signature must be Valid (+ expected publisher if set)."""
    return verify_authenticode_detailed(path, runner=runner)["valid"]


def verify_manifest(manifest_bytes: bytes, sig_hex: str,
                    expected_version: str = "") -> dict | None:
    """Verify Ed25519-signed manifest BEFORE downloading the exe.
    Returns manifest dict or None (fail closed). Checks signature,
    asset name, version newer than local (anti-rollback), size cap."""
    if not MANIFEST_PUBLIC_KEY_HEX:
        return None
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        return None
    try:
        import ed25519
        sig = bytes.fromhex(sig_hex.strip())
        keys = [k for k in (MANIFEST_PUBLIC_KEY_HEX,
                            MANIFEST_BACKUP_PUBLIC_KEY_HEX) if k]
        if not any(ed25519.verify(bytes.fromhex(k), manifest_bytes, sig)
                   for k in keys):
            return None
        m = json.loads(manifest_bytes.decode("utf-8"))
    except Exception:
        return None
    if m.get("asset") != ASSET_NAME:
        return None
    if not is_newer(str(m.get("version", ""))):
        return None  # rollback / replay of old signed manifest
    if expected_version and parse_version(str(m["version"])) != parse_version(expected_version):
        return None
    size = m.get("size")
    if not isinstance(size, int) or not (0 < size <= MAX_UPDATE_BYTES):
        return None
    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(m.get("sha256", ""))):
        return None
    # expiry + min-version anti-replay (Claude), if present in manifest
    import datetime
    exp = str(m.get("expires", ""))
    if exp:
        try:
            if datetime.date.fromisoformat(exp) < datetime.date.today():
                return None
        except ValueError:
            return None
    if m.get("min_version") and parse_version(str(m["min_version"])) > parse_version(APP_VERSION):
        return None  # must manually upgrade first; never chain-jump
    return m


def download_and_verify(info: UpdateInfo, dest_dir: Path,
                        opener=None, runner=None) -> Path | None:
    """Download update + checksums; return path only if fully verified."""
    urls = [info.download_url, info.checksum_url]
    if MANIFEST_PUBLIC_KEY_HEX:
        urls += [info.manifest_url, info.manifest_sig_url]
    for u in urls:
        host = urllib.parse.urlparse(u).hostname or ""
        if host not in ("github.com", "objects.githubusercontent.com",
                        "release-assets.githubusercontent.com"):
            return None  # download host allowlist (Antigravity review)
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / ASSET_NAME
    open_fn = opener or urllib.request.urlopen
    manifest = None
    try:
        if MANIFEST_PUBLIC_KEY_HEX:
            with open_fn(info.manifest_url, timeout=30) as resp:
                mbytes = resp.read(MAX_MANIFEST_BYTES + 1)
            with open_fn(info.manifest_sig_url, timeout=30) as resp:
                sig_hex = resp.read(4096).decode("ascii", "replace")
            manifest = verify_manifest(mbytes, sig_hex, info.version)
            if manifest is None:
                return None  # unverified manifest: exe never downloaded
        with open_fn(info.checksum_url, timeout=30) as resp:
            sums_text = resp.read().decode("utf-8", "replace")
        with open_fn(info.download_url, timeout=300) as resp, \
                open(target, "wb") as fh:
            written = 0
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_UPDATE_BYTES:
                    raise ValueError("update exceeds size cap")
                fh.write(chunk)
    except Exception:
        target.unlink(missing_ok=True)
        return None
    if manifest is not None and (sha256_of(target) != manifest["sha256"].lower()
                                 or target.stat().st_size != manifest["size"]):
        target.unlink(missing_ok=True)
        return None
    if not verify_checksum(target, sums_text):
        target.unlink(missing_ok=True)  # tampered: delete, never offer
        return None
    if REQUIRE_AUTHENTICODE and not verify_authenticode(target, runner=runner):
        target.unlink(missing_ok=True)  # Stage 2: unsigned/wrong publisher
        return None
    _verified_paths.add(str(target.resolve()))
    return target


def launch_verified_update(path: Path) -> bool:
    """Explicit user action only. Refuses anything not verified above."""
    if str(path.resolve()) not in _verified_paths:
        return False
    if REQUIRE_AUTHENTICODE and not verify_authenticode(path):
        return False  # re-verify immediately before launch (TOCTOU)
    if sys.platform != "win32":
        return False
    subprocess.Popen([str(path)], close_fds=True)
    return True

# --- Update transparency (ChatGPT gap 3) ---
def update_status(opener=None) -> dict:
    """Installed vs latest, for display. States are explicit:
    not_configured | check_failed | up_to_date | update_available |
    release_unusable. A failed check is never shown as up-to-date."""
    base = {"installed_version": APP_VERSION, "latest_version": None,
            "state": "check_failed", "signature_status": "not checked yet",
            "manifest_required": bool(MANIFEST_PUBLIC_KEY_HEX),
            "info": None,
            "message": "Could not check for updates (offline or no "
                       "release published). Your installed version "
                       "keeps working; nothing was downloaded."}
    if not is_configured():
        base.update(state="not_configured",
                    message="App updates are not configured in this build.")
        return base
    url = _API.format(owner=GITHUB_OWNER, repo=GITHUB_REPO)
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": f"pc-junk-cleaner-antivirus/{APP_VERSION}"})
    try:
        open_fn = opener or urllib.request.urlopen
        with open_fn(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return base
    tag = str(data.get("tag_name", "")).lstrip("vV")
    if not tag:
        return base
    base["latest_version"] = tag
    if not is_newer(tag):
        base.update(state="up_to_date",
                    message=f"You have the latest version ({APP_VERSION}).")
        return base
    info = check_for_update(opener=opener)
    if info is None:
        base.update(state="release_unusable",
                    message=f"Version {tag} exists but its release is "
                            "missing required verification files, so it "
                            "will not be offered. Hard stop.")
        return base
    base.update(state="update_available", info=info,
                message=f"Update available: {APP_VERSION} -> {tag}. "
                        "It will only be offered after checksum and "
                        "signature verification pass.")
    return base

def update_status_text(st) -> str:
    latest = st.get("latest_version") or "unknown (check failed)"
    return (f"Installed version: {st['installed_version']}\n"
            f"Latest version: {latest}\n"
            f"Signature status: {st['signature_status']}\n"
            f"Signed manifest required: "
            f"{'yes' if st['manifest_required'] else 'not yet activated'}\n"
            f"{st['message']}")

def download_and_verify_report(info, dest_dir, opener=None, runner=None):
    """Like download_and_verify but returns (path|None, report).
    On ANY verification failure: hard stop - file deleted, report
    state='verification_failed', and the update must not be run."""
    report = {"state": "verification_failed", "installed_version": APP_VERSION,
              "latest_version": info.version, "checksum": "not checked",
              "signature_status": "not checked", "signer": "",
              "manifest": "not required" if not MANIFEST_PUBLIC_KEY_HEX else "not checked",
              "checks": {"manifest_sig": "not_checked",
                         "authenticode": "not_checked",
                         "sha256": "not_checked", "version_ok": "pass"},
              "message": ""}
    # Pre-check hosts so failure reason is explicit, not silent.
    urls = [info.download_url, info.checksum_url]
    if MANIFEST_PUBLIC_KEY_HEX:
        urls += [info.manifest_url, info.manifest_sig_url]
    for u in urls:
        host = urllib.parse.urlparse(u).hostname or ""
        if host not in ("github.com", "objects.githubusercontent.com",
                        "release-assets.githubusercontent.com"):
            report["message"] = (f"BLOCKED: update host {host or '(none)'} "
                                 "is not an official GitHub release host. "
                                 "Nothing was downloaded or run.")
            return None, report
    path = download_and_verify(info, dest_dir, opener=opener, runner=runner)
    if path is None:
        report["checks"].update(sha256="fail", authenticode="fail",
            manifest_sig="fail" if MANIFEST_PUBLIC_KEY_HEX else "not_checked")
        report.update(checksum="failed or download failed",
                      signature_status="failed, unsigned, or unverifiable",
                      manifest="failed" if MANIFEST_PUBLIC_KEY_HEX else report["manifest"],
                      message="BLOCKED: update verification failed. The "
                              "downloaded file was deleted and will NOT "
                              "be run. Your installed version is unchanged.")
        return None, report
    sig = verify_authenticode_detailed(path, runner=runner)
    report["checks"].update(sha256="pass",
        authenticode="pass" if REQUIRE_AUTHENTICODE else "not_required_stage1_unsigned",
        manifest_sig="pass" if MANIFEST_PUBLIC_KEY_HEX else "not_checked")
    report.update(state="verified", checksum="SHA-256 match",
                  signature_status=sig["status"], signer=sig["subject"],
                  manifest="verified" if MANIFEST_PUBLIC_KEY_HEX else report["manifest"],
                  message=f"Verified update {info.version}: checksum and "
                          "signature passed. It will not run until you "
                          "explicitly launch it.")
    return path, report
