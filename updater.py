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

Activation: set GITHUB_OWNER / GITHUB_REPO / EXPECTED_PUBLISHER below once
the GitHub repo and Azure Artifact Signing identity exist (see SIGNING.md).
Until then the checker reports "not configured" and does nothing.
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
GITHUB_OWNER = "YOUR_GITHUB_USERNAME"   # TODO(Percy): set after repo creation
GITHUB_REPO = "pc-junk-cleaner-antivirus"
EXPECTED_PUBLISHER_SUBJECT = ""  # exact SignerCertificate.Subject once validated, e.g. "CN=Percy Andres Trujillo Gastelo, O=..., L=Henderson, S=Nevada, C=US"
ASSET_NAME = "PC-Junk-Cleaner-Antivirus.exe"
CHECKSUM_ASSET = "SHA256SUMS.txt"
_API = "https://api.github.com/repos/{owner}/{repo}/releases/latest"

_verified_paths: set[str] = set()


@dataclass
class UpdateInfo:
    version: str
    download_url: str
    checksum_url: str
    notes: str = ""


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
    return UpdateInfo(version=tag.lstrip("vV"),
                      download_url=assets[ASSET_NAME],
                      checksum_url=assets[CHECKSUM_ASSET],
                      notes=str(data.get("body", ""))[:2000])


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


def verify_authenticode(path: Path, runner=None) -> bool:
    """Windows-only: signature must be Valid (+ expected publisher if set)."""
    if sys.platform != "win32" and runner is None:
        return False  # cannot verify off Windows -> fail closed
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
    except Exception:
        return False
    lines = [ln.strip() for ln in (result.stdout or "").splitlines() if ln.strip()]
    if not lines or lines[0] != "Valid":
        return False
    if EXPECTED_PUBLISHER_SUBJECT:
        subject = lines[1] if len(lines) > 1 else ""
        if subject.strip().lower() != EXPECTED_PUBLISHER_SUBJECT.strip().lower():
            return False  # exact subject pin, not substring (Claude audit)
    return True


def download_and_verify(info: UpdateInfo, dest_dir: Path,
                        opener=None, runner=None) -> Path | None:
    """Download update + checksums; return path only if fully verified."""
    for u in (info.download_url, info.checksum_url):
        host = urllib.parse.urlparse(u).hostname or ""
        if host not in ("github.com", "objects.githubusercontent.com",
                        "release-assets.githubusercontent.com"):
            return None  # download host allowlist (Antigravity review)
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / ASSET_NAME
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(info.checksum_url, timeout=30) as resp:
            sums_text = resp.read().decode("utf-8", "replace")
        with open_fn(info.download_url, timeout=300) as resp, \
                open(target, "wb") as fh:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
    except Exception:
        target.unlink(missing_ok=True)
        return None
    if not verify_checksum(target, sums_text) or \
            not verify_authenticode(target, runner=runner):
        target.unlink(missing_ok=True)  # unsigned/tampered: delete, never offer
        return None
    _verified_paths.add(str(target.resolve()))
    return target


def launch_verified_update(path: Path) -> bool:
    """Explicit user action only. Refuses anything not verified above."""
    if str(path.resolve()) not in _verified_paths:
        return False
    if not verify_authenticode(path):
        return False  # re-verify immediately before launch (TOCTOU)
    if sys.platform != "win32":
        return False
    subprocess.Popen([str(path)], close_fds=True)
    return True
