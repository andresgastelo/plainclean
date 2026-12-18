#!/usr/bin/env python3
"""OFFLINE release-manifest signer. Run on the maintainer's machine only.
Generate keypair once:  python tools/sign_manifest.py keygen
  -> prints public key hex (embed in updater.MANIFEST_PUBLIC_KEY_HEX)
  -> writes manifest-signing-key.hex (PRIVATE: back up offline, never
     commit, never put in CI secrets if avoidable; .gitignore covers it)
Sign a release: python tools/sign_manifest.py sign manifest.json
  -> writes manifest.json.sig (hex) to upload with the GitHub Release.
Manifest JSON fields: version, asset, sha256, size, released (ISO date).
"""
import json, secrets, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ed25519

def main(argv):
    if argv[:1] == ["keygen"]:
        seed = secrets.token_bytes(32)
        Path("manifest-signing-key.hex").write_text(seed.hex() + "\n")
        print("PUBLIC KEY (embed in updater.py):", ed25519.public_key(seed).hex())
        print("Private key written to manifest-signing-key.hex - move it "
              "offline, never commit it.")
        return 0
    if argv[:1] == ["sign"] and len(argv) == 2:
        seed = bytes.fromhex(Path("manifest-signing-key.hex").read_text().strip())
        data = Path(argv[1]).read_bytes()
        json.loads(data)  # refuse to sign non-JSON
        Path(argv[1] + ".sig").write_text(ed25519.sign(seed, data).hex() + "\n")
        print(f"signed {argv[1]} -> {argv[1]}.sig")
        return 0
    print(__doc__); return 2

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
