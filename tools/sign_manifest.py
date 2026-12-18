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
import json, os, secrets, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ed25519

def main(argv):
    if argv[:1] == ["keygen"]:
        key_path = Path("manifest-signing-key.hex")
        if key_path.exists():
            print("REFUSING: manifest-signing-key.hex already exists. "
                  "Generating a new key would orphan every release signed "
                  "with the old one. Move/rename it yourself first if you "
                  "really mean to rotate, and keep the old key for backup.")
            return 1
        seed = secrets.token_bytes(32)
        # O_EXCL: never overwrite; 0o600 where the OS honours it.
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(seed.hex() + "\n")
        pub = ed25519.public_key(seed).hex()
        Path("manifest-signing-key.pub").write_text(pub + "\n")
        print("PUBLIC KEY (safe to share; embed in updater.py "
              "MANIFEST_PUBLIC_KEY_HEX):", pub)
        print("Also written to manifest-signing-key.pub")
        print("PRIVATE key in manifest-signing-key.hex: back it up OFFLINE "
              "(USB/paper in a safe place), never commit it, never paste it "
              "in chat, never put it in CI. Anyone with it can sign fake "
              "updates. Losing it means shipping a new app version with a "
              "new public key before signed updates work again.")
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
