#!/usr/bin/env python3
"""Directory encryption vault: AES-256-GCM with a scrypt-protected key file."""
import argparse, base64, getpass, hashlib, json, os, shutil, sys, tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

N, R, P = 2**17, 8, 1          # scrypt cost (about 128 MiB of memory)
MAX_FILE = 1024**3             # files are held in memory, so cap at 1 GiB

class VaultError(Exception):
    pass

def b64(b): return base64.b64encode(b).decode()
def unb64(s): return base64.b64decode(s)

def seal(key, data, aad):
    nonce = os.urandom(12)     # fresh random nonce for every encryption
    return nonce + AESGCM(key).encrypt(nonce, data, aad)

def unseal(key, blob, aad):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)

def kdf(passphrase, salt):
    return Scrypt(salt=salt, length=32, n=N, r=R, p=P).derive(passphrase.encode())

def write_private(path, data):
    """Create a new owner-only file; never overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def make_keyfile(passphrase):
    data_key, salt = AESGCM.generate_key(256), os.urandom(16)
    wrapped = seal(kdf(passphrase, salt), data_key, b"keyfile-v1")
    doc = {"version": 1, "salt": b64(salt), "wrapped_key": b64(wrapped)}
    return data_key, json.dumps(doc).encode()

def load_key(keyfile, passphrase):
    try:
        doc = json.loads(Path(keyfile).read_bytes())
        return unseal(kdf(passphrase, unb64(doc["salt"])),
                      unb64(doc["wrapped_key"]), b"keyfile-v1")
    except InvalidTag:
        raise VaultError("wrong passphrase, or key file was altered")
    except (OSError, ValueError, KeyError) as e:
        raise VaultError(f"cannot read key file: {e}")

def scan(root):
    """Recursively list files and folders. Symlinks are skipped, not followed."""
    files, dirs = [], []
    def fail(e): raise VaultError(f"cannot scan: {e}")
    for base, subdirs, names in os.walk(root, onerror=fail):
        for name in sorted(subdirs + names):
            p = Path(base, name)
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                print(f"  skip symlink  {rel}")
            elif p.is_dir():
                dirs.append(rel)
            elif p.is_file():
                files.append(rel)
            else:
                print(f"  skip special  {rel}")
    return sorted(files), sorted(dirs)

def encrypt(src, vault, passphrase, backup):
    src, vault = Path(src).resolve(), Path(vault).resolve()
    backup = Path(backup).resolve()
    if not src.is_dir(): raise VaultError("source is not a folder")
    if vault.exists(): raise VaultError("vault path already exists")
    if vault.is_relative_to(src) or backup.is_relative_to(src):
        raise VaultError("vault and backup must be outside the source folder")
    if backup.is_relative_to(vault):
        raise VaultError("keep the key backup outside the vault")
    if backup.exists(): raise VaultError("backup file already exists")

    files, dirs = scan(src)
    key, keydoc = make_keyfile(passphrase)
    tmp = Path(tempfile.mkdtemp(prefix=".partial-", dir=vault.parent))
    try:
        entries = []
        for rel in files:
            path = src / rel
            if path.stat().st_size > MAX_FILE:
                raise VaultError(f"file too large: {rel}")
            data = path.read_bytes()
            blob = os.urandom(16).hex()      # hides the real file name
            write_private(tmp / blob, seal(key, data, blob.encode()))
            entries.append({"path": rel, "blob": blob, "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest()})
            print(f"  encrypted  {rel}  ({len(data)} bytes)")
        manifest = json.dumps({"files": entries, "dirs": dirs}).encode()
        write_private(tmp / "manifest.bin", seal(key, manifest, b"manifest-v1"))
        write_private(tmp / "key.json", keydoc)
        write_private(backup, keydoc)
        tmp.rename(vault)                    # vault appears only when complete
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    print(f"OK: {len(files)} files locked. Key backup: {backup.name}")

def open_vault(vault, passphrase, keyfile):
    key = load_key(keyfile or Path(vault, "key.json"), passphrase)
    try:
        raw = Path(vault, "manifest.bin").read_bytes()
        return key, json.loads(unseal(key, raw, b"manifest-v1"))
    except InvalidTag:
        raise VaultError("manifest is damaged or key does not match this vault")
    except OSError as e:
        raise VaultError(f"cannot read manifest: {e}")

def safe_join(root, rel):
    target = (root / rel).resolve()
    if target == root or not target.is_relative_to(root):
        raise VaultError(f"unsafe path in vault: {rel}")
    return target

def restore(vault, dest, passphrase, keyfile=None):
    """Decrypt into a new folder. With dest=None, only verify."""
    key, manifest = open_vault(vault, passphrase, keyfile)
    if dest is not None:
        dest = Path(dest).resolve()
        if dest.exists(): raise VaultError("destination already exists")
        dest.mkdir(mode=0o700)
        for d in manifest["dirs"]:
            safe_join(dest, d).mkdir(parents=True, exist_ok=True)
    bad = 0
    for e in manifest["files"]:
        try:
            blob = Path(vault, e["blob"]).read_bytes()
            data = unseal(key, blob, e["blob"].encode())
            if hashlib.sha256(data).hexdigest() != e["sha256"]:
                raise ValueError("hash mismatch")
        except (OSError, InvalidTag, ValueError) as err:
            bad += 1                         # nothing is written for this file
            why = "missing" if isinstance(err, OSError) else "tampered or corrupt"
            print(f"  FAILED    {e['path']}  ({why})")
            continue
        if dest is not None:
            target = safe_join(dest, e["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            write_private(target, data)
        print(f"  {'restored' if dest else 'verified'}  {e['path']}")
    total = len(manifest["files"])
    print(f"{'OK' if not bad else 'WARNING'}: {total - bad}/{total} files intact")
    return 2 if bad else 0

def ask_passphrase(confirm):
    pw = os.environ.get("VAULT_PASSPHRASE")  # for automated tests only
    if pw is None:
        pw = getpass.getpass("Passphrase: ")
        if confirm and pw != getpass.getpass("Repeat passphrase: "):
            raise VaultError("passphrases do not match")
    if confirm and len(pw) < 12:
        raise VaultError("use a passphrase of at least 12 characters")
    return pw

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encrypt")
    e.add_argument("source"); e.add_argument("vault")
    e.add_argument("--backup", required=True, help="path for key file backup")
    for name in ("decrypt", "verify"):
        s = sub.add_parser(name)
        s.add_argument("vault")
        if name == "decrypt": s.add_argument("dest")
        s.add_argument("--keyfile", help="use a backed-up key file")
    a = ap.parse_args()
    try:
        pw = ask_passphrase(a.cmd == "encrypt")
        if a.cmd == "encrypt":
            encrypt(a.source, a.vault, pw, a.backup)
            return 0
        return restore(a.vault, getattr(a, "dest", None), pw, a.keyfile)
    except (VaultError, OSError) as err:
        print(f"ERROR: {err}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
