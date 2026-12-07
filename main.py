"""ThresholdVault CLI: 3-of-5 AES-256-GCM vault with Shamir + Feldman VSS."""
import argparse
import json
import os
import sys
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag

import feldman
import shamir
import vault
from parameters import GROUP_ID, G, P, Q, validate_group

VERSION, THRESHOLD, COUNT = 1, 3, 5


def lock(src, out):
    validate_group()
    out = Path(out)
    (out / "shares").mkdir(parents=True, exist_ok=True)
    vault_id = str(uuid.uuid4())
    key, nonce, ct = vault.encrypt(Path(src).read_bytes(), vault.make_aad(vault_id, VERSION))
    shares, coeffs = shamir.split(shamir.key_to_int(key), THRESHOLD, COUNT, Q)
    manifest = {
        "version": VERSION, "vault_id": vault_id, "algorithm": "AES-256-GCM",
        "threshold": THRESHOLD, "share_count": COUNT, "nonce": nonce.hex(),
        "group": GROUP_ID, "commitments": [format(c, "x") for c in feldman.commit(coeffs, P, G)],
    }
    del key, coeffs
    (out / "encrypted.bin").write_bytes(ct)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    for x, y in shares:
        fd = os.open(out / "shares" / f"holder_{x}.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"vault_id": vault_id, "holder": x, "x": x, "y": format(y, "x")}, f, indent=2)
    print(f"[LOCKED] {src} -> {out} (vault {vault_id}, {THRESHOLD}-of-{COUNT})")


def load_manifest(vault_dir):
    m = json.loads((Path(vault_dir) / "manifest.json").read_text())
    if (m.get("version"), m.get("algorithm"), m.get("group")) != (VERSION, "AES-256-GCM", GROUP_ID):
        raise ValueError("Unsupported manifest")
    if m.get("threshold") != THRESHOLD or m.get("share_count") != COUNT:
        raise ValueError("Unexpected threshold or share count")
    m["commitments"] = [int(c, 16) for c in m["commitments"]]
    if not feldman.valid_commitments(m["commitments"], P, Q, THRESHOLD):
        raise ValueError("Invalid commitments")
    return m


def check_share(manifest, path):
    """Return (label, share or None, failure reason or None)."""
    try:
        s = json.loads(Path(path).read_text())
        holder, x, y = s["holder"], s["x"], int(s["y"], 16)
    except (OSError, ValueError, KeyError, TypeError):
        return str(path), None, "unreadable share file"
    label = f"Holder {holder}"
    if s.get("vault_id") != manifest["vault_id"]:
        return label, None, "belongs to another vault"
    if holder != x:
        return label, None, "holder ID does not match x"
    if not feldman.verify((x, y), manifest["commitments"], P, Q, G):
        return label, None, "commitment mismatch"
    return label, (x, y), None


def unlock(vault_dir, share_paths, out):
    validate_group()
    m = load_manifest(vault_dir)
    valid = {}
    for path in share_paths:
        label, share, reason = check_share(m, path)
        if share and share[0] in valid:
            reason = "duplicate share"
        if reason:
            print(f"[INVALID] {label} — {reason}")
        else:
            valid[share[0]] = share
            print(f"[VALID] {label}")
    if len(valid) < m["threshold"]:
        print("[ERROR] Insufficient valid shares; decryption aborted")
        return False
    secret = shamir.combine(list(valid.values())[:m["threshold"]], m["threshold"], Q)
    try:
        key = shamir.int_to_key(secret)
        ct = (Path(vault_dir) / "encrypted.bin").read_bytes()
        data = vault.decrypt(key, bytes.fromhex(m["nonce"]), ct, vault.make_aad(m["vault_id"], VERSION))
    except (ValueError, InvalidTag):
        print("[ERROR] Decryption failed authentication; no output written")
        return False
    Path(out).write_bytes(data)
    print("[SUCCESS] File recovered")
    return True


def verify_cmd(vault_dir, share_path):
    label, share, reason = check_share(load_manifest(vault_dir), share_path)
    print(f"[VALID] {label}" if share else f"[INVALID] {label} — {reason}")
    return share is not None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("lock"); p.add_argument("file"); p.add_argument("--out", required=True)
    p = sub.add_parser("unlock"); p.add_argument("vault")
    p.add_argument("--shares", nargs="+", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("verify"); p.add_argument("vault"); p.add_argument("--share", required=True)
    sub.add_parser("experiment")
    p = sub.add_parser("benchmark"); p.add_argument("--trials", type=int, default=100)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "lock":
            lock(a.file, a.out)
            return 0
        if a.cmd == "unlock":
            return 0 if unlock(a.vault, a.shares, a.out) else 1
        if a.cmd == "verify":
            return 0 if verify_cmd(a.vault, a.share) else 1
        if a.cmd == "experiment":
            import experiments
            experiments.run_all()
        else:
            import benchmark
            benchmark.run(a.trials)
        return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"[ERROR] {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
