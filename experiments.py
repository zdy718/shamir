"""Security experiments 1-3 (experiment 4 is benchmark.py). Writes results/experiments.md."""
import itertools
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag

import feldman
import shamir
import vault
from parameters import G, P, Q

OUT = []


def emit(line=""):
    print(line)
    OUT.append(line)


def table(header, rows):
    emit("| " + " | ".join(header) + " |")
    emit("|" + "---|" * len(header))
    for r in rows:
        emit("| " + " | ".join(str(c) for c in r) + " |")
    emit()


def xor_split(secret, count, bits):
    shares = [secrets.randbits(bits) for _ in range(count - 1)]
    last = secret
    for s in shares:
        last ^= s
    return shares + [last]


def candidate_coefficients(s, share1, share2, q):
    (x1, y1), (x2, y2) = share1, share2
    r1 = (y1 - s) * pow(x1, -1, q) % q
    r2 = (y2 - s) * pow(x2, -1, q) % q
    a2 = (r2 - r1) * pow(x2 - x1, -1, q) % q
    return (r1 - a2 * x1) % q, a2


def consistent(s, observed, q):
    """Is there a degree<=2 polynomial with f(0)=s through all observed shares?"""
    if not observed:
        return True
    if len(observed) == 1:
        (x1, y1), = observed
        coeffs = [s, (y1 - s) * pow(x1, -1, q) % q, 0]
    else:
        coeffs = [s, *candidate_coefficients(s, observed[0], observed[1], q)]
    return all(shamir.evaluate(coeffs, x, q) == y for x, y in observed)


def count_consistent(observed, q, domain):
    return sum(consistent(s, observed, q) for s in domain)


def experiment1():
    emit("## Experiment 1: Direct splitting vs. XOR vs. Shamir (16-bit toy secret)\n")
    secret = secrets.randbits(16)
    domain = range(2**16)
    # Direct: four 4-bit chunks, chunk `m` missing.
    m = secrets.randbelow(4)
    known = secret & ~(0xF << 4 * m)
    direct = {known | (v << 4 * m) for v in range(16)}
    # XOR: four shares, one missing; any missing value is possible.
    xs = xor_split(secret, 4, 16)
    drop = secrets.randbelow(4)
    rest = 0
    for i, s in enumerate(xs):
        if i != drop:
            rest ^= s
    xor = {rest ^ missing for missing in domain}
    # Shamir 3-of-5 over q=65537, candidates restricted to 16-bit domain.
    shares, _ = shamir.split(secret, 3, 5, 65537)
    sh2 = count_consistent(shares[:2], 65537, domain)
    sh3 = count_consistent(shares[:3], 65537, domain)
    assert secret in direct and secret in xor
    table(["Method", "Available pieces", "Consistent 16-bit candidates (measured)", "Expected"],
          [["Direct splitting", "3 of 4", len(direct), 16],
           ["XOR sharing", "3 of 4", len(xor), 65536],
           ["Shamir (3 of 5)", "2 of 5", sh2, 65536],
           ["Shamir (3 of 5)", "3 of 5", sh3, 1]])
    emit("XOR is perfectly secret with one share missing, but needs all 4 pieces (all-of-N availability).\n")


def experiment2(trials=20, q=257):
    emit(f"## Experiment 2: Information-theoretic secrecy (q={q}, 3-of-5, {trials} trials)\n")
    rows = []
    for k in range(6):
        counts, secret_ok, subsets = set(), True, 0
        for _ in range(trials):
            secret = secrets.randbelow(q)
            shares, _ = shamir.split(secret, 3, 5, q)
            for obs in itertools.combinations(shares, k):
                subsets += 1
                counts.add(count_consistent(list(obs), q, range(q)))
                secret_ok &= consistent(secret, list(obs), q)
        rows.append([k, subsets, sorted(counts), 257 if k < 3 else 1, secret_ok])
    table(["Shares available", "Subsets tested", "Consistent secrets (measured)", "Expected",
           "True secret always consistent"], rows)


def experiment3():
    emit("## Experiment 3: Corrupted shares (RFC 3526 group 15, fresh 256-bit key)\n")
    data = secrets.token_bytes(64)
    key, nonce, ct = vault.encrypt(data, b"exp3")
    secret = shamir.key_to_int(key)
    shares, coeffs = shamir.split(secret, 3, 5, Q)
    comms = feldman.commit(coeffs, P, G)
    assert feldman.valid_commitments(comms, P, Q, 3)
    bad = lambda i: (shares[i][0], (shares[i][1] + 1) % Q)

    def recover(subset):
        try:
            k = shamir.int_to_key(shamir.combine(subset[:3], 3, Q))
            return "recovers key, bytes match" if vault.decrypt(k, nonce, ct, b"exp3") == data else "?"
        except ValueError:
            return "wrong secret (out of key range)"
        except InvalidTag:
            return "wrong secret (GCM rejects)"

    scenarios = [  # corrupted shares listed first so plain Shamir uses them
        ("Three valid", [shares[0], shares[2], shares[4]]),
        ("Two valid", [shares[0], shares[2]]),
        ("Two valid, one corrupted", [bad(1), shares[0], shares[2]]),
        ("Three valid, one corrupted", [bad(1), shares[0], shares[2], shares[4]]),
        ("Three valid, two corrupted", [bad(1), bad(3), shares[0], shares[2], shares[4]]),
        ("All corrupted", [bad(i) for i in range(5)]),
    ]
    rows = []
    for name, supplied in scenarios:
        plain = "insufficient" if len(supplied) < 3 else recover(supplied)
        valid = [s for s in supplied if feldman.verify(s, comms, P, Q, G)]
        rejected = [s[0] for s in supplied if s not in valid]
        fv = recover(valid) if len(valid) >= 3 else "insufficient; abort"
        rows.append([name, plain, fv, rejected or "-"])
    tampered = bytearray(ct)
    tampered[0] ^= 1
    try:
        vault.decrypt(key, nonce, bytes(tampered), b"exp3")
        gcm = "ACCEPTED (unexpected)"
    except InvalidTag:
        gcm = "GCM rejects"
    rows.append(["Modified ciphertext", gcm, gcm, "-"])
    table(["Scenario", "Plain Shamir (first 3 supplied)", "Feldman + Shamir", "Rejected holder IDs"], rows)
    emit("Plain Shamir cannot tell which share is bad; GCM only detects that the key is wrong.\n")


def run_all():
    OUT.clear()
    emit("# ThresholdVault experiment results\n")
    experiment1()
    experiment2()
    experiment3()
    Path("results").mkdir(exist_ok=True)
    Path("results/experiments.md").write_text("\n".join(OUT) + "\n")
    print("Saved results/experiments.md")


if __name__ == "__main__":
    run_all()
