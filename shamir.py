"""Shamir secret sharing over a prime field F_q."""
import secrets


def evaluate(coefficients, x, q):
    return sum(a * pow(x, i, q) for i, a in enumerate(coefficients)) % q


def split(secret, threshold, count, q):
    if not 2 <= threshold <= count < q:
        raise ValueError("Invalid threshold or count")
    if not 0 <= secret < q:
        raise ValueError("Secret outside field")
    coefficients = [secret] + [secrets.randbelow(q) for _ in range(threshold - 1)]
    shares = [(x, evaluate(coefficients, x, q)) for x in range(1, count + 1)]
    return shares, coefficients


def combine(shares, threshold, q):
    """Lagrange interpolation at x=0. Assumes the shares are consistent."""
    if len(shares) < threshold:
        raise ValueError("Insufficient shares")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate shares")
    if any(not (0 < x < q and 0 <= y < q) for x, y in shares):
        raise ValueError("Invalid share")
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = num * -xj % q
                den = den * (xi - xj) % q
        secret = (secret + yi * num * pow(den, -1, q)) % q
    return secret


def key_to_int(key: bytes) -> int:
    return int.from_bytes(key, "big")


def int_to_key(secret: int) -> bytes:
    if not 0 <= secret < 2**256:
        raise ValueError("Reconstructed key outside AES-256 range")
    return secret.to_bytes(32, "big")  # preserves leading zero bytes
