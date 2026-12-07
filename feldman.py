"""Feldman verifiable secret sharing: C_j = g^a_j mod p."""


def commit(coefficients, p, g):
    return [pow(g, a, p) for a in coefficients]


def valid_commitments(commitments, p, q, threshold):
    """Check count and order-q subgroup membership (done once per manifest)."""
    return len(commitments) == threshold and all(
        isinstance(c, int) and 1 <= c < p and pow(c, q, p) == 1 for c in commitments)


def verify(share, commitments, p, q, g):
    """g^y == prod C_j^(x^j) mod p. Commitments must already be validated."""
    x, y = share
    if not (type(x) is int and type(y) is int and 0 < x < q and 0 <= y < q):
        return False
    right = 1
    for j, c in enumerate(commitments):
        right = right * pow(c, pow(x, j, q), p) % p
    return pow(g, y, p) == right
