import itertools
import secrets

import pytest

import experiments
import shamir
from parameters import Q


@pytest.fixture
def setup():
    secret = secrets.randbits(256)
    shares, _ = shamir.split(secret, 3, 5, Q)
    return secret, shares


def test_five_distinct_nonzero_ids(setup):
    xs = [x for x, _ in setup[1]]
    assert xs == [1, 2, 3, 4, 5]


def test_exactly_three(setup):
    secret, shares = setup
    assert shamir.combine(shares[:3], 3, Q) == secret


def test_all_ten_combinations(setup):
    secret, shares = setup
    combos = list(itertools.combinations(shares, 3))
    assert len(combos) == 10
    assert all(shamir.combine(list(c), 3, Q) == secret for c in combos)


def test_four_and_five(setup):
    secret, shares = setup
    assert shamir.combine(shares[:4], 3, Q) == secret
    assert shamir.combine(shares, 3, Q) == secret


def test_reject_fewer_than_three(setup):
    with pytest.raises(ValueError, match="Insufficient"):
        shamir.combine(setup[1][:2], 3, Q)


def test_reject_duplicate_ids(setup):
    s = setup[1]
    with pytest.raises(ValueError, match="Duplicate"):
        shamir.combine([s[0], s[0], s[1]], 3, Q)


def test_reject_out_of_range(setup):
    s = setup[1]
    for bad in [(0, 1), (Q, 1), (1, Q), (1, -1)]:
        with pytest.raises(ValueError, match="Invalid"):
            shamir.combine([bad, s[1], s[2]], 3, Q)
    with pytest.raises(ValueError):
        shamir.split(Q, 3, 5, Q)


def test_zero_and_max_secret():
    for secret in (0, 2**256 - 1):
        shares, _ = shamir.split(secret, 3, 5, Q)
        assert shamir.combine(shares[2:], 3, Q) == secret
        assert shamir.int_to_key(secret) == secret.to_bytes(32, "big")


def test_all_candidates_below_threshold():
    q, secret = 257, secrets.randbelow(257)
    shares, _ = shamir.split(secret, 3, 5, q)
    for pair in itertools.combinations(shares, 2):
        assert experiments.count_consistent(list(pair), q, range(q)) == q
    assert experiments.count_consistent(shares[:3], q, range(q)) == 1
    assert experiments.consistent(secret, shares[:3], q)
