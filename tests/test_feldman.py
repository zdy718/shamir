import json
import secrets

import pytest

import feldman
import main
import shamir
from parameters import G, P, Q, validate_group


@pytest.fixture(scope="module")
def setup():
    validate_group()
    shares, coeffs = shamir.split(secrets.randbits(256), 3, 5, Q)
    return shares, feldman.commit(coeffs, P, G)


def test_genuine_shares(setup):
    shares, comms = setup
    assert feldman.valid_commitments(comms, P, Q, 3)
    assert all(feldman.verify(s, comms, P, Q, G) for s in shares)


def test_modified_value(setup):
    shares, comms = setup
    x, y = shares[0]
    assert not feldman.verify((x, (y + 1) % Q), comms, P, Q, G)


def test_modified_holder_id(setup):
    shares, comms = setup
    assert shares[0][1] != shares[1][1]
    assert not feldman.verify((2, shares[0][1]), comms, P, Q, G)


def test_bad_commitments(setup):
    _, comms = setup
    for bad in (0, P, P - 1):  # out of range, out of range, order 2 (not in subgroup)
        assert not feldman.valid_commitments([bad] + comms[1:], P, Q, 3)
    assert not feldman.valid_commitments(comms[:2], P, Q, 3)
    assert feldman.valid_commitments([1] + comms[1:], P, Q, 3)  # identity is legitimate


def _lock(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / "msg.txt"
    src.write_bytes(b"secret plans")
    main.lock(src, tmp_path / "v")
    return tmp_path / "v", [tmp_path / "v" / "shares" / f"holder_{i}.json" for i in range(1, 6)]


def test_share_from_other_vault(tmp_path):
    v1, _ = _lock(tmp_path / "a")
    _, s2 = _lock(tmp_path / "b")
    _, share, reason = main.check_share(main.load_manifest(v1), s2[0])
    assert share is None and reason == "belongs to another vault"


def test_filter_then_recover(tmp_path, capsys):
    v, s = _lock(tmp_path)
    d = json.loads(s[1].read_text())
    d["y"] = format((int(d["y"], 16) + 1) % Q, "x")
    s[1].write_text(json.dumps(d))
    out = tmp_path / "out.txt"
    assert main.unlock(v, [s[0], s[1], s[2], s[4]], out)
    assert "[INVALID] Holder 2 — commitment mismatch" in capsys.readouterr().out
    assert out.read_bytes() == b"secret plans"
