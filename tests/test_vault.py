import secrets

import pytest
from cryptography.exceptions import InvalidTag

import main
import shamir
import vault

AAD = b"test-aad"


def test_text():
    k, n, ct = vault.encrypt(b"hello world", AAD)
    assert vault.decrypt(k, n, ct, AAD) == b"hello world"


def test_binary():
    data = bytes(range(256)) + secrets.token_bytes(1000)
    k, n, ct = vault.encrypt(data, AAD)
    assert vault.decrypt(k, n, ct, AAD) == data


def test_leading_zero_key():
    key = b"\x00\x00" + secrets.token_bytes(30)
    shares, _ = shamir.split(shamir.key_to_int(key), 3, 5, main.Q)
    assert shamir.int_to_key(shamir.combine(shares[:3], 3, main.Q)) == key


def test_wrong_key():
    k, n, ct = vault.encrypt(b"data", AAD)
    with pytest.raises(InvalidTag):
        vault.decrypt(secrets.token_bytes(32), n, ct, AAD)


@pytest.mark.parametrize("pos", [0, -1])  # 0 = ciphertext body, -1 = GCM tag
def test_modified_ciphertext_or_tag(pos):
    k, n, ct = vault.encrypt(b"data", AAD)
    bad = bytearray(ct)
    bad[pos] ^= 1
    with pytest.raises(InvalidTag):
        vault.decrypt(k, n, bytes(bad), AAD)


def _lock(tmp_path, data):
    src = tmp_path / "in.bin"
    src.write_bytes(data)
    main.lock(src, tmp_path / "v")
    return tmp_path / "v", [tmp_path / "v" / "shares" / f"holder_{i}.json" for i in range(1, 6)]


def test_insufficient_valid_shares(tmp_path, capsys):
    v, s = _lock(tmp_path, b"x")
    out = tmp_path / "out"
    assert not main.unlock(v, s[:2], out)
    assert not main.unlock(v, [s[0], s[0], s[1]], out)  # duplicate does not count twice
    assert "Insufficient valid shares" in capsys.readouterr().out
    assert not out.exists()


def test_end_to_end(tmp_path):
    data = secrets.token_bytes(4096)
    v, s = _lock(tmp_path, data)
    assert main.main(["unlock", str(v), "--shares", str(s[0]), str(s[2]), str(s[4]),
                      "--out", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out").read_bytes() == data
    assert main.main(["verify", str(v), "--share", str(s[3])]) == 0
