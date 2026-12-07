"""AES-256-GCM encryption with a fresh key and nonce per file."""
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def make_aad(vault_id: str, version: int) -> bytes:
    return f"ThresholdVault|v{version}|{vault_id}".encode()


def encrypt(data: bytes, aad: bytes = b""):
    key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    return key, nonce, AESGCM(key).encrypt(nonce, data, aad)  # tag appended


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)  # raises InvalidTag
