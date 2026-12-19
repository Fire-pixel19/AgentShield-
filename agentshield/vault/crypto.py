"""AES-256-GCM envelope encryption helpers for the Token Vault (VLT-01, ADR-007)."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class EncryptedSecret:
    """Ciphertext bundle stored by the vault (never plaintext)."""

    nonce_b64: str
    ciphertext_b64: str
    aad: str


def generate_master_key() -> bytes:
    """Generate a cryptographically random 32-byte (256-bit) master key."""
    return AESGCM.generate_key(bit_length=256)


def load_master_key_from_b64(key_b64: str) -> bytes:
    """Decode and validate a base64-encoded 256-bit vault key."""
    key = base64.b64decode(key_b64.encode("ascii"))
    if len(key) != 32:
        raise ValueError("Vault master key must decode to exactly 32 bytes (AES-256)")
    return key


def encrypt_secret(master_key: bytes, plaintext: str, *, aad: str) -> EncryptedSecret:
    """Encrypt plaintext using AES-256-GCM with associated data binding handle/session."""
    if len(master_key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(12)
    aesgcm = AESGCM(master_key)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return EncryptedSecret(
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        aad=aad,
    )


def decrypt_secret(master_key: bytes, bundle: EncryptedSecret) -> str:
    """Decrypt an AES-256-GCM ciphertext bundle verifying associated data integrity."""
    if len(master_key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = base64.b64decode(bundle.nonce_b64.encode("ascii"))
    ct = base64.b64decode(bundle.ciphertext_b64.encode("ascii"))
    aesgcm = AESGCM(master_key)
    plaintext = aesgcm.decrypt(nonce, ct, bundle.aad.encode("utf-8"))
    return plaintext.decode("utf-8")
