"""Tests for password hashing, signed tokens, key wrapping, and X25519+AES-GCM E2EE."""

from __future__ import annotations

import pytest

from intrasocial.security.crypto import (
    create_access_token,
    decrypt_direct_message,
    encrypt_direct_message,
    generate_identity_keypair,
    hash_password,
    unwrap_private_key,
    verify_access_token,
    verify_password,
    wrap_private_key,
)


def test_password_hash_and_token_verification() -> None:
    salt, digest = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", salt, digest)
    assert not verify_password("WrongPass123!", salt, digest)

    token = create_access_token(42, "alice", "admin", "super-secret", ttl_seconds=60)
    claims = verify_access_token(token, "super-secret")
    assert claims["sub"] == 42
    assert claims["role"] == "admin"

    with pytest.raises(ValueError):
        verify_access_token(token, "wrong-secret")


def test_private_key_wrapping_and_e2ee_roundtrip() -> None:
    alice_priv, alice_pub, alice_fp = generate_identity_keypair()
    bob_priv, bob_pub, bob_fp = generate_identity_keypair()
    assert alice_fp != bob_fp

    wrapped = wrap_private_key(alice_priv, "AliceSecret99!")
    unwrapped = unwrap_private_key(
        wrapped["wrapped_private_key"],
        wrapped["wrap_salt"],
        wrapped["wrap_nonce"],
        "AliceSecret99!",
    )
    assert unwrapped == alice_priv

    with pytest.raises(ValueError):
        unwrap_private_key(
            wrapped["wrapped_private_key"],
            wrapped["wrap_salt"],
            wrapped["wrap_nonce"],
            "WrongPassword!",
        )

    secret_text = "Quarterly deployment credentials rotated on LAN."
    envelope = encrypt_direct_message(secret_text, alice_priv, bob_pub, sender_id=1, recipient_id=2)
    assert secret_text not in envelope["ciphertext"]

    # Bob decrypts using his private key + Alice's public key
    decrypted = decrypt_direct_message(
        envelope["ciphertext"],
        envelope["nonce"],
        envelope["aad"],
        bob_priv,
        alice_pub,
        sender_id=1,
        recipient_id=2,
    )
    assert decrypted == secret_text

    # Third party Eve cannot decrypt
    eve_priv, _, _ = generate_identity_keypair()
    with pytest.raises(ValueError):
        decrypt_direct_message(
            envelope["ciphertext"],
            envelope["nonce"],
            envelope["aad"],
            eve_priv,
            alice_pub,
            sender_id=1,
            recipient_id=2,
        )

    # Tampered AAD fails authentication
    with pytest.raises(ValueError):
        decrypt_direct_message(
            envelope["ciphertext"],
            envelope["nonce"],
            "dm:v1:1->999",
            bob_priv,
            alice_pub,
            sender_id=1,
            recipient_id=2,
        )
