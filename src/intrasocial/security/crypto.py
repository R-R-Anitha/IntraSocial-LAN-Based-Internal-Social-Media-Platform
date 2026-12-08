"""Cryptographic utilities for authentication, signed tokens, and E2EE messaging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PBKDF2_ITERATIONS = 600_000
KEY_WRAP_ITERATIONS = 600_000


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Derive a salted PBKDF2-HMAC-SHA256 password hash."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt_bytes = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_bytes,
        PBKDF2_ITERATIONS,
    )
    return base64.b64encode(salt_bytes).decode("ascii"), base64.b64encode(digest).decode("ascii")


def verify_password(password: str, salt_b64: str, expected_hash_b64: str) -> bool:
    """Verify a password against its stored salt and PBKDF2 digest in constant time."""
    if not password:
        return False
    try:
        salt_bytes = base64.b64decode(salt_b64)
        expected_bytes = base64.b64decode(expected_hash_b64)
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_bytes,
        PBKDF2_ITERATIONS,
    )
    return hmac.compare_digest(candidate, expected_bytes)


def create_access_token(
    user_id: int,
    username: str,
    role: str,
    secret: str,
    ttl_seconds: int = 43200,
) -> str:
    """Create an HMAC-SHA256 signed bearer token."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(12),
    }
    header_part = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_part = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_part}.{payload_part}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_part}.{payload_part}.{_b64url_encode(sig)}"


def verify_access_token(token: str, secret: str) -> dict[str, Any]:
    """Validate token signature and expiration, returning the claims payload."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed authentication token.")
    header_part, payload_part, sig_part = parts
    signing_input = f"{header_part}.{payload_part}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_part)
    except Exception as exc:
        raise ValueError("Invalid token signature encoding.") from exc
    if not hmac.compare_digest(actual_sig, expected_sig):
        raise ValueError("Invalid token signature.")
    try:
        payload = json.loads(_b64url_decode(payload_part).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid token payload.") from exc
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Authentication token has expired.")
    return payload


def generate_identity_keypair() -> tuple[bytes, str, str]:
    """Generate an X25519 identity keypair and return (private_bytes, public_b64, fingerprint)."""
    private_key = x25519.X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.b64encode(public_bytes).decode("ascii")
    fingerprint = compute_key_fingerprint(public_b64)
    return private_bytes, public_b64, fingerprint


def compute_key_fingerprint(public_key_b64: str) -> str:
    """Compute a readable SHA-256 fingerprint for out-of-band key verification."""
    raw = base64.b64decode(public_key_b64)
    digest_hex = hashlib.sha256(raw).hexdigest().upper()[:32]
    return " ".join(digest_hex[i : i + 4] for i in range(0, len(digest_hex), 4))


def _derive_wrap_key(password: str, salt_bytes: bytes) -> bytes:
    """Derive a key-wrapping AES-256 key from the user's password with domain separation."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        b"intrasocial-keywrap-v1:" + password.encode("utf-8"),
        salt_bytes,
        KEY_WRAP_ITERATIONS,
        dklen=32,
    )


def wrap_private_key(private_key_bytes: bytes, password: str) -> dict[str, str]:
    """Encrypt an X25519 private key client-side using a password-derived AES-256-GCM key."""
    wrap_salt = os.urandom(16)
    wrap_nonce = os.urandom(12)
    kek = _derive_wrap_key(password, wrap_salt)
    ciphertext = AESGCM(kek).encrypt(wrap_nonce, private_key_bytes, b"intrasocial-privkey-v1")
    return {
        "wrapped_private_key": base64.b64encode(ciphertext).decode("ascii"),
        "wrap_salt": base64.b64encode(wrap_salt).decode("ascii"),
        "wrap_nonce": base64.b64encode(wrap_nonce).decode("ascii"),
    }


def unwrap_private_key(
    wrapped_private_key_b64: str,
    wrap_salt_b64: str,
    wrap_nonce_b64: str,
    password: str,
) -> bytes:
    """Decrypt a user's wrapped X25519 private key in client memory."""
    try:
        ciphertext = base64.b64decode(wrapped_private_key_b64)
        wrap_salt = base64.b64decode(wrap_salt_b64)
        wrap_nonce = base64.b64decode(wrap_nonce_b64)
        kek = _derive_wrap_key(password, wrap_salt)
        return AESGCM(kek).decrypt(wrap_nonce, ciphertext, b"intrasocial-privkey-v1")
    except (InvalidTag, Exception) as exc:
        raise ValueError("Failed to unwrap private key with provided credentials.") from exc


def derive_conversation_key(
    my_private_key_bytes: bytes,
    peer_public_key_b64: str,
    user_a_id: int,
    user_b_id: int,
) -> bytes:
    """Derive a shared AES-256 key using X25519 ECDH and HKDF-SHA256."""
    priv = x25519.X25519PrivateKey.from_private_bytes(my_private_key_bytes)
    peer_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(peer_public_key_b64))
    shared_secret = priv.exchange(peer_pub)
    low_id, high_id = sorted((int(user_a_id), int(user_b_id)))
    info = f"intrasocial-e2ee-dm-v1|{low_id}:{high_id}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def encrypt_direct_message(
    plaintext: str,
    my_private_key_bytes: bytes,
    peer_public_key_b64: str,
    sender_id: int,
    recipient_id: int,
) -> dict[str, str]:
    """Encrypt a direct message with AES-256-GCM bound to sender and recipient IDs."""
    if not plaintext or not plaintext.strip():
        raise ValueError("Message content cannot be empty.")
    aes_key = derive_conversation_key(my_private_key_bytes, peer_public_key_b64, sender_id, recipient_id)
    nonce = os.urandom(12)
    aad = f"dm:v1:{sender_id}->{recipient_id}"
    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad.encode("utf-8"),
    )
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "aad": aad,
    }


def decrypt_direct_message(
    ciphertext_b64: str,
    nonce_b64: str,
    aad: str,
    my_private_key_bytes: bytes,
    peer_public_key_b64: str,
    sender_id: int,
    recipient_id: int,
) -> str:
    """Decrypt and authenticate an E2EE direct message."""
    expected_aad = f"dm:v1:{sender_id}->{recipient_id}"
    if aad != expected_aad:
        raise ValueError("Message AAD mismatch; integrity check failed.")
    try:
        aes_key = derive_conversation_key(
            my_private_key_bytes, peer_public_key_b64, sender_id, recipient_id
        )
        plaintext_bytes = AESGCM(aes_key).decrypt(
            base64.b64decode(nonce_b64),
            base64.b64decode(ciphertext_b64),
            aad.encode("utf-8"),
        )
        return plaintext_bytes.decode("utf-8")
    except (InvalidTag, Exception) as exc:
        raise ValueError("Unable to decrypt or verify message authenticity.") from exc
