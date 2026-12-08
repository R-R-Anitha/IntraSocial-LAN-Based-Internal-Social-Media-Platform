"""Object-oriented domain models for IntraSocial."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


class Role(str, Enum):
    """Supported access roles on the platform."""

    MEMBER = "member"
    ADMIN = "admin"


@dataclass
class User:
    """Represents an internal social network member and their E2EE identity."""

    id: int | None
    username: str
    display_name: str
    department: str = "General"
    role: Role = Role.MEMBER
    bio: str = ""
    public_key: str = ""
    key_fingerprint: str = ""
    is_active: bool = True
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        if not USERNAME_PATTERN.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, '.', '_', or '-'."
            )
        self.display_name = self.display_name.strip()
        if not self.display_name or len(self.display_name) > 80:
            raise ValueError("Display name must be between 1 and 80 characters.")
        self.department = (self.department or "General").strip()[:60]
        self.bio = (self.bio or "").strip()[:300]
        if isinstance(self.role, str):
            self.role = Role(self.role)

    def is_admin(self) -> bool:
        """Return True when the user holds administrative privileges."""
        return self.role == Role.ADMIN

    def can_moderate(self, owner_id: int) -> bool:
        """Return True when this user owns the resource or is an admin."""
        return self.is_admin() or (self.id is not None and self.id == owner_id)

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize public profile fields without exposing secrets."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "department": self.department,
            "role": self.role.value,
            "bio": self.bio,
            "public_key": self.public_key,
            "key_fingerprint": self.key_fingerprint,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }


@dataclass
class Post:
    """Represents an internal feed post."""

    id: int | None
    author_id: int
    author_username: str
    author_display_name: str
    title: str
    content: str
    tags: list[str] = field(default_factory=list)
    likes_count: int = 0
    comment_count: int = 0
    liked_by_me: bool = False
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        self.content = self.content.strip()
        if not self.title or len(self.title) > 140:
            raise ValueError("Post title must be between 1 and 140 characters.")
        if not self.content or len(self.content) > 4000:
            raise ValueError("Post content must be between 1 and 4000 characters.")
        normalized_tags: list[str] = []
        for tag in self.tags:
            cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", tag.strip().lower())
            if cleaned and cleaned not in normalized_tags:
                normalized_tags.append(cleaned[:24])
        self.tags = normalized_tags[:8]

    def to_dict(self) -> dict[str, Any]:
        """Serialize post data for REST API responses."""
        return {
            "id": self.id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "title": self.title,
            "content": self.content,
            "tags": list(self.tags),
            "likes_count": self.likes_count,
            "comment_count": self.comment_count,
            "liked_by_me": self.liked_by_me,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class Comment:
    """Represents a comment attached to a post."""

    id: int | None
    post_id: int
    author_id: int
    author_username: str
    author_display_name: str
    content: str
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        if not self.content or len(self.content) > 1500:
            raise ValueError("Comment must be between 1 and 1500 characters.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize comment data for REST API responses."""
        return {
            "id": self.id,
            "post_id": self.post_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "content": self.content,
            "created_at": self.created_at,
        }


@dataclass
class Message:
    """Represents an end-to-end encrypted direct message."""

    id: int | None
    sender_id: int
    recipient_id: int
    ciphertext: str
    nonce: str
    aad: str
    sender_public_key: str
    sender_username: str = ""
    recipient_username: str = ""
    is_read: bool = False
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if self.sender_id == self.recipient_id:
            raise ValueError("Sender and recipient must be different users.")
        if not self.ciphertext or not self.nonce or not self.aad or not self.sender_public_key:
            raise ValueError("Encrypted message requires ciphertext, nonce, aad, and sender_public_key.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize encrypted message envelope (never holds plaintext)."""
        return {
            "id": self.id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "sender_username": self.sender_username,
            "recipient_username": self.recipient_username,
            "ciphertext": self.ciphertext,
            "nonce": self.nonce,
            "aad": self.aad,
            "sender_public_key": self.sender_public_key,
            "is_read": self.is_read,
            "created_at": self.created_at,
        }
