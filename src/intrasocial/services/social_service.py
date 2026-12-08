"""Domain service coordinating OOP models, access-control decorators, and storage."""

from __future__ import annotations

import sqlite3
from typing import Any

from intrasocial.config import Settings
from intrasocial.models import Comment, Message, Post, Role, User
from intrasocial.security.crypto import (
    compute_key_fingerprint,
    create_access_token,
    generate_identity_keypair,
    hash_password,
    verify_password,
    wrap_private_key,
)
from intrasocial.security.decorators import (
    AuthenticationError,
    audit_action,
    require_auth,
    require_owner_or_admin,
    require_role,
)
from intrasocial.services.feed_generator import (
    stream_comments,
    stream_encrypted_messages,
    stream_feed_batches,
)
from intrasocial.storage.database import Database


def _resolve_post_owner(service: SocialService, *args: Any, **kwargs: Any) -> int | None:
    post_id = kwargs.get("post_id")
    if post_id is None and len(args) >= 1:
        post_id = args[0]
    if post_id is None:
        return None
    post = service.db.get_post_by_id(int(post_id))
    return post.author_id if post else None


class SocialService:
    """Application service protected by authentication and RBAC decorators."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def register_user(
        self,
        *,
        username: str,
        display_name: str,
        password: str,
        department: str = "General",
        bio: str = "",
        public_key: str | None = None,
        wrapped_private_key: str | None = None,
        wrap_salt: str | None = None,
        wrap_nonce: str | None = None,
    ) -> dict[str, Any]:
        """Register a new user. The very first registered user is assigned admin role."""
        salt_b64, pwd_hash_b64 = hash_password(password)

        # Support client-generated E2EE keypairs or generate and wrap on first registration
        if public_key and wrapped_private_key and wrap_salt and wrap_nonce:
            pub_b64 = public_key
            fingerprint = compute_key_fingerprint(pub_b64)
            wrapped = {
                "wrapped_private_key": wrapped_private_key,
                "wrap_salt": wrap_salt,
                "wrap_nonce": wrap_nonce,
            }
        else:
            priv_bytes, pub_b64, fingerprint = generate_identity_keypair()
            wrapped = wrap_private_key(priv_bytes, password)

        role = Role.ADMIN if self.db.count_users() == 0 else Role.MEMBER
        try:
            user = self.db.create_user(
                username=username,
                display_name=display_name,
                department=department,
                role=role,
                bio=bio,
                password_salt=salt_b64,
                password_hash=pwd_hash_b64,
                public_key=pub_b64,
                key_fingerprint=fingerprint,
                wrapped_private_key=wrapped["wrapped_private_key"],
                wrap_salt=wrapped["wrap_salt"],
                wrap_nonce=wrapped["wrap_nonce"],
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Username is already registered.") from exc

        assert user.id is not None
        self.db.add_audit_log(
            actor_id=user.id,
            actor_username=user.username,
            action="auth.register",
            detail=f"role={user.role.value}",
        )
        token = create_access_token(
            user.id,
            user.username,
            user.role.value,
            self.settings.token_secret,
            self.settings.token_ttl_seconds,
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": user.to_public_dict(),
            "key_bundle": {
                "public_key": user.public_key,
                "key_fingerprint": user.key_fingerprint,
                "wrapped_private_key": wrapped["wrapped_private_key"],
                "wrap_salt": wrapped["wrap_salt"],
                "wrap_nonce": wrapped["wrap_nonce"],
            },
        }

    def login_user(self, *, username: str, password: str) -> dict[str, Any]:
        """Authenticate credentials and return bearer token plus wrapped E2EE key bundle."""
        record = self.db.get_user_auth_record(username)
        if not record:
            raise AuthenticationError("Invalid username or password.")
        user: User = record["user"]
        if not user.is_active:
            raise AuthenticationError("User account is deactivated.")
        if not verify_password(password, record["password_salt"], record["password_hash"]):
            raise AuthenticationError("Invalid username or password.")

        assert user.id is not None
        self.db.add_audit_log(
            actor_id=user.id,
            actor_username=user.username,
            action="auth.login",
            detail="success",
        )
        token = create_access_token(
            user.id,
            user.username,
            user.role.value,
            self.settings.token_secret,
            self.settings.token_ttl_seconds,
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": user.to_public_dict(),
            "key_bundle": {
                "public_key": user.public_key,
                "key_fingerprint": user.key_fingerprint,
                "wrapped_private_key": record["wrapped_private_key"],
                "wrap_salt": record["wrap_salt"],
                "wrap_nonce": record["wrap_nonce"],
            },
        }

    @require_auth
    def get_current_profile(self, *, token: str | None = None, current_user: User | None = None) -> dict[str, Any]:
        assert current_user is not None
        assert current_user.id is not None
        profile = current_user.to_public_dict()
        profile["unread_messages"] = self.db.count_unread_messages(current_user.id)
        return profile

    @require_auth
    @audit_action("user.profile_update")
    def update_profile(
        self,
        *,
        token: str | None = None,
        current_user: User | None = None,
        display_name: str | None = None,
        department: str | None = None,
        bio: str | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None and current_user.id is not None
        updated = self.db.update_user_profile(
            current_user.id,
            display_name=display_name,
            department=department,
            bio=bio,
        )
        if updated is None:
            raise LookupError("User not found.")
        return updated.to_public_dict()

    @require_auth
    def list_directory(self, *, token: str | None = None, current_user: User | None = None) -> list[dict[str, Any]]:
        return [u.to_public_dict() for u in self.db.list_users()]

    @require_auth
    def get_user_public_key(
        self, target_user_id: int, *, token: str | None = None, current_user: User | None = None
    ) -> dict[str, Any]:
        user = self.db.get_user_by_id(target_user_id)
        if user is None:
            raise LookupError("Target user not found.")
        return {
            "user_id": user.id,
            "username": user.username,
            "display_name": user.display_name,
            "public_key": user.public_key,
            "key_fingerprint": user.key_fingerprint,
        }

    @require_auth
    @require_role("admin")
    @audit_action("user.role_change")
    def update_user_role(
        self,
        *,
        target_user_id: int,
        new_role: str,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        role = Role(new_role.lower())
        updated = self.db.set_user_role(target_user_id, role)
        if updated is None:
            raise LookupError("Target user not found.")
        return updated.to_public_dict()

    @require_auth
    @audit_action("post.create")
    def create_post(
        self,
        *,
        title: str,
        content: str,
        tags: list[str] | None = None,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None
        post: Post = self.db.create_post(
            author=current_user,
            title=title,
            content=content,
            tags=tags or [],
        )
        return post.to_dict()

    @require_auth
    def get_feed_page(
        self,
        *,
        cursor: int | None = None,
        limit: int = 10,
        tag: str | None = None,
        search_query: str | None = None,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None
        bounded_limit = max(1, min(limit, self.settings.max_page_size))
        generator = stream_feed_batches(
            self.db,
            viewer_id=current_user.id,
            batch_size=bounded_limit,
            start_cursor=cursor,
            tag=tag,
            search_query=search_query,
        )
        batch = next(generator, {"items": [], "next_cursor": None, "has_more": False})
        return {
            "items": [post.to_dict() for post in batch["items"]],
            "next_cursor": batch["next_cursor"],
            "has_more": batch["has_more"],
        }

    @require_auth
    @require_owner_or_admin(_resolve_post_owner)
    @audit_action("post.delete")
    def delete_post(
        self,
        post_id: int,
        *,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        deleted = self.db.delete_post(post_id)
        if not deleted:
            raise LookupError("Post not found.")
        return {"deleted": True, "id": post_id}

    @require_auth
    def toggle_like(
        self,
        post_id: int,
        *,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None and current_user.id is not None
        result = self.db.toggle_post_like(post_id, current_user.id)
        if result is None:
            raise LookupError("Post not found.")
        return result

    @require_auth
    @audit_action("comment.create")
    def add_comment(
        self,
        *,
        post_id: int,
        content: str,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None
        if self.db.get_post_by_id(post_id) is None:
            raise LookupError("Post not found.")
        comment: Comment = self.db.create_comment(
            post_id=post_id, author=current_user, content=content
        )
        return comment.to_dict()

    @require_auth
    def list_comments(
        self,
        *,
        post_id: int,
        limit: int = 50,
        token: str | None = None,
        current_user: User | None = None,
    ) -> list[dict[str, Any]]:
        if self.db.get_post_by_id(post_id) is None:
            raise LookupError("Post not found.")
        comments_iter = stream_comments(self.db, post_id=post_id, batch_size=min(limit, 50))
        results: list[dict[str, Any]] = []
        for idx, comment in enumerate(comments_iter):
            if idx >= limit:
                break
            results.append(comment.to_dict())
        return results

    @require_auth
    def send_encrypted_message(
        self,
        *,
        recipient_id: int,
        ciphertext: str,
        nonce: str,
        aad: str,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None
        recipient = self.db.get_user_by_id(recipient_id)
        if recipient is None or not recipient.is_active:
            raise LookupError("Recipient user was not found.")
        msg: Message = self.db.create_message(
            sender=current_user,
            recipient=recipient,
            ciphertext=ciphertext,
            nonce=nonce,
            aad=aad,
            sender_public_key=current_user.public_key,
        )
        return msg.to_dict()

    @require_auth
    def list_conversations(
        self, *, token: str | None = None, current_user: User | None = None
    ) -> list[dict[str, Any]]:
        assert current_user is not None and current_user.id is not None
        return self.db.list_conversations_summary(current_user.id)

    @require_auth
    def get_encrypted_thread(
        self,
        *,
        peer_id: int,
        limit: int = 100,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None and current_user.id is not None
        peer = self.db.get_user_by_id(peer_id)
        if peer is None:
            raise LookupError("Peer user not found.")
        msg_iter = stream_encrypted_messages(
            self.db,
            user_id=current_user.id,
            peer_id=peer_id,
            batch_size=min(limit, 50),
        )
        items: list[dict[str, Any]] = []
        for idx, msg in enumerate(msg_iter):
            if idx >= limit:
                break
            items.append(msg.to_dict())
        return {
            "peer": peer.to_public_dict(),
            "messages": items,
        }

    @require_auth
    @require_role("admin")
    @audit_action("webhook.create")
    def create_webhook(
        self,
        *,
        name: str,
        target_url: str,
        event_type: str = "post.created",
        secret_header: str = "",
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None and current_user.id is not None
        if not (target_url.startswith("http://") or target_url.startswith("https://")):
            raise ValueError("Webhook target URL must start with http:// or https://.")
        return self.db.create_webhook(
            name=name,
            target_url=target_url,
            event_type=event_type,
            secret_header=secret_header,
            created_by=current_user.id,
        )

    @require_auth
    def list_webhooks(
        self, *, token: str | None = None, current_user: User | None = None
    ) -> list[dict[str, Any]]:
        hooks = self.db.list_webhooks()
        return [
            {
                "id": h["id"],
                "name": h["name"],
                "target_url": h["target_url"],
                "event_type": h["event_type"],
                "has_secret": bool(h["secret_header"]),
                "is_active": h["is_active"],
                "created_by": h["created_by"],
                "created_at": h["created_at"],
            }
            for h in hooks
        ]

    @require_auth
    @require_role("admin")
    @audit_action("webhook.delete")
    def delete_webhook(
        self,
        *,
        webhook_id: int,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        if not self.db.delete_webhook(webhook_id):
            raise LookupError("Webhook not found.")
        return {"deleted": True, "id": webhook_id}

    @require_auth
    @require_role("admin")
    @audit_action("webhook.test")
    async def test_webhooks(
        self,
        *,
        token: str | None = None,
        current_user: User | None = None,
    ) -> dict[str, Any]:
        assert current_user is not None
        from intrasocial.services.async_client import dispatch_webhooks_async

        hooks = self.db.list_webhooks(active_only=True)
        results = await dispatch_webhooks_async(
            hooks,
            "post.created",
            {"test": True, "triggered_by": current_user.username},
        )
        return {"dispatched": len(results), "results": results}

    @require_auth
    @require_role("admin")
    def list_audit_logs(
        self,
        *,
        limit: int = 50,
        token: str | None = None,
        current_user: User | None = None,
    ) -> list[dict[str, Any]]:
        return self.db.list_audit_logs(limit=min(limit, 200))
