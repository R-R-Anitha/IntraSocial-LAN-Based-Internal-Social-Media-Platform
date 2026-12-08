"""Tests for OOP domain models and authentication/RBAC decorators."""

from __future__ import annotations

import pytest

from intrasocial.config import Settings
from intrasocial.models import Comment, Message, Post, Role, User
from intrasocial.security.decorators import AuthenticationError, AuthorizationError
from intrasocial.services.social_service import SocialService
from intrasocial.storage.database import Database


def _make_service(tmp_path) -> SocialService:
    settings = Settings(
        db_path=tmp_path / "test.db",
        token_secret="test-secret-key-for-unit-tests",
        token_ttl_seconds=3600,
        api_host="127.0.0.1",
        api_port=8000,
        ui_host="127.0.0.1",
        ui_port=8501,
        api_base_url="http://127.0.0.1:8000",
        default_page_size=10,
        max_page_size=50,
    )
    return SocialService(Database(settings.db_path), settings)


def test_oop_models_validation_and_serialization() -> None:
    user = User(id=1, username="Alice.Smith", display_name="Alice Smith", role=Role.MEMBER)
    assert user.username == "alice.smith"
    assert not user.is_admin()
    assert user.can_moderate(1)
    assert not user.can_moderate(2)
    assert "password_hash" not in user.to_public_dict()

    post = Post(
        id=10,
        author_id=1,
        author_username="alice.smith",
        author_display_name="Alice Smith",
        title="Release Notes",
        content="Deployment completed on LAN node.",
        tags=["Release!", "Engineering", "release"],
    )
    assert post.tags == ["release", "engineering"]

    comment = Comment(
        id=5,
        post_id=10,
        author_id=1,
        author_username="alice.smith",
        author_display_name="Alice Smith",
        content="Verified.",
    )
    assert comment.to_dict()["content"] == "Verified."

    with pytest.raises(ValueError):
        Message(
            id=None,
            sender_id=1,
            recipient_id=1,
            ciphertext="abc",
            nonce="def",
            aad="dm:v1:1->1",
            sender_public_key="pub",
        )


def test_decorators_enforce_auth_rbac_and_ownership(tmp_path) -> None:
    svc = _make_service(tmp_path)
    admin_reg = svc.register_user(
        username="admin_user",
        display_name="Admin User",
        password="Password123!",
    )
    member_reg = svc.register_user(
        username="member_user",
        display_name="Member User",
        password="Password123!",
    )

    admin_token = admin_reg["access_token"]
    member_token = member_reg["access_token"]

    assert admin_reg["user"]["role"] == "admin"
    assert member_reg["user"]["role"] == "member"

    # @require_auth blocks missing or forged tokens
    with pytest.raises(AuthenticationError):
        svc.create_post(title="Unauthorized", content="Should fail", token=None)
    with pytest.raises(AuthenticationError):
        svc.create_post(title="Forged", content="Should fail", token="bad.token.value")

    # Member creates a post
    post = svc.create_post(
        title="Team Update", content="API is online.", tags=["ops"], token=member_token
    )
    assert post["author_username"] == "member_user"

    # @require_role("admin") blocks member from audit logs and webhook creation
    with pytest.raises(AuthorizationError):
        svc.list_audit_logs(token=member_token)
    with pytest.raises(AuthorizationError):
        svc.create_webhook(
            name="Hook",
            target_url="http://127.0.0.1:9999/hook",
            token=member_token,
        )

    # Admin can read audit logs and delete member's post via @require_owner_or_admin
    logs = svc.list_audit_logs(token=admin_token)
    assert any(entry["action"] == "post.create" for entry in logs)

    # Another member cannot delete someone else's post
    other_reg = svc.register_user(
        username="other_member",
        display_name="Other Member",
        password="Password123!",
    )
    with pytest.raises(AuthorizationError):
        svc.delete_post(post["id"], token=other_reg["access_token"])

    # Admin can delete it
    deleted = svc.delete_post(post["id"], token=admin_token)
    assert deleted["deleted"] is True


def test_async_owner_or_admin_decorator(tmp_path) -> None:
    import asyncio
    from intrasocial.security.decorators import require_auth, require_owner_or_admin

    svc = _make_service(tmp_path)
    admin_reg = svc.register_user(
        username="async_admin", display_name="Async Admin", password="Password123!"
    )
    member_reg = svc.register_user(
        username="async_member", display_name="Async Member", password="Password123!"
    )

    class AsyncResourceService:
        def __init__(self, base: SocialService) -> None:
            self.db = base.db
            self.settings = base.settings

        @require_auth
        @require_owner_or_admin(lambda self, owner_id, **kw: owner_id)
        async def edit_item(self, owner_id: int, *, token: str | None = None, current_user=None) -> str:
            return f"edited-by-{current_user.username}"

    async_svc = AsyncResourceService(svc)

    async def _run() -> None:
        res = await async_svc.edit_item(
            member_reg["user"]["id"], token=member_reg["access_token"]
        )
        assert res == "edited-by-async_member"

        with pytest.raises(AuthorizationError):
            await async_svc.edit_item(
                admin_reg["user"]["id"], token=member_reg["access_token"]
            )

    asyncio.run(_run())
