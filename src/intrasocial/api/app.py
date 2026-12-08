"""FastAPI REST API for IntraSocial."""

from __future__ import annotations

from typing import Any

from fastapi import BackgroundTasks, FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from intrasocial import __version__
from intrasocial.config import Settings, get_lan_ip, get_settings
from intrasocial.security.decorators import AuthenticationError, AuthorizationError
from intrasocial.services.async_client import dispatch_webhooks_async
from intrasocial.services.social_service import SocialService
from intrasocial.storage.database import Database


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    display_name: str = Field(..., min_length=1, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)
    department: str = Field(default="General", max_length=60)
    bio: str = Field(default="", max_length=300)
    public_key: str | None = None
    wrapped_private_key: str | None = None
    wrap_salt: str | None = None
    wrap_nonce: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    department: str | None = Field(default=None, max_length=60)
    bio: str | None = Field(default=None, max_length=300)


class RoleUpdateRequest(BaseModel):
    role: str


class PostCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    tags: list[str] = Field(default_factory=list)


class CommentCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1500)


class EncryptedMessageRequest(BaseModel):
    recipient_id: int
    ciphertext: str
    nonce: str
    aad: str


class WebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    target_url: str = Field(..., min_length=8, max_length=400)
    event_type: str = Field(default="post.created", max_length=60)
    secret_header: str = Field(default="", max_length=200)


def _extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI REST application."""
    resolved_settings = settings or get_settings()
    db = Database(resolved_settings.db_path)
    service = SocialService(db, resolved_settings)

    app = FastAPI(
        title="IntraSocial REST API",
        description="LAN-based internal social media platform with E2EE direct messaging.",
        version=__version__,
    )
    app.state.db = db
    app.state.service = service
    app.state.settings = resolved_settings

    @app.exception_handler(AuthenticationError)
    async def auth_error_handler(_: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.exception_handler(AuthorizationError)
    async def authz_error_handler(_: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(LookupError)
    async def not_found_handler(_: Request, exc: LookupError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def value_error_handler(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "lan_ip": get_lan_ip(),
            "api_port": resolved_settings.api_port,
            "ui_port": resolved_settings.ui_port,
            "users_count": db.count_users(),
        }

    @app.post("/api/v1/auth/register", status_code=201)
    async def register(payload: RegisterRequest) -> dict[str, Any]:
        return service.register_user(
            username=payload.username,
            display_name=payload.display_name,
            password=payload.password,
            department=payload.department,
            bio=payload.bio,
            public_key=payload.public_key,
            wrapped_private_key=payload.wrapped_private_key,
            wrap_salt=payload.wrap_salt,
            wrap_nonce=payload.wrap_nonce,
        )

    @app.post("/api/v1/auth/login")
    async def login(payload: LoginRequest) -> dict[str, Any]:
        return service.login_user(username=payload.username, password=payload.password)

    @app.get("/api/v1/users/me")
    async def get_me(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        return service.get_current_profile(token=_extract_bearer(authorization))

    @app.patch("/api/v1/users/me")
    async def patch_me(
        payload: ProfileUpdateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.update_profile(
            token=_extract_bearer(authorization),
            display_name=payload.display_name,
            department=payload.department,
            bio=payload.bio,
        )

    @app.get("/api/v1/users")
    async def list_users(authorization: str | None = Header(default=None)) -> list[dict[str, Any]]:
        return service.list_directory(token=_extract_bearer(authorization))

    @app.get("/api/v1/users/{user_id}/public-key")
    async def get_public_key(
        user_id: int,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.get_user_public_key(user_id, token=_extract_bearer(authorization))

    @app.patch("/api/v1/users/{user_id}/role")
    async def set_role(
        user_id: int,
        payload: RoleUpdateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.update_user_role(
            target_user_id=user_id,
            new_role=payload.role,
            token=_extract_bearer(authorization),
        )

    @app.get("/api/v1/posts")
    async def list_posts(
        cursor: int | None = Query(default=None),
        limit: int = Query(default=10, ge=1, le=50),
        tag: str | None = Query(default=None),
        q: str | None = Query(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.get_feed_page(
            cursor=cursor,
            limit=limit,
            tag=tag,
            search_query=q,
            token=_extract_bearer(authorization),
        )

    @app.post("/api/v1/posts", status_code=201)
    async def create_post(
        payload: PostCreateRequest,
        background_tasks: BackgroundTasks,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        created = service.create_post(
            title=payload.title,
            content=payload.content,
            tags=payload.tags,
            token=_extract_bearer(authorization),
        )
        hooks = db.list_webhooks(event_type="post.created", active_only=True)
        if hooks:
            background_tasks.add_task(dispatch_webhooks_async, hooks, "post.created", created)
        return created

    @app.delete("/api/v1/posts/{post_id}")
    async def delete_post(
        post_id: int,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.delete_post(post_id, token=_extract_bearer(authorization))

    @app.post("/api/v1/posts/{post_id}/like")
    async def toggle_like(
        post_id: int,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.toggle_like(post_id, token=_extract_bearer(authorization))

    @app.get("/api/v1/posts/{post_id}/comments")
    async def list_comments(
        post_id: int,
        limit: int = Query(default=50, ge=1, le=100),
        authorization: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        return service.list_comments(
            post_id=post_id, limit=limit, token=_extract_bearer(authorization)
        )

    @app.post("/api/v1/posts/{post_id}/comments", status_code=201)
    async def add_comment(
        post_id: int,
        payload: CommentCreateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.add_comment(
            post_id=post_id,
            content=payload.content,
            token=_extract_bearer(authorization),
        )

    @app.post("/api/v1/messages", status_code=201)
    async def send_message(
        payload: EncryptedMessageRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.send_encrypted_message(
            recipient_id=payload.recipient_id,
            ciphertext=payload.ciphertext,
            nonce=payload.nonce,
            aad=payload.aad,
            token=_extract_bearer(authorization),
        )

    @app.get("/api/v1/messages/conversations")
    async def list_conversations(
        authorization: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        return service.list_conversations(token=_extract_bearer(authorization))

    @app.get("/api/v1/messages/thread/{peer_id}")
    async def get_thread(
        peer_id: int,
        limit: int = Query(default=100, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.get_encrypted_thread(
            peer_id=peer_id, limit=limit, token=_extract_bearer(authorization)
        )

    @app.get("/api/v1/integrations/webhooks")
    async def get_webhooks(
        authorization: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        return service.list_webhooks(token=_extract_bearer(authorization))

    @app.post("/api/v1/integrations/webhooks", status_code=201)
    async def create_webhook(
        payload: WebhookCreateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.create_webhook(
            name=payload.name,
            target_url=payload.target_url,
            event_type=payload.event_type,
            secret_header=payload.secret_header,
            token=_extract_bearer(authorization),
        )

    @app.delete("/api/v1/integrations/webhooks/{webhook_id}")
    async def delete_webhook(
        webhook_id: int,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return service.delete_webhook(
            webhook_id=webhook_id, token=_extract_bearer(authorization)
        )

    @app.post("/api/v1/integrations/webhooks/test")
    async def test_webhooks(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return await service.test_webhooks(token=_extract_bearer(authorization))

    @app.get("/api/v1/audit-logs")
    async def get_audit_logs(
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> list[dict[str, Any]]:
        return service.list_audit_logs(limit=limit, token=_extract_bearer(authorization))

    return app


app = create_app()
