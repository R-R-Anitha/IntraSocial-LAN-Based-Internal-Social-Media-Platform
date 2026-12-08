"""Python decorators for login authentication, RBAC, ownership checks, and auditing."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any

from intrasocial.models import User
from intrasocial.security.crypto import verify_access_token


class AuthenticationError(PermissionError):
    """Raised when a user fails authentication or presents an invalid token."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated user lacks required permissions."""


def _extract_token(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str | None:
    token = kwargs.get("token")
    if isinstance(token, str) and token.strip():
        return token.strip()
    auth_header = kwargs.get("authorization")
    if isinstance(auth_header, str) and auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    if len(args) >= 2 and isinstance(args[1], str):
        return args[1].strip()
    return None


def _resolve_user(service: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> User:
    existing_user = kwargs.get("current_user")
    if isinstance(existing_user, User):
        if not existing_user.is_active:
            raise AuthenticationError("User account is deactivated.")
        return existing_user

    token = _extract_token(args, kwargs)
    if not token:
        raise AuthenticationError("Authentication credentials are required.")

    try:
        claims = verify_access_token(token, service.settings.token_secret)
    except ValueError as exc:
        raise AuthenticationError(str(exc)) from exc

    user_id = int(claims["sub"])
    user = service.db.get_user_by_id(user_id)
    if user is None:
        raise AuthenticationError("Authenticated user no longer exists.")
    if not user.is_active:
        raise AuthenticationError("User account is deactivated.")
    return user


def _wrap_sync_or_async(
    func: Callable[..., Any],
    before: Callable[[Any, tuple[Any, ...], dict[str, Any]], None] | None = None,
    after: Callable[[Any, tuple[Any, ...], dict[str, Any], Any], None] | None = None,
) -> Callable[..., Any]:
    """Wrap either a synchronous or coroutine method with shared pre/post hooks."""
    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
            if before is not None:
                before(self, args, kwargs)
            result = await func(self, *args, **kwargs)
            if after is not None:
                after(self, args, kwargs, result)
            return result

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        if before is not None:
            before(self, args, kwargs)
        result = func(self, *args, **kwargs)
        if after is not None:
            after(self, args, kwargs, result)
        return result

    return sync_wrapper


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing valid token authentication and injecting current_user."""

    def _before(self: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
        kwargs["current_user"] = _resolve_user(self, (self, *args), kwargs)

    return _wrap_sync_or_async(func, before=_before)


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing role-based access control on authenticated calls."""
    normalized = {r.lower() for r in allowed_roles}

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        def _before(self: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            user = kwargs.get("current_user")
            if not isinstance(user, User):
                user = _resolve_user(self, (self, *args), kwargs)
                kwargs["current_user"] = user
            if user.role.value.lower() not in normalized:
                raise AuthorizationError(
                    f"Role '{user.role.value}' is not authorized for this action."
                )

        return _wrap_sync_or_async(func, before=_before)

    return decorator


def require_owner_or_admin(
    owner_resolver: Callable[..., int | None],
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator ensuring only the resource owner or an admin can run the operation."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        def _before(self: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            user = kwargs.get("current_user")
            if not isinstance(user, User):
                user = _resolve_user(self, (self, *args), kwargs)
                kwargs["current_user"] = user
            owner_id = owner_resolver(self, *args, **kwargs)
            if owner_id is None:
                raise LookupError("Requested resource was not found.")
            if not user.can_moderate(owner_id):
                raise AuthorizationError(
                    "Only the resource owner or an admin may perform this action."
                )

        return _wrap_sync_or_async(func, before=_before)

    return decorator


def audit_action(action_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording security and moderation events to the audit log."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        def _after(self: Any, _args: tuple[Any, ...], kwargs: dict[str, Any], result: Any) -> None:
            user = kwargs.get("current_user")
            if isinstance(user, User):
                self.db.add_audit_log(
                    actor_id=user.id,
                    actor_username=user.username,
                    action=action_name,
                    detail=_summarize_audit_detail(result, kwargs),
                )

        return _wrap_sync_or_async(func, after=_after)

    return decorator


def _summarize_audit_detail(result: Any, kwargs: dict[str, Any]) -> str:
    if isinstance(result, dict):
        if "id" in result:
            return f"resource_id={result['id']}"
        if "username" in result:
            return f"username={result['username']}"
    if "post_id" in kwargs:
        return f"post_id={kwargs['post_id']}"
    if "webhook_id" in kwargs:
        return f"webhook_id={kwargs['webhook_id']}"
    if "target_user_id" in kwargs:
        return f"target_user_id={kwargs['target_user_id']}"
    return "completed"
