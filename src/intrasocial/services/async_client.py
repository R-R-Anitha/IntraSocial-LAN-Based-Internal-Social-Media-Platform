"""Async I/O clients for concurrent REST API fetching and webhook dispatching."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from intrasocial.models import utc_now_iso


async def dispatch_webhooks_async(
    webhooks: list[dict[str, Any]],
    event_type: str,
    payload: dict[str, Any],
    timeout_seconds: float = 4.0,
) -> list[dict[str, Any]]:
    """Concurrently send event payloads to active external LAN webhook endpoints."""
    matching = [w for w in webhooks if w.get("is_active") and w.get("event_type") in (event_type, "*")]
    if not matching:
        return []

    envelope = {
        "event": event_type,
        "timestamp": utc_now_iso(),
        "data": payload,
    }

    async with httpx.AsyncClient(timeout=timeout_seconds) as client:

        async def _post_one(hook: dict[str, Any]) -> dict[str, Any]:
            headers = {"Content-Type": "application/json", "X-IntraSocial-Event": event_type}
            if hook.get("secret_header"):
                headers["X-IntraSocial-Secret"] = hook["secret_header"]
            try:
                resp = await client.post(hook["target_url"], json=envelope, headers=headers)
                return {
                    "webhook_id": hook["id"],
                    "name": hook["name"],
                    "target_url": hook["target_url"],
                    "status_code": resp.status_code,
                    "ok": 200 <= resp.status_code < 300,
                }
            except Exception as exc:
                return {
                    "webhook_id": hook["id"],
                    "name": hook["name"],
                    "target_url": hook["target_url"],
                    "status_code": None,
                    "ok": False,
                    "error": str(exc),
                }

        results = await asyncio.gather(*(_post_one(h) for h in matching))
        return list(results)


class AsyncIntraSocialClient:
    """Async I/O REST client used by the Streamlit UI to fetch endpoints concurrently."""

    def __init__(self, base_url: str, token: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> Any:
        resp = await client.get(f"{self.base_url}{path}", headers=self._headers(), params=params)
        resp.raise_for_status()
        return resp.json()

    async def _post(self, client: httpx.AsyncClient, path: str, payload: dict[str, Any]) -> Any:
        resp = await client.post(f"{self.base_url}{path}", headers=self._headers(), json=payload)
        resp.raise_for_status()
        return resp.json()

    async def fetch_workspace_snapshot(
        self,
        *,
        limit: int = 10,
        tag: str | None = None,
        search_query: str | None = None,
    ) -> dict[str, Any]:
        """Concurrently fetch profile, feed page, conversations, and health over Async I/O."""
        feed_params: dict[str, Any] = {"limit": limit}
        if tag:
            feed_params["tag"] = tag
        if search_query:
            feed_params["q"] = search_query

        async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
            me_task = self._get(client, "/api/v1/users/me")
            feed_task = self._get(client, "/api/v1/posts", params=feed_params)
            convs_task = self._get(client, "/api/v1/messages/conversations")
            users_task = self._get(client, "/api/v1/users")
            health_task = self._get(client, "/api/v1/health")

            me, feed, conversations, users, health = await asyncio.gather(
                me_task, feed_task, convs_task, users_task, health_task
            )
            return {
                "me": me,
                "feed": feed,
                "conversations": conversations,
                "users": users,
                "health": health,
            }

    async def fetch_post_with_comments(self, post_id: int) -> dict[str, Any]:
        """Concurrently fetch comments and current user list for a post."""
        async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
            comments = await self._get(client, f"/api/v1/posts/{post_id}/comments")
            return {"post_id": post_id, "comments": comments}


def run_async(coro: Any) -> Any:
    """Execute an async coroutine safely from synchronous Streamlit script threads."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Fallback when called inside an active event loop (e.g. certain test runners)
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
