"""End-to-end REST API, E2EE message flow, and Async I/O concurrency tests."""

from __future__ import annotations

import asyncio

import httpx

from intrasocial.api.app import create_app
from intrasocial.config import Settings
from intrasocial.security.crypto import (
    decrypt_direct_message,
    encrypt_direct_message,
    unwrap_private_key,
)
from intrasocial.services.async_client import AsyncIntraSocialClient, dispatch_webhooks_async


def _test_settings(tmp_path) -> Settings:
    return Settings(
        db_path=tmp_path / "api_test.db",
        token_secret="api-integration-secret",
        token_ttl_seconds=3600,
        api_host="127.0.0.1",
        api_port=8000,
        ui_host="127.0.0.1",
        ui_port=8501,
        api_base_url="http://testserver",
        default_page_size=10,
        max_page_size=50,
    )


def test_end_to_end_api_posts_comments_and_e2ee_messages(tmp_path) -> None:
    app = create_app(_test_settings(tmp_path))

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Health
            health = await client.get("/api/v1/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            # Register Alice (admin) and Bob (member)
            alice_res = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "alice",
                    "display_name": "Alice Admin",
                    "password": "AlicePassword1!",
                    "department": "Platform",
                },
            )
            assert alice_res.status_code == 201
            alice_data = alice_res.json()

            bob_res = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "bob",
                    "display_name": "Bob Engineer",
                    "password": "BobPassword1!",
                    "department": "Backend",
                },
            )
            assert bob_res.status_code == 201
            bob_data = bob_res.json()

            alice_headers = {"Authorization": f"Bearer {alice_data['access_token']}"}
            bob_headers = {"Authorization": f"Bearer {bob_data['access_token']}"}

            # Concurrent Async I/O reads
            me_resp, feed_resp, users_resp = await asyncio.gather(
                client.get("/api/v1/users/me", headers=alice_headers),
                client.get("/api/v1/posts", headers=alice_headers),
                client.get("/api/v1/users", headers=alice_headers),
            )
            assert me_resp.status_code == 200
            assert feed_resp.status_code == 200
            assert len(users_resp.json()) == 2

            # Alice creates a post, Bob likes & comments
            post_resp = await client.post(
                "/api/v1/posts",
                headers=alice_headers,
                json={"title": "LAN Maintenance", "content": "Window at 18:00.", "tags": ["infra"]},
            )
            assert post_resp.status_code == 201
            post_id = post_resp.json()["id"]

            like_resp = await client.post(f"/api/v1/posts/{post_id}/like", headers=bob_headers)
            assert like_resp.status_code == 200
            assert like_resp.json()["likes_count"] == 1

            comment_resp = await client.post(
                f"/api/v1/posts/{post_id}/comments",
                headers=bob_headers,
                json={"content": "Acknowledged, ready for rollover."},
            )
            assert comment_resp.status_code == 201

            # E2EE Direct Message from Alice -> Bob
            alice_priv = unwrap_private_key(
                alice_data["key_bundle"]["wrapped_private_key"],
                alice_data["key_bundle"]["wrap_salt"],
                alice_data["key_bundle"]["wrap_nonce"],
                "AlicePassword1!",
            )
            bob_priv = unwrap_private_key(
                bob_data["key_bundle"]["wrapped_private_key"],
                bob_data["key_bundle"]["wrap_salt"],
                bob_data["key_bundle"]["wrap_nonce"],
                "BobPassword1!",
            )
            encrypted = encrypt_direct_message(
                "Root SSH cert updated on rack 3.",
                alice_priv,
                bob_data["user"]["public_key"],
                alice_data["user"]["id"],
                bob_data["user"]["id"],
            )
            send_dm = await client.post(
                "/api/v1/messages",
                headers=alice_headers,
                json={
                    "recipient_id": bob_data["user"]["id"],
                    "ciphertext": encrypted["ciphertext"],
                    "nonce": encrypted["nonce"],
                    "aad": encrypted["aad"],
                },
            )
            assert send_dm.status_code == 201
            # Server stores ciphertext only
            assert "Root SSH cert" not in str(send_dm.json())

            thread_resp = await client.get(
                f"/api/v1/messages/thread/{alice_data['user']['id']}",
                headers=bob_headers,
            )
            assert thread_resp.status_code == 200
            msg = thread_resp.json()["messages"][0]
            plaintext = decrypt_direct_message(
                msg["ciphertext"],
                msg["nonce"],
                msg["aad"],
                bob_priv,
                thread_resp.json()["peer"]["public_key"],
                msg["sender_id"],
                msg["recipient_id"],
            )
            assert plaintext == "Root SSH cert updated on rack 3."

            # Negative login cases
            bad_pw = await client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "WrongPassword!"},
            )
            assert bad_pw.status_code == 401
            unknown_user = await client.post(
                "/api/v1/auth/login",
                json={"username": "nobody", "password": "Password123!"},
            )
            assert unknown_user.status_code == 401

            # Profile update and RBAC role update
            patch_me = await client.patch(
                "/api/v1/users/me",
                headers=bob_headers,
                json={"bio": "Distributed systems"},
            )
            assert patch_me.status_code == 200
            assert patch_me.json()["bio"] == "Distributed systems"

            forbidden_role = await client.patch(
                f"/api/v1/users/{alice_data['user']['id']}/role",
                headers=bob_headers,
                json={"role": "member"},
            )
            assert forbidden_role.status_code == 403

            # Non-owner cannot delete Alice's post; Alice can delete it
            forbidden_del = await client.delete(f"/api/v1/posts/{post_id}", headers=bob_headers)
            assert forbidden_del.status_code == 403
            ok_del = await client.delete(f"/api/v1/posts/{post_id}", headers=alice_headers)
            assert ok_del.status_code == 200

            # Webhook test route enforces admin role and writes audit log
            forbidden_hook_test = await client.post(
                "/api/v1/integrations/webhooks/test", headers=bob_headers
            )
            assert forbidden_hook_test.status_code == 403
            ok_hook_test = await client.post(
                "/api/v1/integrations/webhooks/test", headers=alice_headers
            )
            assert ok_hook_test.status_code == 200
            assert ok_hook_test.json()["dispatched"] == 0
            logs_resp = await client.get("/api/v1/audit-logs", headers=alice_headers)
            assert logs_resp.status_code == 200
            assert any(entry["action"] == "webhook.test" for entry in logs_resp.json())

    asyncio.run(_run())


def test_async_webhook_dispatcher_handles_concurrent_targets() -> None:
    async def _run() -> None:
        hooks = [
            {
                "id": 1,
                "name": "Unreachable Hook",
                "target_url": "http://127.0.0.1:59999/hook",
                "event_type": "post.created",
                "secret_header": "s3cr3t",
                "is_active": True,
            },
            {
                "id": 2,
                "name": "Inactive Hook",
                "target_url": "http://127.0.0.1:59998/hook",
                "event_type": "post.created",
                "secret_header": "",
                "is_active": False,
            },
        ]
        results = await dispatch_webhooks_async(
            hooks, "post.created", {"id": 1}, timeout_seconds=0.5
        )
        assert len(results) == 1
        assert results[0]["webhook_id"] == 1
        assert results[0]["ok"] is False

    asyncio.run(_run())
    assert AsyncIntraSocialClient("http://127.0.0.1:8000", token="abc").token == "abc"
