"""Streamlit web application for IntraSocial (LAN Internal Social Platform)."""

from __future__ import annotations

import html
from typing import Any

import httpx
import streamlit as st

from intrasocial.config import get_lan_ip, get_settings
from intrasocial.security.crypto import (
    decrypt_direct_message,
    encrypt_direct_message,
    generate_identity_keypair,
    unwrap_private_key,
    wrap_private_key,
)
from intrasocial.services.async_client import AsyncIntraSocialClient, run_async
from intrasocial.ui.styles import CUSTOM_CSS

settings = get_settings()
API_URL = settings.api_base_url


def _format_timestamp(iso_str: str | None) -> str:
    if not iso_str:
        return ""
    return iso_str.replace("T", " ")[:19] + " UTC"


def _api_headers() -> dict[str, str]:
    token = st.session_state.get("token")
    if token:
        return {"Authorization": f"Bearer {token}"}
    return {}


def _api_request(
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    with httpx.Client(timeout=10.0, trust_env=False) as client:
        resp = client.request(
            method,
            f"{API_URL}{path}",
            headers=_api_headers(),
            json=json_body,
            params=params,
        )
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise RuntimeError(f"{resp.status_code}: {detail}")
        return resp.json()


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "token": None,
        "user": None,
        "private_key_bytes": None,
        "nav_section": "Feed",
        "feed_limit": settings.default_page_size,
        "feed_extra_items": [],
        "feed_extra_cursor": None,
        "feed_extra_has_more": False,
        "feed_filter_sig": ("", ""),
        "selected_peer_id": None,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _reset_feed_cursor() -> None:
    st.session_state["feed_extra_items"] = []
    st.session_state["feed_extra_cursor"] = None
    st.session_state["feed_extra_has_more"] = False


def _sign_out() -> None:
    st.session_state["token"] = None
    st.session_state["user"] = None
    st.session_state["private_key_bytes"] = None
    st.session_state["selected_peer_id"] = None
    _reset_feed_cursor()
    st.rerun()


def _render_auth_screen() -> None:
    lan_ip = get_lan_ip()
    st.markdown(
        f"""
        <div class="intra-header">
            <div class="intra-title">IntraSocial</div>
            <div class="intra-subtitle">
                LAN Internal Social Network | End-to-End Encrypted Direct Messaging |
                LAN URL: http://{lan_ip}:{settings.ui_port}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="e.g. alex.morgan")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In")
        if submitted:
            try:
                data = _api_request(
                    "POST",
                    "/api/v1/auth/login",
                    json_body={"username": username, "password": password},
                )
                bundle = data["key_bundle"]
                priv_bytes = unwrap_private_key(
                    bundle["wrapped_private_key"],
                    bundle["wrap_salt"],
                    bundle["wrap_nonce"],
                    password,
                )
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.session_state["private_key_bytes"] = priv_bytes
                st.rerun()
            except Exception as exc:
                st.error(f"Sign in failed: {exc}")

    with tab_register:
        st.caption(
            "An X25519 identity keypair is generated locally and wrapped with your password "
            "before upload. The first registered user receives Admin privileges."
        )
        with st.form("register_form"):
            reg_username = st.text_input("Username", placeholder="3-32 chars (letters, digits, ., _, -)")
            reg_display = st.text_input("Full Name", placeholder="Alex Morgan")
            reg_dept = st.text_input("Department", value="Engineering")
            reg_bio = st.text_area("Short Bio", max_chars=240)
            reg_password = st.text_input("Password (min 8 characters)", type="password")
            reg_confirm = st.text_input("Confirm Password", type="password")
            reg_submit = st.form_submit_button("Create Account")

        if reg_submit:
            if reg_password != reg_confirm:
                st.error("Passwords do not match.")
                return
            try:
                priv_bytes, pub_b64, _ = generate_identity_keypair()
                wrapped = wrap_private_key(priv_bytes, reg_password)
                data = _api_request(
                    "POST",
                    "/api/v1/auth/register",
                    json_body={
                        "username": reg_username,
                        "display_name": reg_display,
                        "department": reg_dept,
                        "bio": reg_bio,
                        "password": reg_password,
                        "public_key": pub_b64,
                        "wrapped_private_key": wrapped["wrapped_private_key"],
                        "wrap_salt": wrapped["wrap_salt"],
                        "wrap_nonce": wrapped["wrap_nonce"],
                    },
                )
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.session_state["private_key_bytes"] = priv_bytes
                st.rerun()
            except Exception as exc:
                st.error(f"Registration failed: {exc}")


def _render_feed_section(current_user: dict[str, Any], feed_data: dict[str, Any]) -> None:
    st.subheader("Team Feed")

    with st.expander("Create New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            title = st.text_input("Title", max_chars=140, placeholder="Brief summary of your update")
            content = st.text_area("Message", max_chars=4000, height=120)
            raw_tags = st.text_input("Tags (comma separated)", placeholder="release, engineering, ops")
            publish = st.form_submit_button("Publish Post")
        if publish:
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
            try:
                _api_request(
                    "POST",
                    "/api/v1/posts",
                    json_body={"title": title, "content": content, "tags": tags},
                )
                st.success("Post published.")
                _reset_feed_cursor()
                st.rerun()
            except Exception as exc:
                st.error(f"Could not publish post: {exc}")

    col_q, col_tag, col_refresh = st.columns([3, 2, 1])
    with col_q:
        search_q = st.text_input("Search posts", key="feed_search", placeholder="Keyword or username")
    with col_tag:
        tag_filter = st.text_input("Filter by tag", key="feed_tag", placeholder="e.g. engineering")
    with col_refresh:
        st.write("")
        st.write("")
        if st.button("Refresh", key="feed_refresh"):
            _reset_feed_cursor()
            st.rerun()

    filter_sig = (search_q.strip(), tag_filter.strip())
    if st.session_state.get("feed_filter_sig") != filter_sig:
        st.session_state["feed_filter_sig"] = filter_sig
        _reset_feed_cursor()

    # If filters are active, fetch filtered first page using cursor generator endpoint
    if search_q or tag_filter:
        try:
            feed_data = _api_request(
                "GET",
                "/api/v1/posts",
                params={
                    "limit": settings.default_page_size,
                    "q": search_q or None,
                    "tag": tag_filter or None,
                },
            )
        except Exception as exc:
            st.error(f"Failed to filter feed: {exc}")
            return

    first_items = feed_data.get("items", [])
    seen_ids = {p["id"] for p in first_items}
    extra_items = [
        p for p in st.session_state.get("feed_extra_items", []) if p["id"] not in seen_ids
    ]
    posts = first_items + extra_items
    has_more = (
        st.session_state["feed_extra_has_more"]
        if st.session_state.get("feed_extra_items")
        else feed_data.get("has_more", False)
    )
    next_cursor = (
        st.session_state["feed_extra_cursor"]
        if st.session_state.get("feed_extra_items")
        else feed_data.get("next_cursor")
    )
    if not posts:
        st.info("No posts match the current view. Publish the first update above.")
        return

    for post in posts:
        tags_html = "".join(
            f'<span class="intra-tag">#{html.escape(tag)}</span>' for tag in post.get("tags", [])
        )
        st.markdown(
            f"""
            <div class="intra-card">
                <div class="intra-card-meta">
                    <strong>{html.escape(post['author_display_name'])}</strong>
                    (@{html.escape(post['author_username'])}) &middot;
                    {_format_timestamp(post['created_at'])}
                </div>
                <div class="intra-card-title">{html.escape(post['title'])}</div>
                <div class="intra-card-body">{html.escape(post['content'])}</div>
                <div>{tags_html}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        is_owner_or_admin = (
            current_user["id"] == post["author_id"] or current_user["role"] == "admin"
        )
        btn_cols = st.columns([2, 2, 1] if is_owner_or_admin else [2, 3])
        with btn_cols[0]:
            like_label = (
                f"Liked ({post['likes_count']})"
                if post.get("liked_by_me")
                else f"Like ({post['likes_count']})"
            )
            if st.button(like_label, key=f"like_{post['id']}"):
                try:
                    like_res = _api_request("POST", f"/api/v1/posts/{post['id']}/like")
                    for item in st.session_state.get("feed_extra_items", []):
                        if item["id"] == post["id"]:
                            item["liked_by_me"] = like_res["liked"]
                            item["likes_count"] = like_res["likes_count"]
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        with btn_cols[1]:
            with st.expander(f"Comments ({post['comment_count']})", expanded=False):
                try:
                    comments = _api_request("GET", f"/api/v1/posts/{post['id']}/comments")
                except Exception as exc:
                    comments = []
                    st.error(f"Could not load comments: {exc}")

                for c in comments:
                    st.markdown(
                        f"""
                        <div class="intra-msg-row">
                            <div class="intra-card-meta">
                                <strong>{html.escape(c['author_display_name'])}</strong>
                                (@{html.escape(c['author_username'])}) &middot;
                                {_format_timestamp(c['created_at'])}
                            </div>
                            <div class="intra-card-body">{html.escape(c['content'])}</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                with st.form(f"comment_form_{post['id']}", clear_on_submit=True):
                    comment_text = st.text_input("Add a comment", max_chars=1500)
                    send_comment = st.form_submit_button("Post Comment")
                if send_comment:
                    try:
                        _api_request(
                            "POST",
                            f"/api/v1/posts/{post['id']}/comments",
                            json_body={"content": comment_text},
                        )
                        for item in st.session_state.get("feed_extra_items", []):
                            if item["id"] == post["id"]:
                                item["comment_count"] = int(item.get("comment_count", 0)) + 1
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

        if is_owner_or_admin:
            with btn_cols[2]:
                if st.button("Delete", key=f"del_post_{post['id']}"):
                    try:
                        _api_request("DELETE", f"/api/v1/posts/{post['id']}")
                        st.session_state["feed_extra_items"] = [
                            item
                            for item in st.session_state.get("feed_extra_items", [])
                            if item["id"] != post["id"]
                        ]
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

    if has_more and next_cursor is not None:
        if st.button("Load More Posts", key="load_more_posts"):
            try:
                next_page = _api_request(
                    "GET",
                    "/api/v1/posts",
                    params={
                        "cursor": next_cursor,
                        "limit": settings.default_page_size,
                        "q": search_q or None,
                        "tag": tag_filter or None,
                    },
                )
                st.session_state["feed_extra_items"].extend(next_page.get("items", []))
                st.session_state["feed_extra_cursor"] = next_page.get("next_cursor")
                st.session_state["feed_extra_has_more"] = next_page.get("has_more", False)
                st.rerun()
            except Exception as exc:
                st.error(f"Could not load more posts: {exc}")


def _render_messages_section(
    current_user: dict[str, Any], conversations: list[dict[str, Any]]
) -> None:
    st.subheader("End-to-End Encrypted Direct Messages")
    priv_key: bytes | None = st.session_state.get("private_key_bytes")
    if not priv_key:
        st.warning("Private key is locked in this session. Please sign in again to unlock E2EE messaging.")
        return

    st.markdown(
        """
        <div class="intra-e2ee-banner">
            <strong>Security Status:</strong> Messages are encrypted client-side with X25519 ECDH,
            HKDF-SHA256, and AES-256-GCM before leaving this interface. The REST API and database
            store only ciphertext, nonces, and public metadata.
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not conversations:
        st.info("No other active members are registered yet. Share the LAN URL to invite teammates.")
        return

    peer_options = {
        c["peer_id"]: (
            f"{c['peer_display_name']} (@{c['peer_username']}) - {c['peer_department']}"
            + (f" [{c['unread_count']} unread]" if c["unread_count"] else "")
        )
        for c in conversations
    }
    peer_ids = list(peer_options.keys())
    default_idx = 0
    if st.session_state.get("selected_peer_id") in peer_ids:
        default_idx = peer_ids.index(st.session_state["selected_peer_id"])

    selected_peer_id = st.selectbox(
        "Select Colleague",
        options=peer_ids,
        index=default_idx,
        format_func=lambda pid: peer_options[pid],
    )
    st.session_state["selected_peer_id"] = selected_peer_id

    try:
        thread = _api_request("GET", f"/api/v1/messages/thread/{selected_peer_id}")
    except Exception as exc:
        st.error(f"Could not load conversation: {exc}")
        return

    peer = thread["peer"]
    st.markdown(
        f'<div class="intra-fingerprint"><strong>Peer Key Fingerprint ({html.escape(peer["username"])}):</strong> '
        f'{html.escape(peer["key_fingerprint"])}</div>',
        unsafe_allow_html=True,
    )

    inspect_cipher = st.checkbox("Inspect encrypted payload metadata", value=False)
    messages = thread.get("messages", [])

    if not messages:
        st.caption("No messages in this encrypted channel yet.")
    else:
        for msg in messages:
            is_mine = msg["sender_id"] == current_user["id"]
            try:
                plaintext = decrypt_direct_message(
                    msg["ciphertext"],
                    msg["nonce"],
                    msg["aad"],
                    priv_key,
                    peer["public_key"],
                    msg["sender_id"],
                    msg["recipient_id"],
                )
            except Exception:
                plaintext = "[Decryption failed: key mismatch or altered payload]"

            sender_label = "You" if is_mine else peer["display_name"]
            row_class = "intra-msg-row intra-msg-mine" if is_mine else "intra-msg-row"
            st.markdown(
                f"""
                <div class="{row_class}">
                    <div class="intra-card-meta">
                        <strong>{html.escape(sender_label)}</strong> &middot;
                        {_format_timestamp(msg['created_at'])}
                    </div>
                    <div class="intra-card-body">{html.escape(plaintext)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if inspect_cipher:
                st.code(
                    f"aad={msg['aad']}\nnonce={msg['nonce']}\nciphertext={msg['ciphertext']}",
                    language="text",
                )

    with st.form("send_dm_form", clear_on_submit=True):
        draft = st.text_area("Encrypted Message", max_chars=2000, height=90)
        col_send, col_ref = st.columns([3, 1])
        with col_send:
            send_dm = st.form_submit_button("Encrypt and Send")
        with col_ref:
            refresh_dm = st.form_submit_button("Refresh Thread")

    if refresh_dm:
        st.rerun()
    if send_dm:
        try:
            encrypted = encrypt_direct_message(
                draft,
                priv_key,
                peer["public_key"],
                current_user["id"],
                peer["id"],
            )
            _api_request(
                "POST",
                "/api/v1/messages",
                json_body={
                    "recipient_id": peer["id"],
                    "ciphertext": encrypted["ciphertext"],
                    "nonce": encrypted["nonce"],
                    "aad": encrypted["aad"],
                },
            )
            st.rerun()
        except Exception as exc:
            st.error(f"Could not send encrypted message: {exc}")


def _render_directory_section(current_user: dict[str, Any], users: list[dict[str, Any]]) -> None:
    st.subheader("Team Directory")
    query = st.text_input("Filter directory", placeholder="Search by name, username, or department")
    q_lower = query.strip().lower()

    filtered = [
        u
        for u in users
        if not q_lower
        or q_lower in u["username"].lower()
        or q_lower in u["display_name"].lower()
        or q_lower in u["department"].lower()
    ]

    for u in filtered:
        st.markdown(
            f"""
            <div class="intra-card">
                <div class="intra-card-title">
                    {html.escape(u['display_name'])}
                    <span class="intra-badge">{html.escape(u['role'].upper())}</span>
                </div>
                <div class="intra-card-meta">
                    @{html.escape(u['username'])} &middot; {html.escape(u['department'])}
                </div>
                <div class="intra-card-body">{html.escape(u['bio'] or 'No bio added.')}</div>
                <div class="intra-fingerprint" style="margin-top:0.5rem;">
                    <strong>Key Fingerprint:</strong> {html.escape(u['key_fingerprint'])}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if current_user["role"] == "admin" and u["id"] != current_user["id"]:
            next_role = "member" if u["role"] == "admin" else "admin"
            if st.button(f"Set Role: {next_role.title()}", key=f"role_{u['id']}"):
                try:
                    _api_request(
                        "PATCH",
                        f"/api/v1/users/{u['id']}/role",
                        json_body={"role": next_role},
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))


def _render_integrations_section(current_user: dict[str, Any], health: dict[str, Any]) -> None:
    st.subheader("REST API & External Integrations")
    lan_ip = health.get("lan_ip", get_lan_ip())
    api_port = health.get("api_port", settings.api_port)
    ui_port = health.get("ui_port", settings.ui_port)

    st.markdown(
        f"""
        <div class="intra-card">
            <div class="intra-card-title">LAN Endpoints</div>
            <div class="intra-card-body">
                Web UI (Mobile & Desktop): http://{html.escape(str(lan_ip))}:{ui_port}
                REST API Base: http://{html.escape(str(lan_ip))}:{api_port}/api/v1
                OpenAPI Docs: http://{html.escape(str(lan_ip))}:{api_port}/docs
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    try:
        webhooks = _api_request("GET", "/api/v1/integrations/webhooks")
    except Exception as exc:
        st.error(f"Could not load webhooks: {exc}")
        webhooks = []

    st.markdown("#### Registered Outbound Webhooks")
    if not webhooks:
        st.caption("No external webhooks configured.")
    else:
        for hook in webhooks:
            col_info, col_del = st.columns([4, 1])
            with col_info:
                st.markdown(
                    f"**{hook['name']}** (`{hook['event_type']}`) -> `{hook['target_url']}`"
                )
            with col_del:
                if current_user["role"] == "admin":
                    if st.button("Remove", key=f"rm_hook_{hook['id']}"):
                        try:
                            _api_request("DELETE", f"/api/v1/integrations/webhooks/{hook['id']}")
                            st.rerun()
                        except Exception as exc:
                            st.error(str(exc))

    if current_user["role"] == "admin":
        st.markdown("#### Add External Webhook")
        with st.form("add_webhook_form", clear_on_submit=True):
            name = st.text_input("Integration Name", placeholder="LAN Build Notifier")
            target_url = st.text_input("Target URL", placeholder="http://192.168.1.50:9000/hook")
            event_type = st.selectbox("Event Type", options=["post.created", "*"])
            secret_header = st.text_input("Optional X-IntraSocial-Secret Header", type="password")
            submitted = st.form_submit_button("Register Webhook")
        if submitted:
            try:
                _api_request(
                    "POST",
                    "/api/v1/integrations/webhooks",
                    json_body={
                        "name": name,
                        "target_url": target_url,
                        "event_type": event_type,
                        "secret_header": secret_header,
                    },
                )
                st.success("Webhook registered.")
                st.rerun()
            except Exception as exc:
                st.error(f"Failed to register webhook: {exc}")

        if st.button("Test All Webhooks (Async Dispatch)"):
            try:
                result = _api_request("POST", "/api/v1/integrations/webhooks/test")
                st.json(result)
            except Exception as exc:
                st.error(f"Webhook test failed: {exc}")
    else:
        st.info("Only Admin users can register, test, or remove external webhooks.")


def _render_account_section(current_user: dict[str, Any]) -> None:
    st.subheader("Account & Security")
    st.markdown(
        f"""
        <div class="intra-card">
            <div class="intra-card-title">{html.escape(current_user['display_name'])}</div>
            <div class="intra-card-meta">
                @{html.escape(current_user['username'])} &middot; Role: {html.escape(current_user['role'].upper())}
            </div>
            <div class="intra-fingerprint">
                <strong>Your X25519 Key Fingerprint:</strong><br/>
                {html.escape(current_user['key_fingerprint'])}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.form("profile_update_form"):
        display_name = st.text_input("Display Name", value=current_user["display_name"])
        department = st.text_input("Department", value=current_user["department"])
        bio = st.text_area("Bio", value=current_user.get("bio", ""), max_chars=300)
        save = st.form_submit_button("Save Profile")
    if save:
        try:
            updated = _api_request(
                "PATCH",
                "/api/v1/users/me",
                json_body={
                    "display_name": display_name,
                    "department": department,
                    "bio": bio,
                },
            )
            st.session_state["user"] = updated
            st.success("Profile updated.")
            st.rerun()
        except Exception as exc:
            st.error(f"Profile update failed: {exc}")

    if current_user["role"] == "admin":
        st.markdown("#### Security Audit Log")
        try:
            logs = _api_request("GET", "/api/v1/audit-logs", params={"limit": 30})
            if logs:
                st.dataframe(logs, use_container_width=True, hide_index=True)
            else:
                st.caption("No audit events recorded yet.")
        except Exception as exc:
            st.error(f"Could not load audit logs: {exc}")


def main() -> None:
    st.set_page_config(
        page_title="IntraSocial - LAN Internal Social Media",
        layout="centered",
        initial_sidebar_state="collapsed",
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
    _init_session_state()

    if not st.session_state.get("token"):
        _render_auth_screen()
        return

    # Concurrent Async I/O snapshot fetch
    client = AsyncIntraSocialClient(API_URL, token=st.session_state["token"])
    try:
        snapshot = run_async(
            client.fetch_workspace_snapshot(limit=st.session_state["feed_limit"])
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 401:
            st.warning("Your session has expired. Please sign in again.")
            _sign_out()
            return
        st.error(f"API error: {exc.response.status_code}")
        return
    except Exception as exc:
        st.error(f"Cannot reach IntraSocial API at {API_URL}: {exc}")
        return

    current_user = snapshot["me"]
    st.session_state["user"] = current_user
    unread = current_user.get("unread_messages", 0)

    top_left, top_right = st.columns([4, 1])
    with top_left:
        st.markdown(
            f"""
            <div class="intra-header">
                <div class="intra-title">IntraSocial</div>
                <div class="intra-subtitle">
                    Signed in as <strong>{html.escape(current_user['display_name'])}</strong>
                    (@{html.escape(current_user['username'])}) &middot;
                    Role: {html.escape(current_user['role'].title())} &middot;
                    Unread DMs: {unread}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with top_right:
        if st.button("Sign Out", key="sign_out_btn"):
            _sign_out()

    nav_options = ["Feed", "Messages", "Directory", "Integrations", "Account"]
    selected = st.radio(
        "Navigation",
        options=nav_options,
        index=nav_options.index(st.session_state.get("nav_section", "Feed")),
        horizontal=True,
        label_visibility="collapsed",
    )
    st.session_state["nav_section"] = selected

    if selected == "Feed":
        _render_feed_section(current_user, snapshot["feed"])
    elif selected == "Messages":
        _render_messages_section(current_user, snapshot["conversations"])
    elif selected == "Directory":
        _render_directory_section(current_user, snapshot["users"])
    elif selected == "Integrations":
        _render_integrations_section(current_user, snapshot["health"])
    elif selected == "Account":
        _render_account_section(current_user)


if __name__ == "__main__":
    main()
