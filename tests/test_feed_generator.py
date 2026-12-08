"""Tests for generator-based lazy feed, comment, and message pagination."""

from __future__ import annotations

from intrasocial.models import Role
from intrasocial.security.crypto import generate_identity_keypair, hash_password, wrap_private_key
from intrasocial.services.feed_generator import (
    iter_feed_posts,
    stream_comments,
    stream_encrypted_messages,
    stream_feed_batches,
)
from intrasocial.storage.database import Database


def test_generator_pagination_streams_lazily(tmp_path) -> None:
    db = Database(tmp_path / "gen.db")
    salt, pwd_hash = hash_password("Password123!")
    priv, pub, fp = generate_identity_keypair()
    wrapped = wrap_private_key(priv, "Password123!")
    user = db.create_user(
        username="streamuser",
        display_name="Stream User",
        department="Engineering",
        role=Role.ADMIN,
        bio="",
        password_salt=salt,
        password_hash=pwd_hash,
        public_key=pub,
        key_fingerprint=fp,
        wrapped_private_key=wrapped["wrapped_private_key"],
        wrap_salt=wrapped["wrap_salt"],
        wrap_nonce=wrapped["wrap_nonce"],
    )

    created_ids = []
    for idx in range(1, 13):
        post = db.create_post(
            author=user,
            title=f"Post #{idx}",
            content=f"Body {idx}",
            tags=["lan"] if idx % 2 == 0 else ["general"],
        )
        created_ids.append(post.id)

    batches = list(stream_feed_batches(db, viewer_id=user.id, batch_size=5))
    assert [len(b["items"]) for b in batches] == [5, 5, 2]
    assert batches[0]["has_more"] is True
    assert batches[1]["has_more"] is True
    assert batches[2]["has_more"] is False

    # Descending order without duplicates
    streamed_ids = [p.id for p in iter_feed_posts(db, viewer_id=user.id, batch_size=4)]
    assert streamed_ids == list(reversed(created_ids))

    # Tag filtering through generator
    lan_posts = list(iter_feed_posts(db, viewer_id=user.id, batch_size=3, tag="lan"))
    assert len(lan_posts) == 6
    assert all("lan" in p.tags for p in lan_posts)

    # Comment generator
    target_post_id = created_ids[-1]
    assert target_post_id is not None
    for idx in range(7):
        db.create_comment(post_id=target_post_id, author=user, content=f"Reply {idx}")
    streamed_comments = list(stream_comments(db, post_id=target_post_id, batch_size=3))
    assert [c.content for c in streamed_comments] == [f"Reply {i}" for i in range(7)]

    # Encrypted message generator across multiple batches
    peer_priv, peer_pub, peer_fp = generate_identity_keypair()
    peer_wrapped = wrap_private_key(peer_priv, "Password123!")
    peer = db.create_user(
        username="peeruser",
        display_name="Peer User",
        department="Security",
        role=Role.MEMBER,
        bio="",
        password_salt=salt,
        password_hash=pwd_hash,
        public_key=peer_pub,
        key_fingerprint=peer_fp,
        wrapped_private_key=peer_wrapped["wrapped_private_key"],
        wrap_salt=peer_wrapped["wrap_salt"],
        wrap_nonce=peer_wrapped["wrap_nonce"],
    )
    for idx in range(7):
        db.create_message(
            sender=user,
            recipient=peer,
            ciphertext=f"cipher-{idx}",
            nonce=f"nonce-{idx}",
            aad=f"dm:v1:{user.id}->{peer.id}",
            sender_public_key=user.public_key,
        )
    assert user.id is not None and peer.id is not None
    streamed_msgs = list(
        stream_encrypted_messages(db, user_id=user.id, peer_id=peer.id, batch_size=3)
    )
    assert [m.ciphertext for m in streamed_msgs] == [f"cipher-{i}" for i in range(7)]
