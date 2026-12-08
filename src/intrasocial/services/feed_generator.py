"""Python generator utilities for memory-efficient feed, comment, and message pagination."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from intrasocial.models import Comment, Message, Post
from intrasocial.storage.database import Database


def stream_feed_batches(
    db: Database,
    *,
    viewer_id: int | None,
    batch_size: int = 10,
    start_cursor: int | None = None,
    tag: str | None = None,
    search_query: str | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield feed batches lazily using keyset pagination without loading all posts."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1.")
    cursor = start_cursor
    while True:
        rows: list[Post] = db.fetch_posts_page(
            viewer_id=viewer_id,
            cursor_id=cursor,
            limit=batch_size + 1,
            tag=tag,
            search_query=search_query,
        )
        if not rows:
            return
        has_more = len(rows) > batch_size
        page_items = rows[:batch_size]
        next_cursor = page_items[-1].id if has_more and page_items else None
        yield {
            "items": page_items,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }
        if not has_more:
            return
        cursor = next_cursor


def iter_feed_posts(
    db: Database,
    *,
    viewer_id: int | None,
    batch_size: int = 10,
    tag: str | None = None,
    search_query: str | None = None,
) -> Iterator[Post]:
    """Yield individual Post objects lazily across cursor batches."""
    for batch in stream_feed_batches(
        db,
        viewer_id=viewer_id,
        batch_size=batch_size,
        tag=tag,
        search_query=search_query,
    ):
        for post in batch["items"]:
            yield post


def stream_comments(
    db: Database,
    *,
    post_id: int,
    batch_size: int = 20,
    start_cursor: int = 0,
) -> Iterator[Comment]:
    """Yield comments for a post incrementally in ascending order."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1.")
    cursor = start_cursor
    while True:
        batch = db.fetch_comments_page(post_id, cursor_id=cursor, limit=batch_size)
        if not batch:
            return
        for comment in batch:
            yield comment
        if len(batch) < batch_size:
            return
        cursor = batch[-1].id or cursor


def stream_encrypted_messages(
    db: Database,
    *,
    user_id: int,
    peer_id: int,
    batch_size: int = 30,
    start_cursor: int = 0,
) -> Iterator[Message]:
    """Yield encrypted direct messages incrementally without loading full history."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1.")
    cursor = start_cursor
    while True:
        batch = db.fetch_message_thread_page(
            user_id, peer_id, cursor_id=cursor, limit=batch_size
        )
        if not batch:
            return
        for msg in batch:
            yield msg
        if len(batch) < batch_size:
            return
        cursor = batch[-1].id or cursor
