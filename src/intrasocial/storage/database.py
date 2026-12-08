"""SQLite database repository managing users, posts, comments, E2EE messages, and webhooks."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from intrasocial.models import Comment, Message, Post, Role, User, utc_now_iso


class Database:
    """Thread-safe SQLite data access layer using WAL mode."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'General',
                    role TEXT NOT NULL DEFAULT 'member',
                    bio TEXT NOT NULL DEFAULT '',
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    key_fingerprint TEXT NOT NULL,
                    wrapped_private_key TEXT NOT NULL,
                    wrap_salt TEXT NOT NULL,
                    wrap_nonce TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    author_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS post_likes (
                    post_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (post_id, user_id),
                    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS comments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    post_id INTEGER NOT NULL,
                    author_id INTEGER NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL,
                    recipient_id INTEGER NOT NULL,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    aad TEXT NOT NULL,
                    sender_public_key TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
                    FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    event_type TEXT NOT NULL DEFAULT 'post.created',
                    secret_header TEXT NOT NULL DEFAULT '',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_by INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor_id INTEGER,
                    actor_username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_posts_id_desc ON posts(id DESC);
                CREATE INDEX IF NOT EXISTS idx_comments_post_id ON comments(post_id, id ASC);
                CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, id ASC);
                """
            )

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        return User(
            id=int(row["id"]),
            username=row["username"],
            display_name=row["display_name"],
            department=row["department"],
            role=Role(row["role"]),
            bio=row["bio"],
            public_key=row["public_key"],
            key_fingerprint=row["key_fingerprint"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )

    def count_users(self) -> int:
        with self.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) if row else 0

    def create_user(
        self,
        *,
        username: str,
        display_name: str,
        department: str,
        role: Role,
        bio: str,
        password_salt: str,
        password_hash: str,
        public_key: str,
        key_fingerprint: str,
        wrapped_private_key: str,
        wrap_salt: str,
        wrap_nonce: str,
    ) -> User:
        candidate = User(
            id=None,
            username=username,
            display_name=display_name,
            department=department,
            role=role,
            bio=bio,
            public_key=public_key,
            key_fingerprint=key_fingerprint,
        )
        with self.connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (
                    username, display_name, department, role, bio,
                    password_salt, password_hash,
                    public_key, key_fingerprint,
                    wrapped_private_key, wrap_salt, wrap_nonce,
                    is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    candidate.username,
                    candidate.display_name,
                    candidate.department,
                    candidate.role.value,
                    candidate.bio,
                    password_salt,
                    password_hash,
                    candidate.public_key,
                    candidate.key_fingerprint,
                    wrapped_private_key,
                    wrap_salt,
                    wrap_nonce,
                    candidate.created_at,
                ),
            )
            candidate.id = int(cursor.lastrowid)
        return candidate

    def get_user_by_id(self, user_id: int) -> User | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None

    def get_user_auth_record(self, username: str) -> dict[str, Any] | None:
        normalized = username.strip().lower()
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (normalized,)
            ).fetchone()
            if not row:
                return None
            return {
                "user": self._row_to_user(row),
                "password_salt": row["password_salt"],
                "password_hash": row["password_hash"],
                "wrapped_private_key": row["wrapped_private_key"],
                "wrap_salt": row["wrap_salt"],
                "wrap_nonce": row["wrap_nonce"],
            }

    def list_users(self) -> list[User]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM users ORDER BY display_name COLLATE NOCASE ASC"
            ).fetchall()
            return [self._row_to_user(r) for r in rows]

    def update_user_profile(
        self,
        user_id: int,
        *,
        display_name: str | None = None,
        department: str | None = None,
        bio: str | None = None,
    ) -> User | None:
        existing = self.get_user_by_id(user_id)
        if existing is None:
            return None
        updated = User(
            id=existing.id,
            username=existing.username,
            display_name=display_name if display_name is not None else existing.display_name,
            department=department if department is not None else existing.department,
            role=existing.role,
            bio=bio if bio is not None else existing.bio,
            public_key=existing.public_key,
            key_fingerprint=existing.key_fingerprint,
            is_active=existing.is_active,
            created_at=existing.created_at,
        )
        with self.connection() as conn:
            conn.execute(
                "UPDATE users SET display_name = ?, department = ?, bio = ? WHERE id = ?",
                (updated.display_name, updated.department, updated.bio, user_id),
            )
        return updated

    def set_user_role(self, user_id: int, role: Role) -> User | None:
        with self.connection() as conn:
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (role.value, user_id))
        return self.get_user_by_id(user_id)

    def create_post(
        self,
        *,
        author: User,
        title: str,
        content: str,
        tags: list[str],
    ) -> Post:
        assert author.id is not None
        now = utc_now_iso()
        post = Post(
            id=None,
            author_id=author.id,
            author_username=author.username,
            author_display_name=author.display_name,
            title=title,
            content=content,
            tags=tags,
            created_at=now,
            updated_at=now,
        )
        with self.connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO posts (author_id, title, content, tags_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (post.author_id, post.title, post.content, json.dumps(post.tags), now, now),
            )
            post.id = int(cursor.lastrowid)
        return post

    def get_post_by_id(self, post_id: int, viewer_id: int | None = None) -> Post | None:
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT
                    p.*,
                    u.username AS author_username,
                    u.display_name AS author_display_name,
                    (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
                    (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
                    CASE WHEN ? IS NOT NULL AND EXISTS (
                        SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?
                    ) THEN 1 ELSE 0 END AS liked_by_me
                FROM posts p
                JOIN users u ON u.id = p.author_id
                WHERE p.id = ?
                """,
                (viewer_id, viewer_id, post_id),
            ).fetchone()
            return self._row_to_post(row) if row else None

    @staticmethod
    def _row_to_post(row: sqlite3.Row) -> Post:
        return Post(
            id=int(row["id"]),
            author_id=int(row["author_id"]),
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            title=row["title"],
            content=row["content"],
            tags=json.loads(row["tags_json"]),
            likes_count=int(row["likes_count"]),
            comment_count=int(row["comment_count"]),
            liked_by_me=bool(row["liked_by_me"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def fetch_posts_page(
        self,
        *,
        viewer_id: int | None,
        cursor_id: int | None = None,
        limit: int = 10,
        tag: str | None = None,
        search_query: str | None = None,
    ) -> list[Post]:
        clauses: list[str] = []
        params: list[Any] = [viewer_id, viewer_id]
        if cursor_id is not None:
            clauses.append("p.id < ?")
            params.append(cursor_id)
        if tag:
            clauses.append("LOWER(p.tags_json) LIKE ?")
            params.append(f'%"{tag.strip().lower()}"%')
        if search_query:
            q = f"%{search_query.strip().lower()}%"
            clauses.append(
                "(LOWER(p.title) LIKE ? OR LOWER(p.content) LIKE ? OR LOWER(u.username) LIKE ?)"
            )
            params.extend([q, q, q])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        sql = f"""
            SELECT
                p.*,
                u.username AS author_username,
                u.display_name AS author_display_name,
                (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
                (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
                CASE WHEN ? IS NOT NULL AND EXISTS (
                    SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?
                ) THEN 1 ELSE 0 END AS liked_by_me
            FROM posts p
            JOIN users u ON u.id = p.author_id
            {where_sql}
            ORDER BY p.id DESC
            LIMIT ?
        """
        with self.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_post(r) for r in rows]

    def delete_post(self, post_id: int) -> bool:
        with self.connection() as conn:
            cursor = conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            return cursor.rowcount > 0

    def toggle_post_like(self, post_id: int, user_id: int) -> dict[str, Any] | None:
        if self.get_post_by_id(post_id, viewer_id=user_id) is None:
            return None
        with self.connection() as conn:
            existing = conn.execute(
                "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?",
                (post_id, user_id),
            ).fetchone()
            if existing:
                conn.execute(
                    "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?",
                    (post_id, user_id),
                )
                liked = False
            else:
                conn.execute(
                    "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                    (post_id, user_id, utc_now_iso()),
                )
                liked = True
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM post_likes WHERE post_id = ?", (post_id,)
            ).fetchone()
            return {"post_id": post_id, "liked": liked, "likes_count": int(row["cnt"])}

    def create_comment(self, *, post_id: int, author: User, content: str) -> Comment:
        assert author.id is not None
        now = utc_now_iso()
        comment = Comment(
            id=None,
            post_id=post_id,
            author_id=author.id,
            author_username=author.username,
            author_display_name=author.display_name,
            content=content,
            created_at=now,
        )
        with self.connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO comments (post_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (comment.post_id, comment.author_id, comment.content, now),
            )
            comment.id = int(cursor.lastrowid)
        return comment

    def fetch_comments_page(
        self, post_id: int, *, cursor_id: int = 0, limit: int = 20
    ) -> list[Comment]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id = ? AND c.id > ?
                ORDER BY c.id ASC
                LIMIT ?
                """,
                (post_id, cursor_id, limit),
            ).fetchall()
            return [
                Comment(
                    id=int(r["id"]),
                    post_id=int(r["post_id"]),
                    author_id=int(r["author_id"]),
                    author_username=r["author_username"],
                    author_display_name=r["author_display_name"],
                    content=r["content"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def create_message(
        self,
        *,
        sender: User,
        recipient: User,
        ciphertext: str,
        nonce: str,
        aad: str,
        sender_public_key: str,
    ) -> Message:
        assert sender.id is not None and recipient.id is not None
        now = utc_now_iso()
        msg = Message(
            id=None,
            sender_id=sender.id,
            recipient_id=recipient.id,
            sender_username=sender.username,
            recipient_username=recipient.username,
            ciphertext=ciphertext,
            nonce=nonce,
            aad=aad,
            sender_public_key=sender_public_key,
            is_read=False,
            created_at=now,
        )
        with self.connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO messages (
                    sender_id, recipient_id, ciphertext, nonce, aad,
                    sender_public_key, is_read, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    msg.sender_id,
                    msg.recipient_id,
                    msg.ciphertext,
                    msg.nonce,
                    msg.aad,
                    msg.sender_public_key,
                    now,
                ),
            )
            msg.id = int(cursor.lastrowid)
        return msg

    def fetch_message_thread_page(
        self, user_id: int, peer_id: int, *, cursor_id: int = 0, limit: int = 30
    ) -> list[Message]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    m.*,
                    su.username AS sender_username,
                    ru.username AS recipient_username
                FROM messages m
                JOIN users su ON su.id = m.sender_id
                JOIN users ru ON ru.id = m.recipient_id
                WHERE m.id > ?
                  AND ((m.sender_id = ? AND m.recipient_id = ?)
                    OR (m.sender_id = ? AND m.recipient_id = ?))
                ORDER BY m.id ASC
                LIMIT ?
                """,
                (cursor_id, user_id, peer_id, peer_id, user_id, limit),
            ).fetchall()
            conn.execute(
                """
                UPDATE messages SET is_read = 1
                WHERE sender_id = ? AND recipient_id = ? AND is_read = 0
                """,
                (peer_id, user_id),
            )
            return [
                Message(
                    id=int(r["id"]),
                    sender_id=int(r["sender_id"]),
                    recipient_id=int(r["recipient_id"]),
                    sender_username=r["sender_username"],
                    recipient_username=r["recipient_username"],
                    ciphertext=r["ciphertext"],
                    nonce=r["nonce"],
                    aad=r["aad"],
                    sender_public_key=r["sender_public_key"],
                    is_read=bool(r["is_read"]),
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def list_conversations_summary(self, user_id: int) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    u.id AS peer_id,
                    u.username AS peer_username,
                    u.display_name AS peer_display_name,
                    u.department AS peer_department,
                    u.public_key AS peer_public_key,
                    u.key_fingerprint AS peer_key_fingerprint,
                    COUNT(m.id) AS total_messages,
                    SUM(CASE WHEN m.recipient_id = ? AND m.is_read = 0 THEN 1 ELSE 0 END) AS unread_count,
                    MAX(m.created_at) AS last_message_at
                FROM users u
                LEFT JOIN messages m
                  ON (m.sender_id = ? AND m.recipient_id = u.id)
                  OR (m.sender_id = u.id AND m.recipient_id = ?)
                WHERE u.id != ? AND u.is_active = 1
                GROUP BY u.id
                ORDER BY (last_message_at IS NULL) ASC, last_message_at DESC, u.display_name COLLATE NOCASE ASC
                """,
                (user_id, user_id, user_id, user_id),
            ).fetchall()
            return [
                {
                    "peer_id": int(r["peer_id"]),
                    "peer_username": r["peer_username"],
                    "peer_display_name": r["peer_display_name"],
                    "peer_department": r["peer_department"],
                    "peer_public_key": r["peer_public_key"],
                    "peer_key_fingerprint": r["peer_key_fingerprint"],
                    "total_messages": int(r["total_messages"] or 0),
                    "unread_count": int(r["unread_count"] or 0),
                    "last_message_at": r["last_message_at"],
                }
                for r in rows
            ]

    def count_unread_messages(self, user_id: int) -> int:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM messages WHERE recipient_id = ? AND is_read = 0",
                (user_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def create_webhook(
        self, *, name: str, target_url: str, event_type: str, secret_header: str, created_by: int
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO webhooks (name, target_url, event_type, secret_header, is_active, created_by, created_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """,
                (name.strip(), target_url.strip(), event_type.strip(), secret_header.strip(), created_by, now),
            )
            webhook_id = int(cursor.lastrowid)
        return {
            "id": webhook_id,
            "name": name.strip(),
            "target_url": target_url.strip(),
            "event_type": event_type.strip(),
            "is_active": True,
            "created_by": created_by,
            "created_at": now,
        }

    def list_webhooks(self, event_type: str | None = None, active_only: bool = False) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if active_only:
            clauses.append("is_active = 1")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM webhooks {where_sql} ORDER BY id DESC", params
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "name": r["name"],
                    "target_url": r["target_url"],
                    "event_type": r["event_type"],
                    "secret_header": r["secret_header"],
                    "is_active": bool(r["is_active"]),
                    "created_by": int(r["created_by"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def delete_webhook(self, webhook_id: int) -> bool:
        with self.connection() as conn:
            cursor = conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
            return cursor.rowcount > 0

    def add_audit_log(
        self, *, actor_id: int | None, actor_username: str, action: str, detail: str = ""
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (actor_id, actor_username, action, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (actor_id, actor_username, action, detail, utc_now_iso()),
            )

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "actor_id": r["actor_id"],
                    "actor_username": r["actor_username"],
                    "action": r["action"],
                    "detail": r["detail"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
