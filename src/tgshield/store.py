"""SQLite-backed storage for blocklist + shield events.

Two tables are created on demand:

    blocked_users(user_id PK, username, reason, blocked_at, blocked_by)
    shield_events(id PK, user_id, rule, action, timestamp)

The events table is what RateLimit rules count against. Old events can
be pruned via :meth:`ShieldStore.prune_events`.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional


class ShieldStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _init(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_users (
                    user_id    INTEGER PRIMARY KEY,
                    username   TEXT,
                    reason     TEXT,
                    blocked_at TEXT NOT NULL,
                    blocked_by INTEGER
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS shield_events (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id   INTEGER NOT NULL,
                    rule      TEXT NOT NULL,
                    action    TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_user_rule_time "
                "ON shield_events(user_id, rule, timestamp)"
            )
            # Users muted from triggering admin notifications. The shield
            # still throttles them; admins just stop being pinged.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS muted_alerts (
                    user_id  INTEGER PRIMARY KEY,
                    muted_at TEXT NOT NULL,
                    muted_by INTEGER
                )
                """
            )
            conn.commit()

    # ----- blocklist -----

    def is_blocked(self, user_id: int) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT 1 FROM blocked_users WHERE user_id = ?", (user_id,)
            ).fetchone()
        return row is not None

    def block(
        self,
        user_id: int,
        *,
        username: Optional[str] = None,
        reason: str = "",
        by: Optional[int] = None,
    ) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO blocked_users
                  (user_id, username, reason, blocked_at, blocked_by)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                  username = COALESCE(excluded.username, blocked_users.username),
                  reason = excluded.reason,
                  blocked_at = excluded.blocked_at,
                  blocked_by = COALESCE(excluded.blocked_by, blocked_users.blocked_by)
                """,
                (user_id, username, reason, datetime.now().isoformat(), by),
            )
            conn.commit()

    def unblock(self, user_id: int) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute(
                "DELETE FROM blocked_users WHERE user_id = ?", (user_id,)
            )
            conn.commit()
            return cur.rowcount > 0

    def list_blocked(self, limit: int = 100) -> list[dict]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT user_id, username, reason, blocked_at, blocked_by "
                "FROM blocked_users ORDER BY blocked_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "user_id": r[0],
                "username": r[1],
                "reason": r[2],
                "blocked_at": r[3],
                "blocked_by": r[4],
            }
            for r in rows
        ]

    # ----- alert muting -----

    def is_alerts_muted(self, user_id: int) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT 1 FROM muted_alerts WHERE user_id = ?", (user_id,)
            ).fetchone()
        return row is not None

    def mute_alerts(self, user_id: int, *, by: Optional[int] = None) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO muted_alerts(user_id, muted_at, muted_by) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET "
                "  muted_at = excluded.muted_at, "
                "  muted_by = COALESCE(excluded.muted_by, muted_alerts.muted_by)",
                (user_id, datetime.now().isoformat(), by),
            )
            conn.commit()

    def unmute_alerts(self, user_id: int) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute(
                "DELETE FROM muted_alerts WHERE user_id = ?", (user_id,)
            )
            conn.commit()
            return cur.rowcount > 0

    def clear_events(self, user_id: int) -> int:
        """Wipe all rate-limit events for a user (e.g. after admin allows
        them, so a stale window doesn't keep tripping). Returns rows deleted."""
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute(
                "DELETE FROM shield_events WHERE user_id = ?", (user_id,)
            )
            conn.commit()
            return cur.rowcount

    # ----- events / rate limiting -----

    def log_event(self, user_id: int, rule: str, action: str = "trigger") -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO shield_events(user_id, rule, action, timestamp) "
                "VALUES (?, ?, ?, ?)",
                (user_id, rule, action, datetime.now().isoformat()),
            )
            conn.commit()

    def count_recent_events(
        self, user_id: int, rule: str, since_seconds: int
    ) -> int:
        cutoff = (datetime.now() - timedelta(seconds=since_seconds)).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM shield_events "
                "WHERE user_id = ? AND rule = ? AND timestamp > ?",
                (user_id, rule, cutoff),
            ).fetchone()
        return int(row[0])

    def prune_events(self, older_than_days: int = 30) -> int:
        cutoff = (datetime.now() - timedelta(days=older_than_days)).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute(
                "DELETE FROM shield_events WHERE timestamp < ?", (cutoff,)
            )
            conn.commit()
            return cur.rowcount

    # ----- stats -----

    def stats(self) -> dict:
        with sqlite3.connect(self.db_path) as conn:
            blocked = conn.execute(
                "SELECT COUNT(*) FROM blocked_users"
            ).fetchone()[0]
            events = conn.execute(
                "SELECT COUNT(*) FROM shield_events"
            ).fetchone()[0]
            recent = conn.execute(
                "SELECT COUNT(*) FROM shield_events WHERE timestamp > ?",
                ((datetime.now() - timedelta(days=1)).isoformat(),),
            ).fetchone()[0]
        return {
            "blocked_users": blocked,
            "total_events": events,
            "events_last_24h": recent,
        }
