"""Pluggable rules.

A ``Rule`` inspects an Update and returns a reason-string if the update
should be blocked, or ``None`` to let it pass. The Shield iterates rules
in order; the first one to return a reason wins.

The two built-in rules cover most spam patterns:

- :class:`RateLimit` — count events in a sliding window per user
- :class:`MinTextLength` — reject too-short text messages

Custom rules: subclass :class:`Rule` and add to the Shield's ``rules``
list. Keep ``check`` async-safe; it runs on every update.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable, Optional

from telegram import Update
from telegram.ext import ContextTypes

from tgshield.store import ShieldStore

UpdateFilter = Callable[[Update], bool]


class Rule(ABC):
    name: str = "rule"

    @abstractmethod
    async def check(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        store: ShieldStore,
    ) -> Optional[str]:
        """Return reason string if the update should be blocked, else None."""


class RateLimit(Rule):
    """Block when a user exceeds ``max_events`` in ``window_seconds``.

    The ``applies_to`` callback decides which updates count. Defaults to
    counting every update — pass a tighter filter to scope it (e.g. only
    /start or only callback queries with a specific data prefix).
    """

    def __init__(
        self,
        *,
        max_events: int,
        window_seconds: int,
        applies_to: Optional[UpdateFilter] = None,
        name: str = "rate_limit",
        auto_block: bool = True,
    ):
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self.max_events = max_events
        self.window_seconds = window_seconds
        self.applies_to = applies_to or (lambda _u: True)
        self.name = name
        # When True, tripping the rule writes the user into the persistent
        # blocklist so subsequent updates are dropped without re-checking.
        # Set False to throttle without auto-banning.
        self.auto_block = auto_block

    async def check(self, update, context, store):
        try:
            if not self.applies_to(update):
                return None
        except Exception:
            return None
        user = update.effective_user
        if user is None:
            return None
        # Log THIS attempt before checking, so the count includes the
        # current event (matches "you've already done X+1, that's too many").
        store.log_event(user.id, self.name)
        count = store.count_recent_events(user.id, self.name, self.window_seconds)
        if count > self.max_events:
            return (
                f"rate-limit '{self.name}' exceeded "
                f"({count} events in {self.window_seconds}s, max={self.max_events})"
            )
        return None


class MinTextLength(Rule):
    """Block messages whose text is shorter than ``min_chars``.

    Catches obvious junk like "hi", "ok", "Ii hi o9". Does not auto-block
    by default (one-off short message shouldn't ban) — repeated triggers
    would be caught by a RateLimit rule pointed at the same key.
    """

    def __init__(
        self,
        *,
        min_chars: int,
        applies_to: Optional[UpdateFilter] = None,
        name: str = "min_text",
    ):
        if min_chars < 1:
            raise ValueError("min_chars must be >= 1")
        self.min_chars = min_chars
        self.applies_to = applies_to or (lambda _u: True)
        self.name = name

    async def check(self, update, context, store):
        try:
            if not self.applies_to(update):
                return None
        except Exception:
            return None
        msg = update.message
        if msg is None or msg.text is None:
            return None
        # Skip commands — they're checked elsewhere.
        if msg.text.startswith("/"):
            return None
        if len(msg.text.strip()) < self.min_chars:
            return (
                f"text too short ({len(msg.text.strip())} < {self.min_chars} chars)"
            )
        return None
