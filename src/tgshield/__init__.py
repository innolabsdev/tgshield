"""tgshield — drop-in spam/abuse firewall for python-telegram-bot.

Public API:

    from tgshield import Shield, RateLimit, MinTextLength, BlockMode

    shield = Shield(
        db_path="data/shield.db",
        admin_ids=[12345],
        rules=[
            RateLimit(max_events=5, window_seconds=3600,
                      applies_to=lambda u: bool(u.message and u.message.text
                                                and u.message.text.startswith("/start"))),
            MinTextLength(min_chars=15),
        ],
        block_mode=BlockMode.SILENT,
    )
    shield.install(application)

The shield runs at handler group ``-100`` (highest priority) so it sees
every update before any of your handlers do. Blocked or rate-limited
updates raise ``ApplicationHandlerStop`` so downstream handlers never
see them. Admins are bypassed automatically.
"""

from tgshield.modes import BlockMode
from tgshield.rules import MinTextLength, RateLimit, Rule
from tgshield.shield import Shield
from tgshield.store import ShieldStore

__all__ = [
    "BlockMode",
    "MinTextLength",
    "RateLimit",
    "Rule",
    "Shield",
    "ShieldStore",
]

__version__ = "0.1.0"
