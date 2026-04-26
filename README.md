# tgshield

Drop-in spam / abuse firewall for [python-telegram-bot](https://github.com/python-telegram-bot/python-telegram-bot) (PTB v20+).

```python
from tgshield import Shield, RateLimit, MinTextLength, BlockMode

shield = Shield(
    db_path="data/shield.db",
    admin_ids=[YOUR_ADMIN_USER_ID],
    block_mode=BlockMode.SHADOW,
    rules=[
        RateLimit(
            max_events=5,
            window_seconds=3600,
            applies_to=lambda u: bool(
                u.message and u.message.text and u.message.text.startswith("/start")
            ),
            name="start_burst",
        ),
        MinTextLength(min_chars=15),
    ],
)
shield.install(application)
```

The shield runs at handler group `-100` so it gates every Update before
your bot's handlers see anything. Blocked / rate-limited updates are
dropped via `ApplicationHandlerStop`, so downstream handlers are never
called and admin notification spam stops at the door.

## Installation

```bash
pip install git+https://github.com/innolabsdev/tgshield.git
```

Or in `requirements.txt`:

```
tgshield @ git+https://github.com/innolabsdev/tgshield.git
```

If your container uses `python:3-slim` (no git), add `apt-get install -y git` to your build stage.

## Block modes

| Mode      | What the user sees                              | When to use |
|-----------|--------------------------------------------------|-------------|
| `SILENT`  | Nothing. Bot looks dead.                         | Confirmed spammers. |
| `SHADOW`  | Canned "Thanks, we received your message…"       | Default for false-positive-tolerant flows. |
| `MAZE`    | TODO honeypot. Behaves like `SILENT` for now.    | Aggressive spammer harassment. |

Set globally on the Shield:

```python
Shield(..., block_mode=BlockMode.SHADOW)
```

## Rules

### `RateLimit`

Counts events per user in a sliding window. Use `applies_to` to scope
which updates count.

```python
RateLimit(
    max_events=3,
    window_seconds=600,
    applies_to=lambda u: bool(u.callback_query and u.callback_query.data
                              and u.callback_query.data.startswith("client_type_")),
    name="client_type_burst",
    auto_block=False,  # throttle only — don't add to persistent blocklist
)
```

`auto_block=False` (soft throttle) drops the offending update without
banning the user — the count clears naturally as the window slides. Use
`auto_block=True` (default) for hard bans on confirmed-bad patterns.

### `MinTextLength`

Reject messages whose text is shorter than `min_chars`. Catches obvious
junk like `"hi"`, `"ok"`, `"Ii hi o9"`. Skips commands.

```python
MinTextLength(min_chars=15)
```

### Custom rules

Subclass `Rule`:

```python
from tgshield import Rule

class BanlistedWord(Rule):
    name = "banned_words"
    def __init__(self, words: set[str]):
        self.words = {w.lower() for w in words}

    async def check(self, update, context, store):
        msg = update.message
        if msg is None or msg.text is None:
            return None
        text = msg.text.lower()
        for w in self.words:
            if w in text:
                return f"banned word '{w}'"
        return None
```

## Admin commands

Installed automatically. Restricted to `admin_ids`:

| Command                          | Description |
|----------------------------------|-------------|
| `/block <user_id> [reason...]`   | Permanent block + reason note. |
| `/unblock <user_id>`             | Remove from blocklist. |
| `/blocked`                       | List the 30 most recent blocked users. |
| `/shieldstats`                   | Counts (blocked, total events, events 24h, current mode). |

## Storage

SQLite. Tables created on demand at the path you pass to `db_path`. Two
tables:

- `blocked_users(user_id PK, username, reason, blocked_at, blocked_by)`
- `shield_events(id PK, user_id, rule, action, timestamp)`

Prune old events periodically:

```python
shield.store.prune_events(older_than_days=30)
```

## Why no Telegram-side report?

The Telegram Bot API has no endpoint for a bot to report a DM-user to
Telegram's abuse team. Bots can ban members in groups/channels they
admin (`banChatMember`), but for 1-on-1 DMs the only defense is local
filtering — which is what tgshield does. For repeat impersonators,
manually message `@BotSupport` or `@notoscam` with evidence.

## License

MIT
