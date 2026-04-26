"""The Shield itself — the bit you install on your Application.

Hooks into PTB at handler group ``-100`` so it gates every Update before
your bot's handlers see it. Blocked / rate-limited updates raise
:class:`telegram.ext.ApplicationHandlerStop` which prevents downstream
handlers from running.

Admins (``admin_ids``) bypass all checks. Admin commands installed:

- ``/block <user_id> [reason...]``
- ``/unblock <user_id>``
- ``/blocked``                — list recent blocked users
- ``/shieldstats``            — counts (blocked + events)
"""

from __future__ import annotations

import logging
from typing import Iterable, Optional

from telegram import Update
from telegram.ext import (
    Application,
    ApplicationHandlerStop,
    CommandHandler,
    ContextTypes,
    TypeHandler,
    filters,
)

from tgshield.modes import BlockMode
from tgshield.rules import Rule
from tgshield.store import ShieldStore

logger = logging.getLogger(__name__)

DEFAULT_SHADOW_REPLY = "Thanks — we received your message and will get back to you shortly."

GATE_GROUP = -100
ADMIN_GROUP = -99


class Shield:
    def __init__(
        self,
        *,
        db_path: str,
        admin_ids: Iterable[int],
        rules: Iterable[Rule] = (),
        block_mode: BlockMode = BlockMode.SILENT,
        shadow_reply: str = DEFAULT_SHADOW_REPLY,
        notify_admins_on_autoblock: bool = True,
    ):
        self.store = ShieldStore(db_path)
        self.admin_ids = set(admin_ids)
        self.rules = list(rules)
        self.block_mode = block_mode
        self.shadow_reply = shadow_reply
        self.notify_admins_on_autoblock = notify_admins_on_autoblock

    # ----- public API -----

    def install(self, application: Application) -> None:
        """Register handlers. Idempotent within an Application."""
        application.add_handler(
            TypeHandler(Update, self._gate),
            group=GATE_GROUP,
        )
        admin_filter = filters.User(list(self.admin_ids)) if self.admin_ids else None
        application.add_handler(
            CommandHandler("block", self._cmd_block, filters=admin_filter),
            group=ADMIN_GROUP,
        )
        application.add_handler(
            CommandHandler("unblock", self._cmd_unblock, filters=admin_filter),
            group=ADMIN_GROUP,
        )
        application.add_handler(
            CommandHandler("blocked", self._cmd_blocked, filters=admin_filter),
            group=ADMIN_GROUP,
        )
        application.add_handler(
            CommandHandler("shieldstats", self._cmd_stats, filters=admin_filter),
            group=ADMIN_GROUP,
        )
        logger.info(
            "tgshield installed: %d rules, mode=%s, %d admins",
            len(self.rules),
            self.block_mode.value,
            len(self.admin_ids),
        )

    # ----- gate -----

    async def _gate(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        user = update.effective_user
        if user is None:
            return
        if user.id in self.admin_ids:
            return  # admin bypass

        # Persistent blocklist comes first — cheap lookup.
        if self.store.is_blocked(user.id):
            await self._handle_blocked(update, context, reason="blocklist")
            raise ApplicationHandlerStop

        # Then the rule chain.
        for rule in self.rules:
            try:
                reason = await rule.check(update, context, self.store)
            except Exception as e:
                logger.exception("rule '%s' raised: %s", rule.name, e)
                continue
            if reason:
                logger.info(
                    "shield: blocking user %s via rule '%s' (%s)",
                    user.id,
                    rule.name,
                    reason,
                )
                # Auto-block on rate-limit triggers (configured per-rule).
                if getattr(rule, "auto_block", False):
                    self.store.block(
                        user.id,
                        username=user.username,
                        reason=f"auto:{rule.name}",
                    )
                if self.notify_admins_on_autoblock:
                    await self._notify_admins(
                        context,
                        f"🛡 Shield blocked {user.id} "
                        f"(@{user.username or 'no_username'}) — {reason}",
                    )
                await self._handle_blocked(update, context, reason=reason)
                raise ApplicationHandlerStop

    async def _handle_blocked(
        self,
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        *,
        reason: str,
    ) -> None:
        if self.block_mode == BlockMode.SILENT:
            return
        if self.block_mode == BlockMode.SHADOW:
            try:
                if update.callback_query:
                    await update.callback_query.answer()
                if update.message:
                    await update.message.reply_text(self.shadow_reply)
            except Exception as e:
                logger.debug("shadow reply failed: %s", e)
            return
        if self.block_mode == BlockMode.MAZE:
            # TODO(spammer-maze): route into a honeypot conv handler that
            # wastes the spammer's time with fake flows. For now treat
            # like SILENT so nothing leaks back to the user.
            return

    # ----- admin commands -----

    async def _cmd_block(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        if not context.args:
            await update.message.reply_text("Usage: /block <user_id> [reason]")
            return
        try:
            user_id = int(context.args[0])
        except ValueError:
            await update.message.reply_text("user_id must be an integer")
            return
        reason = " ".join(context.args[1:]) or "manual"
        self.store.block(
            user_id, reason=reason, by=update.effective_user.id
        )
        await update.message.reply_text(f"🛡 Blocked {user_id} — {reason}")

    async def _cmd_unblock(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        if not context.args:
            await update.message.reply_text("Usage: /unblock <user_id>")
            return
        try:
            user_id = int(context.args[0])
        except ValueError:
            await update.message.reply_text("user_id must be an integer")
            return
        if self.store.unblock(user_id):
            await update.message.reply_text(f"✅ Unblocked {user_id}")
        else:
            await update.message.reply_text(f"User {user_id} was not blocked")

    async def _cmd_blocked(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        rows = self.store.list_blocked(limit=30)
        if not rows:
            await update.message.reply_text("No blocked users.")
            return
        lines = ["🛡 *Blocked users*"]
        for r in rows:
            uname = f"@{r['username']}" if r["username"] else "(no username)"
            lines.append(
                f"• `{r['user_id']}` {uname} — {r['reason']} "
                f"[{r['blocked_at'][:19]}]"
            )
        await update.message.reply_text(
            "\n".join(lines), parse_mode="Markdown"
        )

    async def _cmd_stats(
        self, update: Update, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        s = self.store.stats()
        await update.message.reply_text(
            f"🛡 *Shield stats*\n"
            f"• Blocked users: {s['blocked_users']}\n"
            f"• Events recorded: {s['total_events']}\n"
            f"• Events (last 24h): {s['events_last_24h']}\n"
            f"• Mode: `{self.block_mode.value}`",
            parse_mode="Markdown",
        )

    async def _notify_admins(
        self, context: ContextTypes.DEFAULT_TYPE, text: str
    ) -> None:
        for aid in self.admin_ids:
            try:
                await context.bot.send_message(chat_id=aid, text=text)
            except Exception as e:
                logger.debug("admin notify failed for %s: %s", aid, e)
