"""Block-mode behaviors.

When a user is blocked (either via the persistent blocklist or by tripping
a rule), the shield decides what the user sees:

- ``SILENT``  — drop the update entirely. Bot behaves as if dead. Default.
- ``SHADOW``  — send a canned acknowledgement so the user thinks the
                message went through, then quietly do nothing else.
- ``MAZE``    — TODO: route the user into a honeypot conversation flow
                that wastes their time. For now behaves as ``SILENT``.
"""

from __future__ import annotations

from enum import Enum


class BlockMode(str, Enum):
    SILENT = "silent"
    SHADOW = "shadow"
    MAZE = "maze"
