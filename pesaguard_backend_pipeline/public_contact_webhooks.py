"""Compatibility alias for canonical Support contact webhooks."""

from __future__ import annotations

import sys

from pesaguard.modules.support import public_contact_webhooks as _implementation

sys.modules[__name__] = _implementation
