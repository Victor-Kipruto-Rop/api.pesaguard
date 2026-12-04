"""Compatibility alias for canonical Support administration routes."""

from __future__ import annotations

import sys

from pesaguard.modules.support import public_contact_admin as _implementation

sys.modules[__name__] = _implementation
