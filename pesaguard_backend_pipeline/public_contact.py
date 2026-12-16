"""Compatibility alias for canonical Support contact routes and helpers."""

from __future__ import annotations

import sys

from pesaguard.modules.support import public_contact as _implementation

sys.modules[__name__] = _implementation
