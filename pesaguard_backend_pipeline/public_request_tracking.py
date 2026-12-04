"""Compatibility alias for the canonical Support request-tracking routes."""

from __future__ import annotations

import sys

from pesaguard.modules.support import public_request_tracking as _implementation

sys.modules[__name__] = _implementation
