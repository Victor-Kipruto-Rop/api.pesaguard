"""Compatibility alias for canonical Support request-management routes."""

from __future__ import annotations

import sys

from pesaguard.modules.support import request_management as _implementation

sys.modules[__name__] = _implementation
