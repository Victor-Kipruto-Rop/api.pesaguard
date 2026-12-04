"""Compatibility alias for the canonical Support request lifecycle policy."""

from __future__ import annotations

import sys

from pesaguard.modules.support import lifecycle as _implementation

sys.modules[__name__] = _implementation
