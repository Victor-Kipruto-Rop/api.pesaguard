"""Compatibility alias for canonical Support and Sales submission routes."""

from __future__ import annotations

import sys

from pesaguard.modules.support import public_sales_support as _implementation

sys.modules[__name__] = _implementation
