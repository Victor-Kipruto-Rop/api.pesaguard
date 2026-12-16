"""Compatibility alias for the platform administration routes."""

import sys

from pesaguard.modules.platform_admin import api as _implementation

sys.modules[__name__] = _implementation
