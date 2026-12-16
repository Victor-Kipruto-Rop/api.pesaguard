"""Compatibility imports for the shared rate limiter."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.infrastructure.cache import rate_limiter as _rate_limiter

sys.modules[__name__] = _rate_limiter
