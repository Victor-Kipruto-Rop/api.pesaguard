"""Compatibility imports for shared tracing and observability setup."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.infrastructure.observability import tracing as _tracing

sys.modules[__name__] = _tracing
