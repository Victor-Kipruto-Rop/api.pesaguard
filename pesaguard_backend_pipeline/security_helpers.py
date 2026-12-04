"""Compatibility imports for shared request security helpers."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.core.security import request_security as _request_security

sys.modules[__name__] = _request_security
