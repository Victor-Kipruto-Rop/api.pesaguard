"""Compatibility imports for identity service-to-service authentication."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.identity import service_auth as _service_auth

sys.modules[__name__] = _service_auth
