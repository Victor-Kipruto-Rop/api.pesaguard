"""Compatibility import for the canonical R2 storage adapter."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.infrastructure.storage import r2 as _r2

sys.modules[__name__] = _r2
sys.modules.setdefault("r2_storage", _r2)
