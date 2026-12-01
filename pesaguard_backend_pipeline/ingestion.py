"""Compatibility alias for transaction ingestion."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.transactions.application import ingestion as _ingestion

sys.modules[__name__] = _ingestion
