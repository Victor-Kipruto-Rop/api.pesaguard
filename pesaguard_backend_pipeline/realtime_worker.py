"""Compatibility alias for realtime ingestion worker."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.workers.ingestion import realtime as _realtime

sys.modules[__name__] = _realtime
