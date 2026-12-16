"""Compatibility alias for investigation fraud events."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.investigations import fraud_events as _events

sys.modules[__name__] = _events
