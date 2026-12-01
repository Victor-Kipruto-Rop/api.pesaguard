"""Compatibility alias for scheduled reporting domain."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.reporting import scheduled_reports as _reports

sys.modules[__name__] = _reports
