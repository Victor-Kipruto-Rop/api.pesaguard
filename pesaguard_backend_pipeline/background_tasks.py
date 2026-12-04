"""Compatibility import for the canonical RQ task registry."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.workers import rq_tasks as _rq_tasks

sys.modules[__name__] = _rq_tasks
