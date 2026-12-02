"""Compatibility alias for notifications worker."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.workers.notifications import worker as _worker

if __name__ == "__main__":
    _worker.main()

sys.modules[__name__] = _worker
