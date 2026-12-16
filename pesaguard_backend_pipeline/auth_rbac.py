"""Compatibility imports for identity authentication and authorization."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.identity import auth_rbac as _identity

sys.modules[__name__] = _identity
