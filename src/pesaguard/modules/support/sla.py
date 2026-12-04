"""Canonical configurable Support SLA calculations."""

from __future__ import annotations

import sys
from pathlib import Path

_REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
if str(_REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPOSITORY_ROOT))

from pesaguard_backend_pipeline.support_sla import (  # noqa: E402
    enquiry_sla_deadline,
    support_sla_deadline,
)

__all__ = ["enquiry_sla_deadline", "support_sla_deadline"]
