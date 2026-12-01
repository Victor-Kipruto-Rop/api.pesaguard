"""Compatibility entry point for the scheduled report worker."""

import sys
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from pesaguard.modules.reporting.scheduled_reports import (  # noqa: F401
    generate_report_for_tenant,
    get_all_active_tenants,
)

__all__ = ["generate_report_for_tenant", "get_all_active_tenants"]