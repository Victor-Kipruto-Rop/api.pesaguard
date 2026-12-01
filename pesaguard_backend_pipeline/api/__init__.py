"""PesaGuard dashboard API package compatibility."""

from __future__ import annotations

import sys

from pesaguard_backend_pipeline.api import dashboard_app as _dashboard_app

sys.modules.setdefault("api.dashboard_app", _dashboard_app)
