"""Cross-repository path contract against the routers actually mounted by the API.

Run in the multi-repository workspace; single-repository CI can set
PESAGUARD_ADMIN_SOURCE to an admin checkout's src directory.
This checks route registration, not authenticated workflow execution.
"""

import os
from pathlib import Path
import re

import pytest


def _canonical(path):
    path = path.split("?", 1)[0]
    path = re.sub(r"\$\{[^}]+\}", "{}", path)
    path = re.sub(r"\{[^}]*\}|<[^>]+>", "{}", path)
    return path


def test_admin_frontend_literal_paths_are_registered():
    source = Path(os.environ.get(
        "PESAGUARD_ADMIN_SOURCE",
        str(Path(__file__).resolve().parents[3] / "admin.pesaguard" / "src"),
    ))
    if not source.is_dir():
        pytest.skip("Admin checkout unavailable; set PESAGUARD_ADMIN_SOURCE")

    from pesaguard.main import app
    from pesaguard_backend_pipeline.app_4_advanced_features import app as auth
    from pesaguard_backend_pipeline.api.dashboard_app import app as dashboard

    registered = {_canonical(path) for path in app.openapi()["paths"]}
    registered.update(_canonical(rule.rule) for rule in dashboard.url_map.iter_rules())
    registered.update(
        _canonical("/api/v1" + rule.rule)
        for rule in auth.url_map.iter_rules()
        if rule.rule.startswith("/auth/")
    )
    referenced = set()
    for file in source.glob("*.ts*"):
        referenced.update(
            _canonical(match)
            for match in re.findall(r'''["'`](/api/v1/[^"'`\s]+)["'`]''', file.read_text())
        )
    assert len(referenced) >= 30, "Frontend route discovery unexpectedly lost coverage"
    assert not referenced - registered, f"Unregistered admin API paths: {sorted(referenced - registered)}"
