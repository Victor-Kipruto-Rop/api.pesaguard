import importlib


def test_legacy_action_audit_import_is_the_canonical_module():
    legacy_module = importlib.import_module("action_audit")
    canonical_module = importlib.import_module(
        "pesaguard.modules.audit.action_audit"
    )
    from pesaguard.infrastructure.database import Base
    from pesaguard_backend_pipeline import models

    assert legacy_module is canonical_module
    assert canonical_module.Base is models.Base is Base
