import importlib


def test_legacy_internal_service_auth_import_is_the_canonical_module():
    legacy_module = importlib.import_module("internal_service_auth")
    canonical_module = importlib.import_module(
        "pesaguard.modules.identity.service_auth"
    )

    assert legacy_module is canonical_module
