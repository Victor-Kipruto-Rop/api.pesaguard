import importlib


def test_legacy_security_helpers_import_is_the_canonical_module():
    legacy_module = importlib.import_module("security_helpers")
    canonical_module = importlib.import_module(
        "pesaguard.core.security.request_security"
    )

    assert legacy_module is canonical_module
