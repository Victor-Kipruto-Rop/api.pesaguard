import importlib


def test_legacy_rate_limiter_import_is_the_canonical_module():
    legacy_module = importlib.import_module("rate_limiter")
    canonical_module = importlib.import_module(
        "pesaguard.infrastructure.cache.rate_limiter"
    )

    assert legacy_module is canonical_module
