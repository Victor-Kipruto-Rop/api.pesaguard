import importlib


def test_legacy_logging_imports_resolve_to_shared_implementation():
    canonical = importlib.import_module("pesaguard.infrastructure.observability.logging")
    package_compatibility = importlib.import_module("pesaguard_backend_pipeline.logging_utils")
    top_level_compatibility = importlib.import_module("logging_utils")

    assert package_compatibility is canonical
    assert top_level_compatibility is canonical
