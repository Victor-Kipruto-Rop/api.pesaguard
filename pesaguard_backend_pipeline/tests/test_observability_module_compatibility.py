import importlib


def test_legacy_observability_imports_resolve_to_shared_implementation():
    canonical = importlib.import_module("pesaguard.infrastructure.observability.tracing")
    package_compatibility = importlib.import_module("pesaguard_backend_pipeline.observability")
    top_level_compatibility = importlib.import_module("observability")

    assert package_compatibility is canonical
    assert top_level_compatibility is canonical
