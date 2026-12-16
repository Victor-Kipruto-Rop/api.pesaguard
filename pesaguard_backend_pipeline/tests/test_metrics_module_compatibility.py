import importlib


def test_legacy_metrics_imports_resolve_to_shared_implementation():
    canonical = importlib.import_module("pesaguard.infrastructure.observability.metrics")
    package_compatibility = importlib.import_module("pesaguard_backend_pipeline.metrics")
    top_level_compatibility = importlib.import_module("metrics")

    assert package_compatibility is canonical
    assert top_level_compatibility is canonical
