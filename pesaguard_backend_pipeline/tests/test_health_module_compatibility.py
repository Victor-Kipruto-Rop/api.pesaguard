import importlib


def test_legacy_health_imports_resolve_to_shared_implementation():
    canonical = importlib.import_module("pesaguard.infrastructure.observability.health")
    package_compatibility = importlib.import_module("pesaguard_backend_pipeline.health")
    top_level_compatibility = importlib.import_module("health")

    assert package_compatibility is canonical
    assert top_level_compatibility is canonical
