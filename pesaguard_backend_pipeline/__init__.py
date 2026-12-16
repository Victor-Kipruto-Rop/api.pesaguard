"""PesaGuard backend package compatibility layer."""

import importlib
import os
import sys

PACKAGE_ROOT = os.path.dirname(__file__)
if PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, PACKAGE_ROOT)


# Load deployment values before compatibility imports read configuration.
from . import environment as _environment

sys.modules.setdefault("environment", _environment)

# Provide stable top-level module aliases so the package and the legacy
# top-level imports resolve to the same module objects during tests and local runs.
for module_name in [
    "models",
    "action_audit",
    "auth_rbac",
    "data_protection",
    "event_store",
    "export_routes",
    "health",
    "init_db",
    "logging_utils",
    "normalization",
    "observability",
    "producer",
    "rate_limiter",
    "security_helpers",
    "tenant_organization_service",
    "tenant_org_dashboard",
    "tenant_org_routes",
    "tenant_settings",
    "validators",
    "workflow_models",
]:
    if (
        os.getenv("PESAGUARD_MIGRATION_METADATA_ONLY") == "1"
        and module_name not in {"models", "action_audit"}
    ):
        continue
    legacy_module = sys.modules.get(module_name)
    expected_module_path = os.path.join(PACKAGE_ROOT, f"{module_name}.py")
    if (
        legacy_module is not None
        and os.path.realpath(getattr(legacy_module, "__file__", ""))
        == os.path.realpath(expected_module_path)
    ):
        module = legacy_module
        sys.modules.setdefault(
            f"pesaguard_backend_pipeline.{module_name}",
            legacy_module,
        )
    else:
        try:
            module = importlib.import_module(
                f"pesaguard_backend_pipeline.{module_name}"
            )
        except ImportError:
            continue
    sys.modules.setdefault(module_name, module)

try:
    _communications = sys.modules.get("communications")
    expected_communications_init = os.path.join(
        PACKAGE_ROOT, "communications", "__init__.py"
    )
    if (
        _communications is None
        or os.path.realpath(getattr(_communications, "__file__", ""))
        != os.path.realpath(expected_communications_init)
    ):
        _communications = importlib.import_module("pesaguard_backend_pipeline.communications")
    sys.modules["communications"] = _communications
    sys.modules["pesaguard_backend_pipeline.communications"] = _communications
    setattr(sys.modules[__name__], "communications", _communications)

    _communications_models = sys.modules.get("communications.models")
    expected_communications_models = os.path.join(
        PACKAGE_ROOT, "communications", "models.py"
    )
    if (
        _communications_models is None
        or os.path.realpath(getattr(_communications_models, "__file__", ""))
        != os.path.realpath(expected_communications_models)
    ):
        _communications_models = importlib.import_module(
            "pesaguard_backend_pipeline.communications.models"
        )
    sys.modules["communications.models"] = _communications_models
    sys.modules["pesaguard_backend_pipeline.communications.models"] = _communications_models
    _communications.models = _communications_models
except ImportError:
    pass
