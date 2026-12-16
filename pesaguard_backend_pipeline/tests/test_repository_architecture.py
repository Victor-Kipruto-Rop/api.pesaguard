from pathlib import Path
import re


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def test_canonical_proxy_config_is_exported_by_compatibility_module():
    from pesaguard.core.config.proxy_config import (
        TrustedProxyConfig,
        load_trusted_proxy_config,
    )
    from pesaguard_backend_pipeline import proxy_config

    assert proxy_config.TrustedProxyConfig is TrustedProxyConfig
    assert proxy_config.load_trusted_proxy_config is load_trusted_proxy_config


def test_new_src_modules_do_not_use_bare_legacy_app_imports():
    src_root = REPOSITORY_ROOT / "src" / "pesaguard"
    forbidden = (
        r"^from app_[A-Za-z0-9_]* import",
        r"^import app_[A-Za-z0-9_]*",
        r"^from models import",
        r"^from environment import",
    )

    for path in src_root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for pattern in forbidden:
            assert not re.search(pattern, text, flags=re.MULTILINE), (
                f"{path.relative_to(REPOSITORY_ROOT)} contains forbidden bare import {pattern}"
            )


def test_canonical_asgi_app_retains_required_mounts():
    from pesaguard.main import app

    mounted_paths = {
        getattr(route, "path", None)
        for route in app.routes
    }
    assert {"/", "/health", "/livez", "/readyz", "/auth", "/webhook"} <= mounted_paths


def test_package_and_environment_metadata_are_present():
    assert (REPOSITORY_ROOT / "pyproject.toml").is_file()
    assert (REPOSITORY_ROOT / ".gitignore").is_file()


def test_canonical_data_platform_namespaces_are_present():
    from pesaguard.data_platform import quality
    from pesaguard.data_platform import lineage
    from pesaguard.data_platform import storage
    from pesaguard.data_platform import transformations

    assert quality.run_data_quality
    assert lineage.build_lineage
    assert lineage.record_lineage
    assert storage.raw_object_partition
    assert transformations.RawDatasetLoader


def test_canonical_messaging_namespaces_are_present():
    from pesaguard.infrastructure.messaging import contracts
    from pesaguard.infrastructure.messaging import store

    assert contracts.EventEnvelope
    assert store.EventStore
