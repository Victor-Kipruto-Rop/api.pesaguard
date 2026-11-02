from io import BytesIO
from pathlib import Path

import pytest
import yaml

from r2_storage import (
    R2StorageConfigurationError,
    R2ObjectStore,
    R2Settings,
    build_document_key,
    create_s3_client,
)


def valid_environment():
    return {
        "CLOUDFLARE_R2_ACCOUNT_ID": "a" * 32,
        "CLOUDFLARE_R2_ACCESS_KEY_ID": "access-key",
        "CLOUDFLARE_R2_SECRET_ACCESS_KEY": "secret-key",
        "CLOUDFLARE_R2_BUCKET": "pesaguard-compliance-vault",
        "CLOUDFLARE_R2_BUCKET_LOCK_CONFIGURED": "true",
    }


def test_r2_settings_use_account_endpoint_auto_region_and_virtual_addressing():
    settings = R2Settings.from_environment(valid_environment())
    calls = {}

    def client_factory(service_name, **kwargs):
        calls["service_name"] = service_name
        calls.update(kwargs)
        return object()

    create_s3_client(settings, client_factory=client_factory)

    assert calls["service_name"] == "s3"
    assert calls["endpoint_url"] == f"https://{'a' * 32}.r2.cloudflarestorage.com"
    assert calls["region_name"] == "auto"
    assert calls["config"].s3["addressing_style"] == "virtual"


def test_r2_settings_fail_closed_without_confirmed_bucket_lock():
    environment = valid_environment()
    environment["CLOUDFLARE_R2_BUCKET_LOCK_CONFIGURED"] = "false"

    with pytest.raises(R2StorageConfigurationError, match="bucket lock"):
        R2Settings.from_environment(environment)


def test_r2_settings_accept_existing_environment_names_and_endpoint():
    environment = {
        "R2_ACCOUNT_ID": "a" * 32,
        "R2_ACCESS_KEY_ID": "access-key",
        "R2_SECRET_ACCESS_KEY": "secret-key",
        "R2_BUCKET_NAME": "pesaguard-compliance-vault",
        "R2_ENDPOINT": f"https://{'a' * 32}.r2.cloudflarestorage.com",
        "R2_BUCKET_LOCK_CONFIGURED": "true",
    }

    settings = R2Settings.from_environment(environment)

    assert settings.bucket == "pesaguard-compliance-vault"
    assert settings.endpoint_url == f"https://{'a' * 32}.r2.cloudflarestorage.com"


def test_r2_settings_reject_non_account_endpoint():
    environment = {
        "R2_ACCOUNT_ID": "a" * 32,
        "R2_ACCESS_KEY_ID": "access-key",
        "R2_SECRET_ACCESS_KEY": "secret-key",
        "R2_BUCKET_NAME": "pesaguard-compliance-vault",
        "R2_ENDPOINT": "http://attacker.example",
        "R2_BUCKET_LOCK_CONFIGURED": "true",
    }

    with pytest.raises(R2StorageConfigurationError, match="endpoint"):
        R2Settings.from_environment(environment)


def test_r2_settings_separates_bucket_name_from_configured_object_prefix():
    environment = valid_environment()
    environment["CLOUDFLARE_R2_BUCKET"] = (
        "pesaguard-private-documents/pesaguard-documents/"
    )

    settings = R2Settings.from_environment(environment)

    assert settings.bucket == "pesaguard-private-documents"
    assert settings.object_prefix == "pesaguard-documents"


def test_r2_settings_accepts_separate_bucket_and_prefix_variables():
    environment = valid_environment()
    environment.pop("CLOUDFLARE_R2_BUCKET")
    environment["R2_BUCKET_NAME"] = "pesaguard-private-documents"
    environment["R2_OBJECT_PREFIX"] = "pesaguard-documents/"

    settings = R2Settings.from_environment(environment)

    assert settings.bucket == "pesaguard-private-documents"
    assert settings.object_prefix == "pesaguard-documents"


def test_r2_settings_rejects_duplicate_inline_and_separate_prefixes():
    environment = valid_environment()
    environment.pop("CLOUDFLARE_R2_BUCKET")
    environment["R2_BUCKET_NAME"] = "pesaguard-private-documents/inline"
    environment["R2_OBJECT_PREFIX"] = "separate"

    with pytest.raises(R2StorageConfigurationError, match="either"):
        R2Settings.from_environment(environment)


def test_r2_settings_keep_alias_environment_fail_closed_without_lock_attestation():
    environment = {
        "R2_ACCOUNT_ID": "a" * 32,
        "R2_ACCESS_KEY_ID": "access-key",
        "R2_SECRET_ACCESS_KEY": "secret-key",
        "R2_BUCKET_NAME": "pesaguard-compliance-vault",
    }

    with pytest.raises(R2StorageConfigurationError, match="bucket lock"):
        R2Settings.from_environment(environment)


def test_local_compose_passes_r2_secrets_only_to_api_and_verification_worker():
    compose_path = Path(__file__).resolve().parents[2] / "infra" / "compose.dev.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    expected = {
        "R2_ACCOUNT_ID",
        "R2_ACCESS_KEY_ID",
        "R2_SECRET_ACCESS_KEY",
        "R2_BUCKET_NAME",
        "R2_OBJECT_PREFIX",
        "R2_ENDPOINT",
        "R2_BUCKET_LOCK_CONFIGURED",
    }
    api_environment = set(compose["services"]["dashboard_api"]["environment"])
    worker_environment = set(compose["services"]["rq_worker"]["environment"])
    services = compose["services"]

    assert compose["x-r2-environment"]["R2_BUCKET_LOCK_CONFIGURED"] == (
        "${R2_BUCKET_LOCK_CONFIGURED:-false}"
    )
    assert expected <= api_environment
    assert expected <= worker_environment
    for service_name, service in services.items():
        if service_name not in {"dashboard_api", "rq_worker"}:
            assert expected.isdisjoint(set(service.get("environment", {})))


def test_document_keys_are_tenant_scoped_and_write_once():
    key = build_document_key("tenant-42", "certificate.pdf", "upload-123")

    assert key == "orgs/tenant-42/documents/upload-123_certificate.pdf"
    with pytest.raises(ValueError):
        build_document_key("../other-tenant", "certificate.pdf", "upload-123")


def test_store_streams_to_r2_with_digest_and_content_type():
    class FakeS3:
        def __init__(self):
            self.request = None

        def put_object(self, **kwargs):
            self.request = kwargs
            self.request["body_bytes"] = kwargs["Body"].read()

    client = FakeS3()
    settings = R2Settings.from_environment(valid_environment())
    store = R2ObjectStore(settings, client)
    body = BytesIO(b"%PDF-1.7\ncompliance evidence")

    store.put_object(
        "orgs/tenant-42/documents/upload-123_certificate.pdf",
        body,
        "application/pdf",
        "a" * 64,
        28,
    )

    assert client.request["Bucket"] == "pesaguard-compliance-vault"
    assert client.request["Key"].startswith("orgs/tenant-42/documents/")
    assert client.request["ContentType"] == "application/pdf"
    assert client.request["Metadata"] == {"sha256": "a" * 64}
    assert client.request["ContentLength"] == 28
    assert client.request["body_bytes"] == b"%PDF-1.7\ncompliance evidence"


def test_store_applies_configured_prefix_consistently_for_object_operations():
    class FakeS3:
        def __init__(self):
            self.keys = []

        def put_object(self, **kwargs):
            self.keys.append(kwargs["Key"])

        def get_object(self, **kwargs):
            self.keys.append(kwargs["Key"])
            return {"Body": BytesIO(b"%PDF-1.7\ncompliance evidence")}

        def delete_object(self, **kwargs):
            self.keys.append(kwargs["Key"])

    environment = valid_environment()
    environment["CLOUDFLARE_R2_BUCKET"] = (
        "pesaguard-private-documents/pesaguard-documents/"
    )
    client = FakeS3()
    store = R2ObjectStore(R2Settings.from_environment(environment), client)
    key = build_document_key("tenant-42", "certificate.pdf", "upload-123")

    store.put_object(key, BytesIO(b"%PDF-1.7"), "application/pdf", "a" * 64, 8)
    store.get_object(key)
    store.delete_object(key)

    assert client.keys == [
        f"pesaguard-documents/{key}",
        f"pesaguard-documents/{key}",
        f"pesaguard-documents/{key}",
    ]


@pytest.mark.parametrize(
    "bucket_value",
    [
        "pesaguard-private-documents/../other-bucket",
        "pesaguard-private-documents//invalid-prefix",
        "pesaguard-private-documents/prefix\\nested",
    ],
)
def test_r2_settings_rejects_unsafe_object_prefix(bucket_value):
    environment = valid_environment()
    environment["CLOUDFLARE_R2_BUCKET"] = bucket_value

    with pytest.raises(R2StorageConfigurationError, match="prefix"):
        R2Settings.from_environment(environment)
