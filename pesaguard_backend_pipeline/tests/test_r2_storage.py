from io import BytesIO
import sys
from types import ModuleType, SimpleNamespace

from pesaguard_backend_pipeline.batch_ingestion import ObjectStorage
from pesaguard_backend_pipeline.r2_storage import (
    R2ObjectStore,
    document_object_key,
)


def test_legacy_r2_import_is_the_canonical_storage_module():
    import r2_storage
    from pesaguard.infrastructure.storage import r2

    import pesaguard_backend_pipeline.r2_storage as package_legacy

    assert r2_storage is package_legacy is r2


class FakeR2Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kwargs):
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

    def upload_fileobj(self, content, bucket, key, **_kwargs):
        self.objects[(bucket, key)] = content.read()

    def get_object(self, **kwargs):
        content = self.objects[(kwargs["Bucket"], kwargs["Key"])]
        return {"Body": BytesIO(content)}

    def delete_object(self, **kwargs):
        self.objects.pop((kwargs["Bucket"], kwargs["Key"]), None)


def test_r2_document_round_trip(monkeypatch):
    client = FakeR2Client()
    monkeypatch.setenv("PESAGUARD_DOCUMENT_STORAGE", "r2")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-test")
    monkeypatch.setitem(
        sys.modules,
        "boto3",
        SimpleNamespace(client=lambda *args, **kwargs: client),
    )

    store = R2ObjectStore()
    key = document_object_key(
        "tenant-a",
        "user-a",
        "document-a",
        "certificate.pdf",
    )
    payload = b"encrypted-document-payload"
    store.put(key, payload, "application/octet-stream")

    assert store.get(key) == payload
    store.delete(key)
    assert (store.bucket, key) not in client.objects


def test_document_object_key_is_tenant_scoped_and_sanitized(monkeypatch):
    monkeypatch.setenv("PESAGUARD_DOCUMENT_OBJECT_PREFIX", "onboarding-evidence")

    key = document_object_key(
        "tenant/a",
        "user\\b",
        "document-c",
        "../../certificate.pdf",
    )

    assert key == "onboarding-evidence/tenant_a/user_b/document-c/certificate.pdf"


def test_import_storage_streams_objects_to_r2(monkeypatch):
    client = FakeR2Client()
    boto3 = ModuleType("boto3")
    boto3.__path__ = []
    boto3.client = lambda *args, **kwargs: client
    boto3_s3 = ModuleType("boto3.s3")
    boto3_s3.__path__ = []
    transfer = ModuleType("boto3.s3.transfer")
    transfer.TransferConfig = lambda **kwargs: kwargs
    monkeypatch.setitem(sys.modules, "boto3", boto3)
    monkeypatch.setitem(sys.modules, "boto3.s3", boto3_s3)
    monkeypatch.setitem(sys.modules, "boto3.s3.transfer", transfer)
    for name in (
        "PESAGUARD_ENVIRONMENT",
        "PESAGUARD_ENV",
        "ENVIRONMENT",
        "FLASK_ENV",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    monkeypatch.setenv("PESAGUARD_IMPORT_STORAGE_BACKEND", "r2")
    monkeypatch.setenv("CLOUDFLARE_R2_ACCOUNT_ID", "a" * 32)
    monkeypatch.setenv("CLOUDFLARE_R2_ACCESS_KEY_ID", "test-access")
    monkeypatch.setenv("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "test-secret")
    monkeypatch.setenv("CLOUDFLARE_R2_BUCKET", "pesaguard-test")

    storage = ObjectStorage()
    payload = b"expected-reference,amount\ninvoice-1,12.30\n"
    key = storage.put(
        "tenant-a",
        "job-a",
        "expected.csv",
        BytesIO(payload),
        source="expected-ledger",
    )

    assert storage.get(key) == payload
    storage.delete(key)
    assert (storage._r2.bucket, key) not in client.objects


def test_local_import_storage_is_rejected_in_production(monkeypatch):
    from pesaguard_backend_pipeline.batch_ingestion import BatchImportError

    for name in (
        "PESAGUARD_ENVIRONMENT",
        "PESAGUARD_ENV",
        "ENVIRONMENT",
        "FLASK_ENV",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("PESAGUARD_IMPORT_STORAGE_BACKEND", "local")

    try:
        ObjectStorage()
    except BatchImportError as exc:
        assert "not allowed" in str(exc)
    else:
        raise AssertionError("production must not use local import storage")
