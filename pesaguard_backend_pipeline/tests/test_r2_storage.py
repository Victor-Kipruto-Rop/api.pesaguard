from io import BytesIO
import sys
from types import SimpleNamespace

from pesaguard_backend_pipeline.r2_storage import (
    R2ObjectStore,
    document_object_key,
)


class FakeR2Client:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kwargs):
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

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
