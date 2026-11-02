"""Cloudflare R2 storage helpers for private onboarding evidence."""

from __future__ import annotations

import os
import re
from typing import BinaryIO, Callable, Mapping
from urllib.parse import urlsplit


class R2StorageConfigurationError(RuntimeError):
    """Raised when private R2 storage is not configured safely."""


class R2StorageError(RuntimeError):
    """Raised when Cloudflare R2 cannot complete an object operation."""


class R2Settings:
    def __init__(
        self,
        account_id: str,
        access_key_id: str,
        secret_access_key: str,
        bucket: str,
        endpoint_url: str | None = None,
        object_prefix: str = "",
    ) -> None:
        self.account_id = account_id
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.bucket = bucket
        self._endpoint_url = endpoint_url
        self.object_prefix = object_prefix

    @classmethod
    def from_environment(cls, environment: Mapping[str, str] | None = None) -> "R2Settings":
        values = os.environ if environment is None else environment

        def setting(primary: str, existing: str) -> str:
            return values.get(primary, "").strip() or values.get(existing, "").strip()

        account_id = setting("CLOUDFLARE_R2_ACCOUNT_ID", "R2_ACCOUNT_ID")
        access_key_id = setting("CLOUDFLARE_R2_ACCESS_KEY_ID", "R2_ACCESS_KEY_ID")
        secret_access_key = setting("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "R2_SECRET_ACCESS_KEY")
        bucket_setting = setting("CLOUDFLARE_R2_BUCKET", "R2_BUCKET_NAME")
        bucket, has_inline_prefix, inline_prefix = bucket_setting.partition("/")
        object_prefix = setting("CLOUDFLARE_R2_OBJECT_PREFIX", "R2_OBJECT_PREFIX")
        if has_inline_prefix:
            if object_prefix:
                raise R2StorageConfigurationError(
                    "Set the R2 object prefix either in the bucket path or separately, not both."
                )
            object_prefix = inline_prefix
        if object_prefix.startswith("/"):
            raise R2StorageConfigurationError("Cloudflare R2 object prefix is invalid.")
        if object_prefix.endswith("/"):
            object_prefix = object_prefix[:-1]
        if not all((account_id, access_key_id, secret_access_key, bucket)):
            raise R2StorageConfigurationError("Cloudflare R2 credentials and bucket are required.")
        if not re.fullmatch(r"[a-fA-F0-9]{32}", account_id):
            raise R2StorageConfigurationError("Cloudflare R2 account ID is invalid.")
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?", bucket):
            raise R2StorageConfigurationError("Cloudflare R2 bucket name is invalid.")
        if object_prefix and (
            len(object_prefix) > 512
            or "\\" in object_prefix
            or "\x00" in object_prefix
            or any(part in {"", ".", ".."} for part in object_prefix.split("/"))
        ):
            raise R2StorageConfigurationError("Cloudflare R2 object prefix is invalid.")
        if setting(
            "CLOUDFLARE_R2_BUCKET_LOCK_CONFIGURED",
            "R2_BUCKET_LOCK_CONFIGURED",
        ).lower() != "true":
            raise R2StorageConfigurationError(
                "Confirm the Cloudflare bucket lock is configured before storing compliance evidence."
            )
        endpoint_url = setting("CLOUDFLARE_R2_ENDPOINT", "R2_ENDPOINT")
        if endpoint_url:
            parsed_endpoint = urlsplit(endpoint_url)
            expected_host = f"{account_id.lower()}.r2.cloudflarestorage.com"
            if (
                parsed_endpoint.scheme != "https"
                or parsed_endpoint.netloc.lower() != expected_host
                or parsed_endpoint.path not in {"", "/"}
                or parsed_endpoint.query
                or parsed_endpoint.fragment
            ):
                raise R2StorageConfigurationError(
                    "Cloudflare R2 endpoint must use the account's HTTPS R2 endpoint."
                )
            endpoint_url = f"https://{expected_host}"
        return cls(
            account_id,
            access_key_id,
            secret_access_key,
            bucket,
            endpoint_url,
            object_prefix,
        )

    @property
    def endpoint_url(self) -> str:
        return self._endpoint_url or f"https://{self.account_id}.r2.cloudflarestorage.com"


def create_s3_client(
    settings: R2Settings,
    client_factory: Callable[..., object] | None = None,
) -> object:
    if client_factory is None:
        import boto3
        from botocore.config import Config

        client_factory = boto3.client
        config = Config(s3={"addressing_style": "virtual"})
    else:
        from botocore.config import Config

        config = Config(s3={"addressing_style": "virtual"})
    return client_factory(
        "s3",
        endpoint_url=settings.endpoint_url,
        aws_access_key_id=settings.access_key_id,
        aws_secret_access_key=settings.secret_access_key,
        region_name="auto",
        config=config,
    )


def build_document_key(tenant_id: str, filename: str, upload_id: str) -> str:
    safe_parts = (tenant_id, upload_id, filename)
    if any(
        not isinstance(part, str)
        or not part
        or part in {".", ".."}
        or "/" in part
        or "\\" in part
        or "\x00" in part
        for part in safe_parts
    ):
        raise ValueError("A safe tenant, upload identifier, and filename are required.")
    return f"orgs/{tenant_id}/documents/{upload_id}_{filename}"


class R2ObjectStore:
    def __init__(self, settings: R2Settings, client: object) -> None:
        self.settings = settings
        self.client = client

    def _object_key(self, key: str) -> str:
        if not self.settings.object_prefix:
            return key
        return f"{self.settings.object_prefix}/{key}"

    def put_object(
        self,
        key: str,
        body: BinaryIO,
        content_type: str,
        sha256: str,
        content_length: int,
    ) -> None:
        try:
            self.client.put_object(
                Bucket=self.settings.bucket,
                Key=self._object_key(key),
                Body=body,
                ContentType=content_type,
                Metadata={"sha256": sha256},
                ContentLength=content_length,
            )
        except Exception as exc:
            from botocore.exceptions import BotoCoreError

            if isinstance(exc, BotoCoreError):
                raise R2StorageError("Cloudflare R2 object upload failed.") from exc
            raise

    def get_object(self, key: str) -> BinaryIO:
        try:
            response = self.client.get_object(
                Bucket=self.settings.bucket,
                Key=self._object_key(key),
            )
            return response["Body"]
        except Exception as exc:
            from botocore.exceptions import BotoCoreError

            if isinstance(exc, BotoCoreError):
                raise R2StorageError("Cloudflare R2 object download failed.") from exc
            raise

    def delete_object(self, key: str) -> None:
        try:
            self.client.delete_object(
                Bucket=self.settings.bucket,
                Key=self._object_key(key),
            )
        except Exception as exc:
            from botocore.exceptions import BotoCoreError

            if isinstance(exc, BotoCoreError):
                raise R2StorageError("Cloudflare R2 object deletion failed.") from exc
            raise


def create_r2_storage() -> R2ObjectStore:
    settings = R2Settings.from_environment()
    return R2ObjectStore(settings, create_s3_client(settings))
