"""Server-side Cloudflare R2 storage adapter."""

from __future__ import annotations

import os
from typing import BinaryIO

from pesaguard.core.config.environment import validate_cloudflare_r2_environment


class R2ConfigurationError(RuntimeError):
    pass


class R2StorageError(RuntimeError):
    pass


class R2ObjectStore:
    def __init__(self) -> None:
        validate_cloudflare_r2_environment(required=True)
        self.account_id = os.environ["CLOUDFLARE_R2_ACCOUNT_ID"].strip()
        self.access_key_id = os.environ["CLOUDFLARE_R2_ACCESS_KEY_ID"].strip()
        self.secret_access_key = os.environ["CLOUDFLARE_R2_SECRET_ACCESS_KEY"].strip()
        self.bucket = os.environ["CLOUDFLARE_R2_BUCKET"].strip()
        self.endpoint_url = os.getenv(
            "CLOUDFLARE_R2_ENDPOINT",
            f"https://{self.account_id}.r2.cloudflarestorage.com",
        ).strip()
        self.region = os.getenv("CLOUDFLARE_R2_REGION", "auto").strip() or "auto"

    def _client(self):
        try:
            import boto3
        except ImportError as exc:
            raise R2ConfigurationError("Cloudflare R2 SDK is unavailable") from exc
        return boto3.client(
            "s3",
            endpoint_url=self.endpoint_url,
            aws_access_key_id=self.access_key_id,
            aws_secret_access_key=self.secret_access_key,
            region_name=self.region,
        )

    def put(self, object_key: str, content: bytes, content_type: str) -> None:
        try:
            self._client().put_object(
                Bucket=self.bucket,
                Key=object_key,
                Body=content,
                ContentType=content_type,
                CacheControl="no-store",
            )
        except Exception as exc:
            raise R2StorageError("Cloudflare R2 put failed") from exc

    def put_stream(self, object_key: str, content: BinaryIO, content_type: str) -> None:
        try:
            from boto3.s3.transfer import TransferConfig
        except ImportError as exc:
            raise R2ConfigurationError(
                "Cloudflare R2 transfer support is unavailable"
            ) from exc
        try:
            self._client().upload_fileobj(
                content,
                self.bucket,
                object_key,
                ExtraArgs={
                    "ContentType": content_type,
                    "CacheControl": "no-store",
                },
                Config=TransferConfig(
                    multipart_threshold=8 * 1024 * 1024,
                    multipart_chunksize=8 * 1024 * 1024,
                    max_concurrency=2,
                    use_threads=True,
                ),
            )
        except Exception as exc:
            raise R2StorageError("Cloudflare R2 stream upload failed") from exc

    def get(self, object_key: str) -> bytes:
        try:
            response = self._client().get_object(Bucket=self.bucket, Key=object_key)
            body = response["Body"]
            try:
                return body.read()
            finally:
                close = getattr(body, "close", None)
                if callable(close):
                    close()
        except R2StorageError:
            raise
        except Exception as exc:
            raise R2StorageError("Cloudflare R2 get failed") from exc

    def open_stream(self, object_key: str):
        try:
            response = self._client().get_object(Bucket=self.bucket, Key=object_key)
            return response["Body"]
        except Exception as exc:
            raise R2StorageError("Cloudflare R2 stream read failed") from exc

    def presign_get(self, object_key: str, *, expires_in: int = 300) -> str:
        if not 1 <= expires_in <= 900:
            raise ValueError("presigned download lifetime must be between 1 and 900 seconds")
        try:
            return self._client().generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": object_key},
                ExpiresIn=expires_in,
            )
        except Exception as exc:
            raise R2StorageError("Cloudflare R2 download URL generation failed") from exc

    def delete(self, object_key: str) -> None:
        try:
            self._client().delete_object(Bucket=self.bucket, Key=object_key)
        except Exception as exc:
            raise R2StorageError("Cloudflare R2 delete failed") from exc


def document_object_key(
    tenant_id: str,
    user_id: str,
    document_id: str,
    file_name: str,
    organization_id: str = "",
) -> str:
    prefix = os.getenv("PESAGUARD_DOCUMENT_OBJECT_PREFIX", "onboarding-evidence").strip("/")
    segments = [tenant_id]
    if organization_id:
        segments.append(organization_id)
    segments.extend((user_id, document_id))
    safe_segments = [
        segment.replace("/", "_").replace("\\", "_").strip()
        for segment in segments
        if segment.strip()
    ]
    safe_file_name = file_name.rsplit("/", 1)[-1].replace("\\", "_").replace("/", "_")
    return f"{prefix}/{'/'.join(safe_segments)}/{safe_file_name}"
