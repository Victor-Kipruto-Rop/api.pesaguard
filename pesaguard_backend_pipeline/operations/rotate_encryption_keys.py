"""Re-encrypt persisted IAM and provider secrets after configuring new and previous keys."""

from __future__ import annotations

from pesaguard_backend_pipeline.app_4_advanced_features import SessionLocal
from pesaguard_backend_pipeline.data_protection import rotate_encrypted_values
from pesaguard_backend_pipeline.models import PaymentProvider, UserAccount
from pesaguard_backend_pipeline.provider_management_service import ProviderManagementService


def rotate_encryption_keys() -> dict[str, int]:
    """Rewrap user attributes and provider configuration with active encryption keys."""
    rotated_users = 0
    session = SessionLocal()
    try:
        for account in session.query(UserAccount).yield_per(100):
            attributes = account.attributes or {}
            rotated = rotate_encrypted_values(attributes)
            if rotated != attributes:
                account.attributes = rotated
                rotated_users += 1
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

    provider_session = SessionLocal()
    try:
        provider_ids = provider_session.query(PaymentProvider.tenant_id, PaymentProvider.id).all()
    finally:
        provider_session.close()

    provider_service = ProviderManagementService(SessionLocal)
    rotated_providers = sum(
        provider_service.rotate_provider_configuration(tenant_id, provider_id)
        for tenant_id, provider_id in provider_ids
    )

    return {
        "users": rotated_users,
        "providers": rotated_providers,
    }


if __name__ == "__main__":
    result = rotate_encryption_keys()
    print(
        f"Re-encrypted {result['users']} user records and {result['providers']} payment providers."
    )
