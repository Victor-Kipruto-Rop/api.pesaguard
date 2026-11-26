"""Provider-neutral communications platform for PesaGuard."""

import os
import sys

# The backend is imported both as a top-level package in standalone workers
# and as pesaguard_backend_pipeline.communications in the application package.
# Keep the two module identities canonical to avoid executing model metadata twice.
_qualified_name = "pesaguard_backend_pipeline.communications"
if __name__ == "communications":
    sys.modules[_qualified_name] = sys.modules[__name__]
else:
    sys.modules["communications"] = sys.modules[__name__]

if os.getenv("PESAGUARD_MIGRATION_METADATA_ONLY") != "1":
    from .application.email_service import EmailService
    from .core.enums import CommunicationChannel, CommunicationPriority, NotificationStatus
    from .core.exceptions import CommunicationError, PermanentCommunicationError, TransientCommunicationError
    from .core.interfaces import CommunicationProvider, NotificationRequest, ProviderMessage
    from .events import (
        fraud_notification_event,
        reconciliation_notification_event,
        security_notification_event,
        transaction_notification_event,
        publish_notification_event,
    )
    from .providers.email import (
        EmailProviderAnalytics,
        EmailProviderConfig,
        EmailProviderFactory,
        EmailProviderHealth,
        EmailProviderRegistry,
        EmailRouter,
    )
    from .providers.resend import ResendEmailProvider
    from .providers.smtp import SMTPEmailProvider
    
    __all__ = [
        "CommunicationChannel",
        "CommunicationPriority",
        "CommunicationProvider",
        "CommunicationError",
        "NotificationRequest",
        "NotificationStatus",
        "PermanentCommunicationError",
        "ProviderMessage",
        "TransientCommunicationError",
        "EmailService",
        "EmailProviderAnalytics",
        "EmailProviderConfig",
        "EmailProviderFactory",
        "EmailProviderHealth",
        "EmailProviderRegistry",
        "EmailRouter",
        "ResendEmailProvider",
        "SMTPEmailProvider",
        "fraud_notification_event",
        "reconciliation_notification_event",
        "security_notification_event",
        "transaction_notification_event",
        "publish_notification_event",
    ]
    
else:
    # Alembic only needs communications ORM metadata; avoid initializing
    # provider clients and runtime services in the migration process.
    __all__ = []
