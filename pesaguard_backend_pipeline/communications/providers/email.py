from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from ..core.enums import CommunicationChannel
from ..core.interfaces import (
    CommunicationProvider,
    NotificationRequest,
    ProviderMessage,
)
from ..core.exceptions import PermanentCommunicationError, TransientCommunicationError
from .factory import configured_email_provider_name
from .resend import ResendEmailProvider
from .router import ProviderRouter
from .smtp import SMTPEmailProvider

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class CentralizedTransactionalEmailProvider:
    """Outbox adapter for the shared Resend-primary, SMTP-fallback mailer."""

    name = "centralized_email"
    supported_channels = frozenset({CommunicationChannel.EMAIL})

    def __init__(self, send_email=None):
        self._send_email = send_email

    def validate_recipient(self, channel: CommunicationChannel, recipient: str) -> str:
        normalized = str(recipient or "").strip().lower()
        if (
            getattr(channel, "value", channel) != CommunicationChannel.EMAIL.value
            or len(normalized) > 254
            or not _EMAIL_PATTERN.fullmatch(normalized)
        ):
            raise PermanentCommunicationError(
                "recipient is not a valid email address",
                code="INVALID_RECIPIENT",
            )
        return normalized

    def send(self, request: NotificationRequest) -> ProviderMessage:
        if request.channel is not CommunicationChannel.EMAIL:
            raise PermanentCommunicationError(
                "centralized email provider only supports email",
                code="UNSUPPORTED_CHANNEL",
            )
        if not request.idempotency_key:
            raise PermanentCommunicationError(
                "email idempotency key is required",
                code="INVALID_IDEMPOTENCY_KEY",
            )
        variables = dict(request.variables or {})
        recipient = self.validate_recipient(request.channel, request.recipient)
        if request.template_id == "onboarding.workspace_activated":
            user_id = variables.get("user_id")
            event_id = variables.get("event_id")
            workspace_name = variables.get("workspace_name")
            dashboard_url = variables.get("dashboard_url")
            if not all(
                isinstance(value, str) and value.strip()
                for value in (user_id, event_id, workspace_name, dashboard_url)
            ):
                raise PermanentCommunicationError(
                    "workspace activation email variables are incomplete",
                    code="VALIDATION_ERROR",
                )
            if request.idempotency_key != f"workspace-activated/{user_id}/{event_id}":
                raise PermanentCommunicationError(
                    "workspace activation email idempotency key is invalid",
                    code="INVALID_IDEMPOTENCY_KEY",
                )
            from ..mailer import dispatch_email_template

            result = dispatch_email_template({
                "template": "workspace_activated",
                "to": recipient,
                "user_id": user_id,
                "event_id": event_id,
                "workspace_name": workspace_name,
                "dashboard_url": dashboard_url,
            })
        else:
            subject = variables.get("subject")
            markup = variables.get("html")
            text = variables.get("text") or request.message
            purpose = variables.get("purpose", "transactional")
            if not all(isinstance(value, str) and value.strip() for value in (subject, markup, text, purpose)):
                raise PermanentCommunicationError(
                    "transactional email content is incomplete",
                    code="VALIDATION_ERROR",
                )

            from ..mailer import send_transactional_email

            send_email = self._send_email or send_transactional_email
            email_arguments: dict[str, Any] = dict(
                to=recipient,
                subject=subject,
                text=text,
                markup=markup,
                template_type=purpose,
                idempotency_key=request.idempotency_key,
            )
            headers = variables.get("headers")
            if headers is not None:
                if (
                    not isinstance(headers, dict)
                    or any(
                        not isinstance(name, str)
                        or not isinstance(value, str)
                        or "\r" in name
                        or "\n" in name
                        or "\r" in value
                        or "\n" in value
                        for name, value in headers.items()
                    )
                ):
                    raise PermanentCommunicationError(
                        "transactional email headers are invalid",
                        code="VALIDATION_ERROR",
                    )
                email_arguments["headers"] = headers
            result = send_email(**email_arguments)
        if result.ok and result.message_id and result.provider in {"resend", "smtp"}:
            return ProviderMessage(
                provider=result.provider,
                provider_message_id=result.message_id,
                status="accepted",
                raw_response={"fallback_used": bool(result.fallback_used)},
            )
        error_code = result.error_code or "EMAIL_DELIVERY_FAILED"
        if result.retryable:
            raise TransientCommunicationError(
                "transactional email delivery failed",
                code=error_code,
            )
        raise PermanentCommunicationError(
            "transactional email delivery was rejected",
            code=error_code,
        )


class EmailProviderRegistry:
    """Registry for supported authenticated transactional email transports."""

    def __init__(self):
        self._providers: dict[str, type[CommunicationProvider]] = {
            "resend": ResendEmailProvider,
            "smtp": SMTPEmailProvider,
        }
        self._aliases: dict[str, str] = {"email": configured_email_provider_name()}

    @staticmethod
    def _normalize(name: str) -> str:
        return name.strip().lower().replace("-", "_").replace(" ", "_")

    def register(self, name: str, provider_cls: type[CommunicationProvider]) -> None:
        normalized = self._normalize(name)
        if self._providers.get(normalized) is not provider_cls:
            raise ValueError("Only the configured SMTP and Resend transports are supported.")

    def register_alias(self, alias: str, provider_name: str) -> None:
        if self._normalize(alias) != "email" or self._normalize(provider_name) not in self._providers:
            raise ValueError("Email aliases must point to the SMTP or Resend transport.")

    def get(self, name: str) -> type[CommunicationProvider]:
        normalized = self._normalize(name)
        resolved = self._aliases.get(normalized, normalized)
        if resolved not in self._providers:
            raise ValueError(f"unsupported explicit email provider: {name}")
        return self._providers[resolved]

    def names(self) -> list[str]:
        return sorted(self._providers)

    def supported_aliases(self) -> list[str]:
        return sorted(self._aliases)


@dataclass(frozen=True)
class EmailProviderConfig:
    """Configuration carrier for email provider selection.

    It remains compatible with the existing repo's dependency-injected
    communication provider pattern while naming the requested provider object
    directly in a way that is discoverable for operators and tests.
    """

    provider: str = field(default_factory=configured_email_provider_name)
    from_email: str = "PesaGuard Support <support@pesaguard.co.ke>"
    gateway_client: Any | None = None


class EmailProviderFactory:
    """Create the email provider using the repository's transport contract."""

    def __init__(self, gateway_client: Any | None = None, config: EmailProviderConfig | None = None, registry: EmailProviderRegistry | None = None):
        self.gateway_client = gateway_client
        self.config = config or EmailProviderConfig()
        self.registry = registry or EmailProviderRegistry()

    def create(self) -> CommunicationProvider:
        try:
            provider_cls = self.registry.get(self.config.provider)
        except ValueError as exc:
            raise ValueError(f"Unsupported email provider: {self.config.provider}.") from exc
        return provider_cls()


class EmailRouter(ProviderRouter):
    """Compatibility router that routes through a configured provider map.

    The router accepts the repository's existing channel ordering format and
    adds a stable compatibility gateway with an explicit route/send API for
    the enterprise-facing email object names requested by the product.
    """

    def __init__(self, providers: dict[str, CommunicationProvider], order: dict[CommunicationChannel, list[str]], *, failure_threshold: int = 3, cooldown_seconds: int = 60, half_open_max_calls: int = 2):
        super().__init__(providers, order, failure_threshold=failure_threshold, cooldown_seconds=cooldown_seconds, half_open_max_calls=half_open_max_calls)

    def route(self, request: NotificationRequest, *, provider_hint: str | None = None) -> ProviderMessage:
        if provider_hint:
            name = self.validate_provider_name(provider_hint)
            if name in self.providers:
                return self.providers[name].send(request)
        return self.send(request)

    def validate_provider_name(self, name: str) -> str:
        normalized = EmailProviderRegistry._normalize(name)
        if normalized in self.providers:
            return normalized
        raise ValueError(f"unsupported explicit email provider: {name}")

    def registered_names(self) -> list[str]:
        return sorted(self.providers)


class EmailProviderAnalytics:
    """Analytics-friendly provider tracker that can stay in-memory or report through the
    repository's persisted CommunicationAttempt/Notification model when a Session is supplied.

    It aggregates runtime outcomes into a provider-scoped format that can be consumed by
    dashboards, operator UIs, and health reporting objects without forcing a separate
    disconnected analytics database.
    """

    def __init__(self, session: Session | None = None):
        self.session = session
        self._stats: dict[str, dict[str, Any]] = {}

    def _ensure(self, provider: str) -> dict[str, Any]:
        provider_key = EmailProviderRegistry._normalize(provider)
        if provider_key not in self._stats:
            self._stats[provider_key] = {
                "successes": 0,
                "failures": 0,
                "latencies_ms": [],
                "errors": [],
                "costs": [],
            }
        return self._stats[provider_key]

    def record_success(self, provider: str, *, latency_ms: int = 0, cost: dict[str, Any] | None = None, notification_id: str | None = None) -> None:
        stats = self._ensure(provider)
        stats["successes"] += 1
        stats["latencies_ms"].append(latency_ms)
        if cost:
            stats["costs"].append(cost)
        if self.session is not None and notification_id:
            try:
                from ..models import CommunicationNotification
                notification = self.session.query(CommunicationNotification).filter_by(id=notification_id).one_or_none()
                if notification is not None:
                    notification.metadata_json = {**dict(notification.metadata_json or {}), "last_provider_latency_ms": latency_ms}
            except Exception:
                pass

    def record_failure(self, provider: str, error_code: str = "PROVIDER_FAILURE", *, latency_ms: int = 0, cost: dict[str, Any] | None = None, notification_id: str | None = None) -> None:
        stats = self._ensure(provider)
        stats["failures"] += 1
        stats["errors"].append(error_code)
        stats["latencies_ms"].append(latency_ms)
        if cost:
            stats["costs"].append(cost)
        if self.session is not None and notification_id:
            try:
                from ..models import CommunicationNotification
                notification = self.session.query(CommunicationNotification).filter_by(id=notification_id).one_or_none()
                if notification is not None:
                    notification.failure_code = error_code
                    notification.metadata_json = {**dict(notification.metadata_json or {}), "last_provider_latency_ms": latency_ms, "last_provider_error": error_code}
            except Exception:
                pass

    def snapshot(self, session: Session | None = None) -> dict[str, Any]:
        providers: dict[str, Any] = {}
        for provider, stats in self._stats.items():
            total = stats["successes"] + stats["failures"]
            latencies = stats["latencies_ms"]
            successes = stats["successes"]
            failures = stats["failures"]
            providers[provider] = {
                "successes": successes,
                "failures": failures,
                "delivery_rate": round(successes / total, 4) if total else 1.0,
                "error_codes": list(stats["errors"]),
                "average_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else 0,
                "costs": stats["costs"],
            }
        if session is not None:
            try:
                from ..providers.health import provider_health_snapshot
                for provider, stats in providers.items():
                    try:
                        health = provider_health_snapshot(session, provider)
                        stats["health"] = {
                            "score": health.get("score"),
                            "level": health.get("level"),
                            "delivery_rate": health.get("delivery_rate"),
                            "average_latency_ms": health.get("average_latency_ms"),
                        }
                    except Exception:
                        pass
            except Exception:
                pass
        return {"providers": providers}


class EmailProviderHealth:
    """Health object for provider health snapshots without making claims."""

    def __init__(self, score: float = 100.0):
        self.score = score
        self.provider = configured_email_provider_name()
        self.samples = 0
        self.failures = 0
        self.latencies_ms: list[int] = []

    def register_result(self, provider: str, failed: bool = False, latency_ms: int = 0) -> None:
        self.provider = EmailProviderRegistry._normalize(provider)
        self.samples += 1
        if failed:
            self.failures += 1
            self.score = max(0.0, self.score - 5.0)
        else:
            self.score = min(100.0, self.score + 0.5)
        if latency_ms >= 0:
            self.latencies_ms.append(latency_ms)

    def snapshot(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "health_score": self.score,
            "status": "healthy" if self.score >= 90 else "degraded",
            "samples": self.samples,
            "failures": self.failures,
            "average_latency_ms": round(sum(self.latencies_ms) / len(self.latencies_ms), 1) if self.latencies_ms else 0,
        }
