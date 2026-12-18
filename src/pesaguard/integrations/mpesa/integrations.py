"""Tenant-scoped M-Pesa service detection and lifecycle management."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from communications.urls import app_url
from pesaguard_backend_pipeline.action_audit import ActionAuditRecord, persist_audit_event
from pesaguard_backend_pipeline.models import (
    MpesaCallbackEndpoint,
    MpesaIntegration,
    MpesaServiceConfiguration,
    MpesaVerificationLog,
    Organization,
    PaymentProvider,
)
from sqlalchemy.orm import Session, sessionmaker

from pesaguard.integrations.mpesa.configuration import (
    MpesaConfigurationError,
    MpesaConfigurationService,
    _queue_integration_catalog_email,
)

SERVICE_CODES = ("C2B", "STK_PUSH", "B2C", "B2B", "REVERSAL")
SERVICE_CALLBACKS = {
    "C2B": ("confirmation", "validation"),
    "STK_PUSH": ("callback",),
    "B2C": ("result", "timeout"),
    "B2B": ("result", "timeout"),
    "REVERSAL": ("result", "timeout"),
}
CALLBACK_SERVICE_NAMES = {
    "receive_payments": "C2B",
    "collect_payments": "C2B",
    "customer_collections": "C2B",
}
SERVICE_LABELS = {
    "C2B": "Customer-to-business collections",
    "STK_PUSH": "STK Push",
    "B2C": "Business-to-customer disbursements",
    "B2B": "Business-to-business transfers",
    "REVERSAL": "Transaction reversals",
}


def detect_mpesa_services(
    *,
    industry: object,
    organization_type: object,
    use_cases: object,
) -> dict[str, dict[str, Any]]:
    """Apply deterministic, auditable rules to the saved business profile."""
    normalized_use_cases = {
        re.sub(r"[^a-z0-9]+", "_", value.strip().casefold()).strip("_")
        for value in use_cases
        if isinstance(value, str) and value.strip()
    } if isinstance(use_cases, list) else set()
    normalized_industry = re.sub(
        r"[^a-z0-9]+", "_", str(industry or "").strip().casefold()
    ).strip("_")
    normalized_org_type = re.sub(
        r"[^a-z0-9]+", "_", str(organization_type or "").strip().casefold()
    ).strip("_")
    profile_terms = {normalized_industry, normalized_org_type} - {""}
    detected_by_case = {
        CALLBACK_SERVICE_NAMES[use_case]
        for use_case in normalized_use_cases
        if use_case in CALLBACK_SERVICE_NAMES
    }

    industry_rules: dict[str, set[str]] = {}
    results: dict[str, dict[str, Any]] = {}
    for service_code in SERVICE_CODES:
        reasons: list[str] = []
        if service_code == "C2B":
            reasons.append("M-Pesa account selected for inbound collections")
        if service_code in detected_by_case:
            reasons.append("Declared business use case")
        if profile_terms & industry_rules.get(service_code, set()):
            reasons.append("Organization profile")
        detected = bool(reasons)
        results[service_code] = {
            "detected": detected,
            "reason": "; ".join(reasons) if reasons else "No matching business use case was declared",
        }
    return results


class MpesaIntegrationService:
    def __init__(
        self,
        session_factory: sessionmaker,
        configuration_service: MpesaConfigurationService | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.configuration_service = configuration_service or MpesaConfigurationService(session_factory)

    @staticmethod
    def _callback_url(
        environment: str,
        service_code: str,
        callback_type: str,
        callback_base_url: str | None = None,
    ) -> str:
        configured_url = MpesaConfigurationService._callback_base_url(callback_base_url)
        if service_code == "STK_PUSH":
            suffix = "stk-push"
        elif service_code == "C2B":
            suffix = callback_type
        elif service_code in {"B2C", "B2B", "REVERSAL"}:
            suffix = f"{service_code.lower()}/{callback_type}"
        else:
            return ""
        return f"{configured_url}/webhook/mpesa/{environment}/{suffix}"

    @staticmethod
    def _business_profile(
        organization: Organization | None,
        submitted_profile: dict[str, Any] | None = None,
        fallback_profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        settings = dict(organization.settings or {}) if organization else {}
        saved = settings.get("business_profile", {})
        if not isinstance(saved, dict) or not saved:
            saved = fallback_profile or {}
        profile = dict(saved) if isinstance(saved, dict) else {}
        if submitted_profile:
            for key in ("industry", "organization_type", "use_cases"):
                if key in submitted_profile:
                    profile[key] = submitted_profile[key]
        use_cases = profile.get("use_cases", [])
        profile["use_cases"] = [
            item.strip() for item in use_cases
            if isinstance(item, str) and item.strip()
        ][:20] if isinstance(use_cases, list) else []
        profile["industry"] = str(profile.get("industry") or "")[:100]
        profile["organization_type"] = str(profile.get("organization_type") or "")[:80]
        return profile

    def sync_provider(
        self,
        tenant_id: str,
        provider_id: str,
        *,
        actor_id: str | None = None,
        organization_id: str | None = None,
        submitted_profile: dict[str, Any] | None = None,
        increment_credential_version: bool = True,
    ) -> dict[str, Any] | None:
        """Create/update normalized integration and service records after credential save."""
        if not organization_id:
            return None
        now = datetime.now(UTC)
        session = self.session_factory()
        try:
            provider = session.query(PaymentProvider).filter_by(
                id=provider_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_type="mpesa",
            ).with_for_update().one_or_none()
            if provider is None:
                return None
            account = dict(provider.account_configuration or {})
            api = dict(provider.api_configuration or {})
            shortcode = str(account.get("shortcode") or "").strip()
            account_type = str(account.get("account_type") or "PAYBILL")
            environment = str(api.get("environment") or "sandbox")
            if (
                not re.fullmatch(r"[0-9]{5,7}", shortcode)
                or account_type not in {"PAYBILL", "BUY_GOODS"}
                or environment not in {"sandbox", "production"}
            ):
                return None

            organization = session.query(Organization).filter_by(
                id=organization_id, tenant_id=tenant_id
            ).with_for_update().one_or_none()
            if organization is None:
                return None
            integration = session.query(MpesaIntegration).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                provider_id=provider.id,
            ).with_for_update().one_or_none()
            profile = self._business_profile(
                organization,
                submitted_profile,
                integration.business_profile if integration else None,
            )
            if organization is not None and submitted_profile:
                settings = dict(organization.settings or {})
                settings["business_profile"] = profile
                organization.settings = settings
                organization.updated_at = now

            if integration is None:
                integration = MpesaIntegration(
                    id=f"mpesa_int_{uuid.uuid4().hex[:24]}",
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider_id=provider.id,
                    account_type=account_type,
                    environment=environment,
                    shortcode=shortcode,
                    business_name=str(account.get("business_identifier_name") or "")[:128],
                    business_profile=profile,
                    status=str(provider.connection_status or "unknown"),
                    created_by=actor_id,
                    updated_by=actor_id,
                    created_at=now,
                    updated_at=now,
                )
                session.add(integration)
                session.flush()
            else:
                integration.organization_id = organization_id
                integration.account_type = account_type
                integration.environment = environment
                integration.shortcode = shortcode
                integration.business_name = str(account.get("business_identifier_name") or "")[:128]
                integration.business_profile = profile
                integration.status = str(provider.connection_status or "unknown")
                if increment_credential_version:
                    integration.credential_version += 1
                integration.updated_by = actor_id
                integration.updated_at = now

            credentials = dict(provider.credentials or {})
            provider_callback_status = str(
                (provider.health_details or {}).get("callback_status") or "not_registered"
            )
            for service_code, detection in detect_mpesa_services(
                industry=profile.get("industry"),
                organization_type=profile.get("organization_type"),
                use_cases=profile.get("use_cases"),
            ).items():
                service = session.query(MpesaServiceConfiguration).filter_by(
                    tenant_id=tenant_id,
                    organization_id=integration.organization_id,
                    integration_id=integration.id,
                    service_code=service_code,
                ).with_for_update().one_or_none()
                if service is None:
                    service = MpesaServiceConfiguration(
                        id=f"mpesa_svc_{uuid.uuid4().hex[:24]}",
                        tenant_id=tenant_id,
                        organization_id=integration.organization_id,
                        integration_id=integration.id,
                        service_code=service_code,
                        created_at=now,
                    )
                    session.add(service)
                service.organization_id = integration.organization_id
                if not detection["detected"]:
                    service.detection_reason = detection["reason"]
                    service.requirement_status = "NOT_DETECTED"
                    service.configuration_status = "NOT_DETECTED"
                    service.authorization_status = "NOT_DETECTED"
                    service.verification_status = "NOT_DETECTED"
                    service.operational_status = "NOT_DETECTED"
                    service.enabled = False
                elif service_code == "STK_PUSH":
                    configured = self._service_is_configured(
                        service_code, account, credentials
                    )
                    operational = (
                        configured
                        and service.callback_status == "received"
                        and provider.connection_status == "connected"
                    )
                    service.requirement_status = "DETECTED"
                    service.configuration_status = (
                        "CONFIGURED" if configured else "CONFIGURATION_REQUIRED"
                    )
                    service.authorization_status = (
                        "VERIFIED" if operational else "PENDING_VERIFICATION"
                    )
                    service.verification_status = (
                        "VERIFIED" if operational else "ACTION_REQUIRED"
                    )
                    service.operational_status = (
                        "ENABLED" if operational else "DISABLED"
                    )
                    service.enabled = operational
                    service.detection_reason = detection["reason"]
                    if not operational and service.callback_status != "received":
                        service.callback_status = "configured"
                else:
                    configured = self._service_is_configured(
                        service_code, account, credentials
                    )
                    operational = (
                        configured
                        and service.callback_status == "received"
                        and service.authorization_status == "VERIFIED"
                        and provider.connection_status == "connected"
                    )
                    service.requirement_status = "DETECTED"
                    service.configuration_status = "CONFIGURED" if configured else "CONFIGURATION_REQUIRED"
                    if service_code == "C2B":
                        registered = (
                            configured
                            and provider.connection_status == "connected"
                            and provider_callback_status in {"registered", "received"}
                        )
                        service.configuration_status = (
                            "CONFIGURED" if registered else "CONFIGURATION_REQUIRED"
                        )
                        service.authorization_status = "VERIFIED" if registered else "ACTION_REQUIRED"
                        service.verification_status = "VERIFIED" if registered else "ACTION_REQUIRED"
                        service.operational_status = "ENABLED" if registered else "DISABLED"
                        service.enabled = bool(registered)
                        service.callback_status = provider_callback_status if registered else "not_registered"
                    else:
                        service.authorization_status = (
                            "VERIFIED" if operational else "PENDING_APPROVAL"
                        )
                        service.verification_status = (
                            "VERIFIED" if operational else "ACTION_REQUIRED"
                        )
                        service.operational_status = (
                            "ENABLED" if operational else "DISABLED"
                        )
                        service.enabled = operational
                    service.detection_reason = detection["reason"]
                service.updated_at = now

                if service_code != "C2B":
                    continue
                for callback_type in SERVICE_CALLBACKS[service_code]:
                    callback = session.query(MpesaCallbackEndpoint).filter_by(
                        tenant_id=tenant_id,
                        organization_id=integration.organization_id,
                        integration_id=integration.id,
                        service_code=service_code,
                        callback_type=callback_type,
                    ).with_for_update().one_or_none()
                    if callback is None:
                        callback = MpesaCallbackEndpoint(
                            id=f"mpesa_cb_{uuid.uuid4().hex[:24]}",
                            tenant_id=tenant_id,
                            organization_id=integration.organization_id,
                            integration_id=integration.id,
                            service_code=service_code,
                            callback_type=callback_type,
                            callback_url=self._callback_url(
                                environment,
                                service_code,
                                callback_type,
                                str(account.get("callback_url") or ""),
                            ),
                            status="not_registered",
                            created_at=now,
                            updated_at=now,
                        )
                        session.add(callback)
                    else:
                        callback.organization_id = integration.organization_id
                        callback.callback_url = self._callback_url(
                            environment,
                            service_code,
                            callback_type,
                            str(account.get("callback_url") or ""),
                        )
                        callback.updated_at = now
                    if service_code == "C2B":
                        callback.status = (
                            provider_callback_status
                            if provider.connection_status == "connected"
                            and provider_callback_status in {"registered", "received"}
                            else "not_registered"
                        )
                    elif service_code == "STK_PUSH":
                        callback.status = (
                            "received"
                            if service.callback_status == "received"
                            else "configured"
                        )
            session.commit()
            return self.get(
                tenant_id, integration.id, organization_id=integration.organization_id
            )
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @staticmethod
    def _service_is_configured(
        service_code: str,
        account: dict[str, Any],
        credentials: dict[str, Any],
    ) -> bool:
        base_credentials = all(
            isinstance(credentials.get(field), dict)
            for field in ("consumer_key", "consumer_secret")
        )
        if service_code == "C2B":
            return base_credentials and bool(account.get("shortcode"))
        if service_code == "STK_PUSH":
            return base_credentials and bool(account.get("shortcode")) and isinstance(credentials.get("passkey"), dict)
        return (
            base_credentials
            and bool(account.get("shortcode"))
            and bool(str(account.get("initiator_name") or "").strip())
            and isinstance(credentials.get("security_credential"), dict)
        )

    def get(
        self,
        tenant_id: str,
        integration_id: str | None = None,
        *,
        environment: str | None = None,
        account_type: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, Any] | None:
        if not organization_id:
            return None
        integration_id_to_sync: str | None = None
        provider_id_to_sync: str | None = None
        result: dict[str, Any] | None = None
        session = self.session_factory()
        try:
            query = session.query(MpesaIntegration).filter(
                MpesaIntegration.tenant_id == tenant_id,
                MpesaIntegration.organization_id == organization_id,
            )
            if integration_id:
                query = query.filter(MpesaIntegration.id == integration_id)
            if environment:
                query = query.filter(MpesaIntegration.environment == environment)
            if account_type:
                query = query.filter(MpesaIntegration.account_type == account_type)
            integration = query.order_by(MpesaIntegration.updated_at.desc()).first()
            if integration and not session.query(
                MpesaServiceConfiguration.id
            ).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration.id,
            ).first():
                integration_id_to_sync = integration.id
                provider_id_to_sync = integration.provider_id
            else:
                result = self._serialize(session, integration) if integration else None
        finally:
            session.close()
        if integration_id_to_sync and provider_id_to_sync:
            self.sync_provider(
                tenant_id, provider_id_to_sync, organization_id=organization_id,
                increment_credential_version=False,
            )
            session = self.session_factory()
            try:
                integration = session.query(MpesaIntegration).filter_by(
                    id=integration_id_to_sync,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                ).one_or_none()
                return self._serialize(session, integration) if integration else None
            finally:
                session.close()
        return result

    def list(
        self, tenant_id: str, organization_id: str | None = None
    ) -> list[dict[str, Any]]:
        if not organization_id:
            return []
        session = self.session_factory()
        try:
            query = session.query(MpesaIntegration).filter(
                MpesaIntegration.tenant_id == tenant_id,
                MpesaIntegration.organization_id == organization_id,
            )
            integrations = (
                query
                .order_by(MpesaIntegration.environment.asc(), MpesaIntegration.account_type.asc())
                .all()
            )
            missing_service_records = [
                (integration.id, integration.provider_id)
                for integration in integrations
                if not session.query(MpesaServiceConfiguration.id).filter_by(
                    tenant_id=tenant_id,
                    organization_id=integration.organization_id,
                    integration_id=integration.id,
                ).first()
            ]
            serialized = [self._serialize(session, integration) for integration in integrations]
        finally:
            session.close()
        for _, provider_id in missing_service_records:
            self.sync_provider(
                tenant_id, provider_id, organization_id=organization_id,
                increment_credential_version=False,
            )
        if missing_service_records:
            session = self.session_factory()
            try:
                query = session.query(MpesaIntegration).filter(
                    MpesaIntegration.tenant_id == tenant_id,
                    MpesaIntegration.organization_id == organization_id,
                )
                integrations = (
                    query
                    .order_by(MpesaIntegration.environment.asc(), MpesaIntegration.account_type.asc())
                    .all()
                )
                return [self._serialize(session, integration) for integration in integrations]
            finally:
                session.close()
        return serialized

    def redetect(
        self,
        tenant_id: str,
        integration_id: str,
        actor_id: str | None = None,
        organization_id: str | None = None,
    ) -> dict[str, Any] | None:
        if not organization_id:
            return None
        session = self.session_factory()
        try:
            query = session.query(MpesaIntegration).filter_by(
                id=integration_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            )
            integration = query.one_or_none()
            if integration is None:
                return None
            provider_id = integration.provider_id
        finally:
            session.close()
        return self.sync_provider(
            tenant_id,
            provider_id,
            actor_id=actor_id,
            organization_id=organization_id,
            increment_credential_version=False,
        )

    @staticmethod
    def _serialize(session: Session, integration: MpesaIntegration) -> dict[str, Any]:
        services = (
            session.query(MpesaServiceConfiguration)
            .filter_by(
                tenant_id=integration.tenant_id,
                organization_id=integration.organization_id,
                integration_id=integration.id,
            )
            .order_by(MpesaServiceConfiguration.service_code.asc())
            .all()
        )
        callbacks = (
            session.query(MpesaCallbackEndpoint)
            .filter_by(
                tenant_id=integration.tenant_id,
                organization_id=integration.organization_id,
                integration_id=integration.id,
            )
            .order_by(MpesaCallbackEndpoint.service_code.asc(), MpesaCallbackEndpoint.callback_type.asc())
            .all()
        )
        callback_map: dict[str, list[dict[str, str]]] = {}
        for callback in callbacks:
            if not callback.callback_url:
                continue
            callback_map.setdefault(callback.service_code, []).append({
                "type": callback.callback_type,
                "url": callback.callback_url,
                "status": callback.status,
            })
        return {
            "id": integration.id,
            "environment": integration.environment,
            "accountType": integration.account_type,
            "shortcodeMasked": f"••••{integration.shortcode[-2:]}",
            "businessName": integration.business_name,
            "status": integration.status,
            "businessProfile": integration.business_profile or {},
            "services": [
                {
                    "code": service.service_code,
                    "name": SERVICE_LABELS[service.service_code],
                    "requirementStatus": service.requirement_status,
                    "configurationStatus": service.configuration_status,
                    "authorizationStatus": service.authorization_status,
                    "verificationStatus": service.verification_status,
                    "operationalStatus": service.operational_status,
                    "enabled": service.enabled,
                    "detectionReason": service.detection_reason,
                    "configuration": service.service_configuration or {},
                    "callbackStatus": service.callback_status,
                    "lastVerifiedAt": service.last_verified_at.isoformat() if service.last_verified_at else None,
                    "lastCallbackAt": service.last_callback_at.isoformat() if service.last_callback_at else None,
                    "callbacks": callback_map.get(service.service_code, []),
                }
                for service in services
            ],
        }

    def start_verification(
        self,
        tenant_id: str,
        integration_id: str,
        actor_id: str,
        *,
        service_code: str = "C2B",
        queue_job_id: str | None = None,
        organization_id: str | None = None,
    ) -> str:
        if not organization_id:
            raise MpesaConfigurationError(
                "configuration_not_found", "M-Pesa integration not found.", 404
            )
        if service_code != "C2B":
            raise MpesaConfigurationError(
                "service_out_of_scope",
                "PesaGuard does not initiate or control Daraja payment operations.",
                409,
            )
        now = datetime.now(UTC)
        verification_id = f"mpesa_verify_{uuid.uuid4().hex[:24]}"
        session = self.session_factory()
        try:
            integration = session.query(MpesaIntegration).filter_by(
                id=integration_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if integration is None:
                raise MpesaConfigurationError("configuration_not_found", "M-Pesa integration not found.", 404)
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id, organization_id=integration.organization_id,
                integration_id=integration_id, service_code=service_code
            ).with_for_update().one_or_none()
            if service is None or service.requirement_status != "DETECTED":
                raise MpesaConfigurationError("service_not_detected", "This M-Pesa service was not detected for the saved business profile.", 409)
            service.verification_status = "VERIFYING"
            service.authorization_status = "ACTION_REQUIRED"
            service.operational_status = "DISABLED"
            service.enabled = False
            service.updated_at = now
            session.add(MpesaVerificationLog(
                id=verification_id,
                tenant_id=tenant_id,
                organization_id=integration.organization_id,
                integration_id=integration_id,
                service_code=service_code,
                verification_type="oauth_and_c2b_callback_registration",
                status="QUEUED",
                evidence={"environment": integration.environment},
                requested_by=actor_id,
                queue_job_id=queue_job_id,
                created_at=now,
            ))
            session.commit()
            return verification_id
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def set_queue_job_id(
        self,
        tenant_id: str,
        organization_id: str,
        verification_id: str,
        queue_job_id: str,
    ) -> None:
        session = self.session_factory()
        try:
            log = session.query(MpesaVerificationLog).filter_by(
                id=verification_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if log is not None:
                log.queue_job_id = queue_job_id
                session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def fail_queued_verification(
        self,
        tenant_id: str,
        verification_id: str,
        safe_error_code: str,
        *,
        organization_id: str | None = None,
    ) -> None:
        if not organization_id:
            return
        now = datetime.now(UTC)
        session = self.session_factory()
        try:
            log = session.query(MpesaVerificationLog).filter_by(
                id=verification_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if log is None:
                return
            log.status = "FAILED"
            log.safe_error_code = safe_error_code[:64]
            log.completed_at = now
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=log.integration_id,
                service_code=log.service_code,
            ).with_for_update().one_or_none()
            if service is not None:
                service.verification_status = "FAILED"
                service.operational_status = "FAILED"
                service.enabled = False
                service.updated_at = now
            integration = session.query(MpesaIntegration).filter_by(
                id=log.integration_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if integration is not None:
                integration.status = "failed"
                integration.updated_at = now
                provider = session.query(PaymentProvider).filter_by(
                    id=integration.provider_id,
                    tenant_id=tenant_id,
                    organization_id=organization_id,
                    provider_type="mpesa",
                ).with_for_update().one_or_none()
                if provider is not None:
                    health = dict(provider.health_details or {})
                    previously_connected = provider.connection_status == "connected"
                    if previously_connected or not isinstance(health.get("degraded_since"), str):
                        health["degraded_since"] = now.isoformat()
                    health["connection_test_status"] = "failed"
                    health["connection_test_error"] = safe_error_code[:64]
                    provider.connection_status = "failed"
                    provider.health_status = "degraded"
                    provider.health_details = health
                    provider.updated_at = now
                    if previously_connected:
                        if integration.environment == "production" and log.service_code == "C2B":
                            from pesaguard_backend_pipeline.communications.whatsapp_alerts import queue_reconciliation_alerts

                            queue_reconciliation_alerts(
                                session, tenant_id=tenant_id, organization_id=organization_id,
                                event_id=f"{integration.id}:{log.id}", kind="mpesa_degraded",
                            )
                        organization = session.query(Organization).filter_by(
                            id=organization_id,
                            tenant_id=tenant_id,
                        ).one_or_none()
                        _queue_integration_catalog_email(
                            session,
                            tenant_id=tenant_id,
                            actor_id=log.requested_by,
                            organization_name=organization.name if organization else "Your organization",
                            key="mpesa_connection_degraded",
                            event_id=f"{integration.id}:{log.id}",
                            event_timestamp=now,
                            details={
                                "integration_reference": integration.id,
                                "affected_component": SERVICE_LABELS.get(
                                    log.service_code,
                                    "M-Pesa connection verification",
                                ),
                                "incident_reference": log.id,
                                "degradation_start_timestamp": now,
                                "current_integration_status": "Degraded",
                                "known_customer_impact": (
                                    "Payments using this integration could be delayed while "
                                    "the connection is unavailable."
                                ),
                                "recommended_action": (
                                    "Review the connection health and verify the saved credentials "
                                    "and callback configuration."
                                ),
                                "status_page_link": app_url("/dashboard"),
                            },
                        )
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def run_verification_job(
        self, tenant_id: str, integration_id: str, verification_id: str
    ) -> dict[str, str]:
        session = self.session_factory()
        try:
            integration = session.query(MpesaIntegration).filter_by(
                id=integration_id, tenant_id=tenant_id
            ).one_or_none()
            if integration is None:
                verification = session.query(MpesaVerificationLog).filter_by(
                    id=verification_id,
                    tenant_id=tenant_id,
                    integration_id=integration_id,
                ).one_or_none()
                organization_id = verification.organization_id if verification else None
                if organization_id:
                    self.fail_queued_verification(
                        tenant_id,
                        verification_id,
                        "configuration_not_found",
                        organization_id=organization_id,
                    )
                return {"status": "failed"}
            environment = integration.environment
            account_type = integration.account_type
            organization_id = integration.organization_id
            log_exists = session.query(MpesaVerificationLog.id).filter_by(
                id=verification_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
            ).one_or_none()
            if log_exists is None:
                return {"status": "failed"}
        finally:
            session.close()
        try:
            self.configuration_service.test_connection(
                tenant_id,
                "mpesa-verification-worker",
                environment=environment,
                account_type=account_type,
                organization_id=organization_id,
            )
        except MpesaConfigurationError as error:
            self.fail_queued_verification(
                tenant_id,
                verification_id,
                error.code,
                organization_id=organization_id,
            )
            return {"status": "failed", "error_code": error.code}

        now = datetime.now(UTC)
        session = self.session_factory()
        try:
            integration = session.query(MpesaIntegration).filter_by(
                id=integration_id, tenant_id=tenant_id
            ).with_for_update().one_or_none()
            log = session.query(MpesaVerificationLog).filter_by(
                id=verification_id, tenant_id=tenant_id,
                organization_id=organization_id, integration_id=integration_id
            ).with_for_update().one_or_none()
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id, organization_id=organization_id,
                integration_id=integration_id, service_code="C2B"
            ).with_for_update().one_or_none()
            if integration is None or log is None or service is None:
                raise MpesaConfigurationError("configuration_not_found", "M-Pesa integration not found.", 404)
            previously_connected = integration.status == "connected"
            integration.status = "connected"
            integration.updated_at = now
            service.configuration_status = "CONFIGURED"
            service.authorization_status = "VERIFIED"
            service.verification_status = "VERIFIED"
            service.operational_status = "ENABLED"
            service.enabled = True
            service.callback_status = "registered"
            service.last_verified_at = now
            service.updated_at = now
            callbacks = session.query(MpesaCallbackEndpoint).filter_by(
                tenant_id=tenant_id, organization_id=organization_id,
                integration_id=integration_id, service_code="C2B"
            ).with_for_update().all()
            for callback in callbacks:
                callback.status = "registered"
                callback.last_error_code = None
                callback.updated_at = now
            log.status = "VERIFIED"
            log.safe_error_code = None
            log.evidence = {
                "oauth": "verified",
                "c2bCallbackRegistration": "registered",
                "environment": environment,
                "verifiedAt": now.isoformat(),
            }
            log.completed_at = now
            if not previously_connected and log.requested_by:
                organization = session.query(Organization).filter_by(
                    id=organization_id,
                    tenant_id=tenant_id,
                ).one_or_none()
                if organization is not None:
                    _queue_integration_catalog_email(
                        session,
                        tenant_id=tenant_id,
                        actor_id=log.requested_by,
                        organization_name=organization.name,
                        key="mpesa_connection_established",
                        event_id=verification_id,
                        event_timestamp=now,
                        details={
                            "integration_reference": integration.id,
                            "environment": environment.capitalize(),
                            "connection_confirmation": "Daraja accepted the credentials and registered C2B callbacks.",
                            "validation_timestamp": now,
                            "successfully_validated_capabilities": "C2B confirmation and validation callbacks.",
                            "integration_status": "Connected.",
                            "next_steps": "Monitor callback delivery and complete a test transaction.",
                        },
                    )
            session.commit()
            return {"status": "verified"}
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def verification_history(
        self, tenant_id: str, integration_id: str, limit: int = 50,
        *, organization_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if not organization_id:
            return []
        session = self.session_factory()
        try:
            logs = (
                session.query(MpesaVerificationLog)
                .filter_by(
                    tenant_id=tenant_id, integration_id=integration_id,
                    organization_id=organization_id,
                )
                .order_by(MpesaVerificationLog.created_at.desc())
                .limit(max(1, min(limit, 100)))
                .all()
            )
            return [
                {
                    "id": log.id,
                    "serviceCode": log.service_code,
                    "verificationType": log.verification_type,
                    "status": log.status,
                    "safeErrorCode": log.safe_error_code,
                    "evidence": log.evidence or {},
                    "createdAt": log.created_at.isoformat(),
                    "completedAt": log.completed_at.isoformat() if log.completed_at else None,
                }
                for log in logs
            ]
        finally:
            session.close()

    def set_service_enabled(
        self,
        tenant_id: str,
        integration_id: str,
        service_code: str,
        enabled: bool,
        actor_id: str,
        *,
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        if not organization_id:
            raise MpesaConfigurationError(
                "service_not_found", "The requested M-Pesa service was not found.", 404
            )
        now = datetime.now(UTC)
        session = self.session_factory()
        try:
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id,
                integration_id=integration_id,
                service_code=service_code,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if service is None:
                raise MpesaConfigurationError("service_not_found", "The requested M-Pesa service was not found.", 404)
            if enabled and service_code != "C2B":
                raise MpesaConfigurationError(
                    "service_out_of_scope",
                    "PesaGuard records and reconciles M-Pesa transaction data; it does not initiate payments.",
                    409,
                )
            if enabled and service_code in {"B2C", "B2B", "REVERSAL"}:
                raise MpesaConfigurationError(
                    "service_correlation_pending",
                    "This service cannot be enabled until its callback correlation and authorization are implemented.",
                    409,
                )
            if enabled and not (
                service.requirement_status == "DETECTED"
                and service.configuration_status == "CONFIGURED"
                and service.authorization_status == "VERIFIED"
                and service.verification_status == "VERIFIED"
            ):
                raise MpesaConfigurationError(
                    "service_not_verified",
                    "This service cannot be enabled until its configuration and Safaricom authorization are verified.",
                    409,
                )
            service.enabled = enabled
            service.operational_status = "ENABLED" if enabled else "DISABLED"
            service.updated_at = now
            persist_audit_event(
                session,
                ActionAuditRecord(
                    tenant_id=tenant_id,
                    actor=actor_id,
                    actor_id=actor_id,
                    actor_type="user",
                    action="service.enabled" if enabled else "service.disabled",
                    category="configuration",
                    outcome="success",
                    resource_type="mpesa_service",
                    resource_id=service.id,
                    idempotency_key=f"mpesa-service:{service.id}:{uuid.uuid4().hex}",
                    details={"service_code": service_code, "enabled": enabled},
                ),
            )
            session.commit()
            return {"serviceCode": service_code, "enabled": service.enabled, "updatedAt": now.isoformat()}
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def resolve_callback(
        self, shortcode: object, environment: str
    ) -> tuple[str, str]:
        normalized = str(shortcode or "").strip()
        if not normalized or not normalized.isascii() or not normalized.isdigit():
            raise MpesaConfigurationError("unknown_shortcode", "A valid M-Pesa shortcode is required.", 403)
        session = self.session_factory()
        try:
            matches = (
                session.query(MpesaIntegration)
                .join(PaymentProvider, PaymentProvider.id == MpesaIntegration.provider_id)
                .filter(
                    MpesaIntegration.shortcode == normalized,
                    MpesaIntegration.environment == environment,
                    PaymentProvider.status == "active",
                    PaymentProvider.connection_status == "connected",
                )
                .all()
            )
            scopes = {(item.tenant_id, item.id) for item in matches}
            tenants = {scope[0] for scope in scopes}
            if len(scopes) != 1 or len(tenants) != 1:
                raise MpesaConfigurationError(
                    "unknown_shortcode" if not scopes else "ambiguous_shortcode",
                    "The M-Pesa callback could not be matched to one active account.",
                    403,
                )
            return next(iter(scopes))
        finally:
            session.close()

    def record_callback(
        self,
        tenant_id: str,
        integration_id: str,
        service_code: str,
        callback_type: str,
        organization_id: str | None = None,
    ) -> None:
        if not organization_id:
            return
        now = datetime.now(UTC)
        session = self.session_factory()
        try:
            callback = session.query(MpesaCallbackEndpoint).filter_by(
                tenant_id=tenant_id,
                integration_id=integration_id,
                service_code=service_code,
                callback_type=callback_type,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id, integration_id=integration_id, service_code=service_code,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            if callback is None or service is None:
                return
            callback.status = "received"
            callback.last_received_at = now
            callback.last_error_code = None
            callback.updated_at = now
            service.callback_status = "received"
            service.last_callback_at = now
            service.updated_at = now
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def record_stk_callback_verified(
        self, tenant_id: str, organization_id: str, integration_id: str
    ) -> None:
        now = datetime.now(UTC)
        session = self.session_factory()
        try:
            integration = session.query(MpesaIntegration).filter_by(
                id=integration_id,
                tenant_id=tenant_id,
                organization_id=organization_id,
            ).with_for_update().one_or_none()
            service = session.query(MpesaServiceConfiguration).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
                service_code="STK_PUSH",
            ).with_for_update().one_or_none()
            callback = session.query(MpesaCallbackEndpoint).filter_by(
                tenant_id=tenant_id,
                organization_id=organization_id,
                integration_id=integration_id,
                service_code="STK_PUSH",
                callback_type="callback",
            ).with_for_update().one_or_none()
            if integration is None or service is None or callback is None:
                raise MpesaConfigurationError(
                    "configuration_not_found",
                    "The M-Pesa integration was not found.",
                    404,
                )
            integration.status = "connected"
            integration.updated_at = now
            service.configuration_status = "CONFIGURED"
            service.authorization_status = "VERIFIED"
            service.verification_status = "VERIFIED"
            service.operational_status = "ENABLED"
            service.enabled = True
            service.callback_status = "received"
            service.last_callback_at = now
            service.last_verified_at = now
            service.updated_at = now
            callback.status = "received"
            callback.last_received_at = now
            callback.last_error_code = None
            callback.updated_at = now
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
