"""
Enterprise-grade Email Notification and Reconciliation Reporting Service for PesaGuard.
Supports asynchronous thread-pool SMTP delivery, localized multipart HTML/plain-text templates,
and delivery audit logging.
"""

from __future__ import annotations

import logging
import ipaddress
import os
import ssl
import smtplib
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from html import escape
from typing import Any, Dict, List, Literal, Optional

from environment import load_backend_env, runtime_environment
from email_addresses import EMAIL_ADDRESSES, addresses_for_purpose, is_pesaguard_email_address
from email_branding import render_branded_email_html
from resend_email import ResendAPIError, ResendEmailClient
from sqlalchemy.orm import Session

from localization_utils import format_ke_currency, format_ke_datetime, normalise_locale
from models import EmailNotification

logger = logging.getLogger("pesaguard.email")


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip()).is_loopback
    except ValueError:
        return False


class EmailService:
    """Handles async email dispatch for reconciliation reports, alerts, and summaries."""

    def __init__(
        self,
        smtp_server: Optional[str] = None,
        smtp_port: Optional[int] = None,
        from_email: Optional[str] = None,
        from_name: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        use_tls: Optional[bool] = None,
        use_ssl: Optional[bool] = None,
        timeout: int = 10,
        max_workers: int = 5,
        provider: Optional[str] = None,
    ):
        load_backend_env()

        def env_value(*names: str, default: str = "") -> str:
            # Presence, not truthiness: an explicitly empty value must not fall back.
            return next((os.environ[name] for name in names if name in os.environ), default)

        def env_bool(name: str, legacy_name: str, default: bool) -> bool:
            value = env_value(name, legacy_name, default=str(default)).strip().lower()
            if value not in {"true", "false", "1", "0"}:
                raise ValueError(f"{name} must be true or false")
            return value in {"true", "1"}

        self.smtp_server = smtp_server if smtp_server is not None else env_value("SMTP_HOST", "EMAIL_HOST", "SMTP_SERVER")
        self.use_ssl = use_ssl if use_ssl is not None else env_bool("SMTP_USE_SSL", "EMAIL_USE_SSL", False)
        self.use_tls = use_tls if use_tls is not None else env_bool("SMTP_USE_TLS", "EMAIL_USE_TLS", not self.use_ssl)
        try:
            self.smtp_port = int(smtp_port if smtp_port is not None else env_value(
                "SMTP_PORT", "EMAIL_PORT", default="465" if self.use_ssl else "587",
            ))
        except (TypeError, ValueError):
            raise ValueError("SMTP_PORT must be an integer") from None
        if not 1 <= self.smtp_port <= 65535:
            raise ValueError("SMTP_PORT must be between 1 and 65535")
        if self.use_ssl and self.use_tls:
            raise ValueError("Select either SMTP_USE_SSL or SMTP_USE_TLS, not both")
        self.from_email = from_email if from_email is not None else env_value("SMTP_FROM_EMAIL", "EMAIL_FROM")
        self.from_name = from_name if from_name is not None else env_value("SMTP_FROM_NAME", default="PesaGuard")
        self.username = username if username is not None else env_value("SMTP_USERNAME", "EMAIL_USERNAME")
        self.password = password if password is not None else env_value("SMTP_PASSWORD", "EMAIL_PASSWORD")
        allow_local_mailpit = env_bool(
            "PESAGUARD_ALLOW_LOCAL_MAILPIT",
            "PESAGUARD_ALLOW_LOCAL_MAILPIT",
            False,
        )
        mailpit_host = self.smtp_server.strip().lower()
        local_mailpit_endpoint = (
            self.smtp_port == 1025
            and (_is_loopback_host(mailpit_host) or mailpit_host == "mailpit")
        ) or (
            self.smtp_port == 11025
            and _is_loopback_host(mailpit_host)
        )
        self.allow_local_plaintext_smtp = (
            allow_local_mailpit
            and runtime_environment() in {"development", "test"}
            and local_mailpit_endpoint
            and not self.username
            and not self.password
        )
        self.email_provider = (
            provider if provider is not None else env_value("PESAGUARD_EMAIL_PROVIDER", default="resend")
        ).strip().lower()
        if self.email_provider not in {"smtp", "resend"}:
            raise ValueError("PESAGUARD_EMAIL_PROVIDER must be either resend or smtp")
        self.resend_client = ResendEmailClient() if self.email_provider == "resend" else None
        if self.email_provider == "resend":
            self.from_email = (
                from_email
                if from_email is not None
                else env_value("PESAGUARD_EMAIL_FROM", default=EMAIL_ADDRESSES.no_reply)
            )
        self.timeout = timeout
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="pesaguard_email_worker")

    def send_reconciliation_report(
        self,
        session: Session,
        tenant_id: str,
        recipient_email: str,
        report_data: Dict[str, Any],
        locale: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Generate and dispatch a reconciliation report email."""
        locale_code = normalise_locale(locale)
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        if locale_code == "sw":
            subject = f"Ripoti ya Upatanishi ya PesaGuard - {date_str}"
            preheader = "Kagua matokeo ya upatanishi na tofauti zinazosubiri."
        else:
            subject = f"PesaGuard Reconciliation Report - {date_str}"
            preheader = "Review the reconciliation results and outstanding discrepancies."

        html_content = self._build_reconciliation_html(report_data, locale=locale_code)
        text_content = self._build_reconciliation_text(report_data, locale=locale_code)

        email_record = EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            recipient_email=recipient_email,
            report_type="reconciliation",
            subject=subject,
            status="pending",
            created_at=datetime.now(timezone.utc),
        )

        success, error_msg = self._send_email(
            recipient_email,
            subject,
            html_content,
            text_content,
            purpose="reconciliation",
            idempotency_key=email_record.id,
            preheader=preheader,
        )

        if success:
            email_record.status = "sent"
            email_record.sent_at = datetime.now(timezone.utc)
            logger.info("Reconciliation email accepted tenant_id=%s", tenant_id)
        else:
            email_record.status = "failed"
            email_record.error_message = error_msg or "SMTP delivery failed"
            logger.error("Reconciliation email submission failed tenant_id=%s", tenant_id)

        session.add(email_record)
        session.commit()

        return {
            "id": email_record.id,
            "status": email_record.status,
            "recipient": recipient_email,
            "report_type": "reconciliation",
            "sent_at": email_record.sent_at.isoformat() if email_record.sent_at else None,
            "error": email_record.error_message,
        }

    def send_escalation_notification(
        self,
        session: Session,
        tenant_id: str,
        recipient_email: str,
        incident_data: Dict[str, Any],
        locale: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Dispatch a high-priority incident escalation alert."""
        locale_code = normalise_locale(locale)
        anomaly = incident_data.get("anomaly_type", "Unknown")

        if locale_code == "sw":
            subject = f"Tahadhari ya PesaGuard: Kipindi Kilichopandishwa - {anomaly}"
            preheader = "Kagua maelezo ya tukio na hali ya sasa ya tahadhari."
        else:
            subject = f"PesaGuard Alert: Incident Escalated - {anomaly}"
            preheader = "Review the incident details and current escalation status."

        html_content = self._build_escalation_html(incident_data, locale=locale_code)
        text_content = self._build_escalation_text(incident_data, locale=locale_code)

        email_record = EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            recipient_email=recipient_email,
            report_type="escalation",
            subject=subject,
            status="pending",
            created_at=datetime.now(timezone.utc),
        )

        success, error_msg = self._send_email(
            recipient_email,
            subject,
            html_content,
            text_content,
            purpose="escalation",
            idempotency_key=email_record.id,
            preheader=preheader,
        )

        if success:
            email_record.status = "sent"
            email_record.sent_at = datetime.now(timezone.utc)
            logger.info("Escalation email accepted tenant_id=%s", tenant_id)
        else:
            email_record.status = "failed"
            email_record.error_message = error_msg or "SMTP delivery failed"
            logger.error("Escalation email submission failed tenant_id=%s", tenant_id)

        session.add(email_record)
        session.commit()

        return {
            "id": email_record.id,
            "status": email_record.status,
            "recipient": recipient_email,
            "error": email_record.error_message,
        }

    def send_daily_summary(
        self,
        session: Session,
        tenant_id: str,
        recipient_email: str,
        summary_data: Dict[str, Any],
        locale: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Dispatch a daily operations telemetry summary."""
        locale_code = normalise_locale(locale)
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        if locale_code == "sw":
            subject = f"Muhtasari wa Kila Siku wa PesaGuard - {date_str}"
            preheader = "Kagua muhtasari wa shughuli za PesaGuard wa kila siku."
        else:
            subject = f"PesaGuard Daily Summary - {date_str}"
            preheader = "Review the daily PesaGuard activity summary."

        html_content = self._build_summary_html(summary_data, locale=locale_code)
        text_content = self._build_summary_text(summary_data, locale=locale_code)

        email_record = EmailNotification(
            id=f"email_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            recipient_email=recipient_email,
            report_type="daily_summary",
            subject=subject,
            status="pending",
            created_at=datetime.now(timezone.utc),
        )

        success, error_msg = self._send_email(
            recipient_email,
            subject,
            html_content,
            text_content,
            purpose="transactional",
            idempotency_key=email_record.id,
            preheader=preheader,
        )

        if success:
            email_record.status = "sent"
            email_record.sent_at = datetime.now(timezone.utc)
        else:
            email_record.status = "failed"
            email_record.error_message = error_msg or "SMTP delivery failed"

        session.add(email_record)
        session.commit()

        return {
            "id": email_record.id,
            "status": email_record.status,
            "recipient": recipient_email,
            "error": email_record.error_message,
        }

    def configuration_error(self) -> Optional[str]:
        """Validate delivery configuration without opening a connection."""
        if self.email_provider == "resend":
            if self.resend_client is None or not self.resend_client.api_key:
                return "Resend configuration missing: RESEND_API_KEY is required"
            if not is_pesaguard_email_address(self.from_email):
                return "Resend sender must use the verified pesaguard.co.ke domain"
            return None

        if self.email_provider != "smtp":
            return "PESAGUARD_EMAIL_PROVIDER must be either resend or smtp"
        if not self.smtp_server.strip() or not self.from_email.strip():
            return "SMTP configuration missing: SMTP_HOST and SMTP_FROM_EMAIL are required"
        if bool(self.username) != bool(self.password):
            return "SMTP credentials must include both username and password"
        if not (self.use_tls or self.use_ssl or self.allow_local_plaintext_smtp):
            return "SMTP delivery requires TLS"
        return None

    def build_notice_html(self, subject: str, message: str) -> str:
        """Render a plain-text account notice inside the branded email shell."""
        return render_branded_email_html(
            subject,
            text_body=message,
            preheader=subject,
        )

    @property
    def is_configured(self) -> bool:
        return self.configuration_error() is None

    def send_email(
        self,
        recipient_email: str,
        subject: str,
        html_content: str,
        text_content: Optional[str] = None,
        *,
        purpose: str = "transactional",
        idempotency_key: str | None = None,
        preheader: str | None = None,
        theme: Literal["standard", "verification"] = "standard",
    ) -> tuple[bool, Optional[str]]:
        """Send a general transactional email through the configured provider."""
        html_content = render_branded_email_html(
            subject,
            html_body=html_content,
            text_body=text_content,
            preheader=preheader,
            theme=theme,
        )
        return self._send_email(
            recipient_email,
            subject,
            html_content,
            text_content,
            purpose=purpose,
            idempotency_key=idempotency_key,
            preheader=preheader,
            theme=theme,
        )

    def _send_email(
        self,
        recipient_email: str,
        subject: str,
        html_content: str,
        text_content: Optional[str] = None,
        *,
        purpose: str = "transactional",
        idempotency_key: str | None = None,
        preheader: str | None = None,
        theme: Literal["standard", "verification"] = "standard",
    ) -> tuple[bool, Optional[str]]:
        """Submit email through the configured provider without exposing responses."""
        error = self.configuration_error()
        if error:
            logger.error("%s", error)
            return False, error
        branded_html = render_branded_email_html(
            subject,
            html_body=html_content,
            text_body=text_content,
            preheader=preheader,
            theme=theme,
        )
        sender, reply_to = addresses_for_purpose(purpose)
        if purpose == "transactional" and self.email_provider == "resend":
            sender = self.from_email
        if self.email_provider == "resend":
            try:
                if self.resend_client is None:
                    raise ResendAPIError("Resend is not configured", code="RESEND_NOT_CONFIGURED", retryable=False)
                self.resend_client.send_message({
                    "to": recipient_email,
                    "from_email": f"{self.from_name} <{sender}>",
                    "reply_to": reply_to,
                    "subject": subject,
                    "html": branded_html,
                    "text": text_content or "",
                    "preheader": preheader,
                    "idempotency_key": idempotency_key,
                })
                return True, None
            except ResendAPIError as exc:
                logger.error("Resend delivery failed code=%s retryable=%s", exc.code, exc.retryable)
                return False, "Email delivery failed"
            except Exception as exc:
                logger.error("Resend delivery failed error_type=%s", type(exc).__name__)
                return False, "Email delivery failed"
        phase = "message_build"
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = f"{self.from_name} <{self.from_email}>"
            msg["To"] = recipient_email
            msg["Reply-To"] = reply_to

            if text_content:
                msg.attach(MIMEText(text_content, "plain", "utf-8"))
            msg.attach(MIMEText(branded_html, "html", "utf-8"))

            phase = "connection"
            if self.use_ssl:
                server = smtplib.SMTP_SSL(
                    self.smtp_server, self.smtp_port, timeout=self.timeout,
                    context=ssl.create_default_context(),
                )
            else:
                server = smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=self.timeout)

            with server:
                if self.use_tls and not self.use_ssl:
                    phase = "starttls"
                    server.starttls(context=ssl.create_default_context())
                if self.username and self.password:
                    phase = "authentication"
                    server.login(self.username, self.password)
                phase = "submission"
                if server.send_message(msg):
                    logger.error("SMTP recipients refused")
                    return False, "SMTP recipients refused"

            return True, None
        except Exception as exc:
            code = getattr(exc, "smtp_code", None)
            logger.error(
                "SMTP delivery failed phase=%s error_type=%s smtp_code=%s",
                phase, type(exc).__name__, code if isinstance(code, int) else "unavailable",
            )
            return False, "SMTP delivery failed"

    def _build_reconciliation_html(self, data: Dict[str, Any], locale: str) -> str:
        if locale == "sw":
            title = "Ripoti ya Upatanishi"
            total_label = "Idadi ya Tofauti"
            resolved_label = "Zilizotatuliwa"
            pending_label = "Zinazosubiri"
            sla_label = "Utekelezaji wa SLA"
            avg_label = "Wakati wa Wastani wa Utatuzi"
            generated_label = "Ilichapishwa na PesaGuard"
        else:
            title = "Reconciliation Report"
            total_label = "Total discrepancies"
            resolved_label = "Resolved"
            pending_label = "Pending"
            sla_label = "SLA Compliance"
            avg_label = "Avg Resolution Time"
            generated_label = "Generated by PesaGuard"

        html = f"""<!DOCTYPE html>
<html>
    <head><meta charset="utf-8"></head>
    <body style="font-family: Arial, sans-serif; color: #333; line-height: 1.5; padding: 20px;">
        <h2 style="color: #0b3d91;">{title}</h2>
        <table style="border-collapse: collapse; width: 100%; max-width: 600px; margin: 20px 0;">
            <tr style="background: #f8f9fa;">
                <td style="padding: 12px; border: 1px solid #dee2e6;"><strong>{total_label}</strong></td>
                <td style="padding: 12px; border: 1px solid #dee2e6;">{escape(str(data.get('total_discrepancies', 0)))}</td>
            </tr>
            <tr>
                <td style="padding: 12px; border: 1px solid #dee2e6;"><strong>{resolved_label}</strong></td>
                <td style="padding: 12px; border: 1px solid #dee2e6; color: #28a745;">{escape(str(data.get('resolved', 0)))}</td>
            </tr>
            <tr style="background: #f8f9fa;">
                <td style="padding: 12px; border: 1px solid #dee2e6;"><strong>{pending_label}</strong></td>
                <td style="padding: 12px; border: 1px solid #dee2e6; color: #dc3545;">{escape(str(data.get('pending', 0)))}</td>
            </tr>
            <tr>
                <td style="padding: 12px; border: 1px solid #dee2e6;"><strong>{sla_label}</strong></td>
                <td style="padding: 12px; border: 1px solid #dee2e6;">{escape(str(data.get('sla_compliance', 'N/A')))}<span>%</span></td>
            </tr>
            <tr style="background: #f8f9fa;">
                <td style="padding: 12px; border: 1px solid #dee2e6;"><strong>{avg_label}</strong></td>
                <td style="padding: 12px; border: 1px solid #dee2e6;">{escape(str(data.get('avg_resolution_time', 'N/A')))} minutes</td>
            </tr>
        </table>
        <p style="margin-top: 30px; color: #6c757d; font-size: 12px;">
            {generated_label} • {datetime.now(timezone.utc).isoformat()}
        </p>
    </body>
</html>"""
        return render_branded_email_html(title, html_body=html, locale=locale)

    def _build_reconciliation_text(self, data: Dict[str, Any], locale: str) -> str:
        if locale == "sw":
            return f"RIPOTI YA UPATANISHI\nTofauti Zote: {data.get('total_discrepancies', 0)}\nZilizotatuliwa: {data.get('resolved', 0)}\nZinazosubiri: {data.get('pending', 0)}"
        return f"RECONCILIATION REPORT\nTotal Discrepancies: {data.get('total_discrepancies', 0)}\nResolved: {data.get('resolved', 0)}\nPending: {data.get('pending', 0)}"

    def _build_escalation_html(self, incident_data: Dict[str, Any], locale: str) -> str:
        if locale == "sw":
            title = "Kipindi kilichopandishwa"
            anomaly_label = "Aina ya Usumbufu"
            severity_label = "Ukali"
            amount_label = "Kiasi"
            trans_label = "Kitambulisho cha Muamala"
            detected_label = "Iligunduliwa Saa"
            action_text = "Msaada wa utendaji: Tafadhali kagua na uchukue hatua inayofaa."
        else:
            title = "Incident Escalated"
            anomaly_label = "Anomaly Type"
            severity_label = "Severity"
            amount_label = "Amount"
            trans_label = "Transaction ID"
            detected_label = "Detected At"
            action_text = "Please review and take appropriate action immediately."

        raw_amount = incident_data.get("amount")
        try:
            amount_value = format_ke_currency(raw_amount) if raw_amount is not None else "N/A"
        except (ValueError, TypeError):
            amount_value = str(raw_amount or "N/A")

        detected_raw = incident_data.get("detected_at", "N/A")
        detected_value = format_ke_datetime(detected_raw) if detected_raw != "N/A" else "N/A"

        html = f"""<!DOCTYPE html>
<html>
    <head><meta charset="utf-8"></head>
    <body style="font-family: Arial, sans-serif; color: #333; line-height: 1.5; padding: 20px;">
        <h2 style="color: #d32f2f;">{title}</h2>
        <div style="background-color:#fff0ef; padding: 15px; border-left: 4px solid #ffc107; margin: 20px 0;">
            <p><strong>{anomaly_label}:</strong> {escape(str(incident_data.get('anomaly_type', 'Unknown')))}</p>
            <p><strong>{severity_label}:</strong> {escape(str(incident_data.get('severity', 'Unknown')).upper())}</p>
            <p><strong>{amount_label}:</strong> {escape(str(amount_value))}</p>
            <p><strong>{trans_label}:</strong> {escape(str(incident_data.get('trans_id', 'N/A')))}</p>
            <p><strong>{detected_label}:</strong> {escape(str(detected_value))}</p>
        </div>
        <p><strong>{action_text}</strong></p>
    </body>
</html>"""
        return render_branded_email_html(title, html_body=html, locale=locale)

    def _build_escalation_text(self, incident_data: Dict[str, Any], locale: str) -> str:
        return f"INCIDENT ESCALATED\nType: {incident_data.get('anomaly_type')}\nSeverity: {incident_data.get('severity')}\nTransID: {incident_data.get('trans_id')}"

    def _build_summary_html(self, summary_data: Dict[str, Any], locale: str) -> str:
        if locale == "sw":
            title = "Muhtasari wa Kila Siku"
            total_label = "Matukio Yote"
            resolved_label = "Zilizotatuliwa Leo"
            pending_label = "Zinazosubiri"
        else:
            title = "Daily Summary"
            total_label = "Total Incidents"
            resolved_label = "Resolved Today"
            pending_label = "Pending"

        html = f"""<!DOCTYPE html>
<html>
    <head><meta charset="utf-8"></head>
    <body style="font-family: Arial, sans-serif; color: #333; padding: 20px;">
        <h2 style="color: #0b3d91;">{title}</h2>
        <p>{total_label}: <strong>{escape(str(summary_data.get('total_incidents', 0)))}</strong></p>
        <p>{resolved_label}: <strong>{escape(str(summary_data.get('resolved_today', 0)))}</strong></p>
        <p>{pending_label}: <strong>{escape(str(summary_data.get('pending', 0)))}</strong></p>
    </body>
</html>"""
        return render_branded_email_html(title, html_body=html, locale=locale)

    def _build_summary_text(self, summary_data: Dict[str, Any], locale: str) -> str:
        return f"DAILY SUMMARY\nTotal: {summary_data.get('total_incidents', 0)}\nResolved Today: {summary_data.get('resolved_today', 0)}\nPending: {summary_data.get('pending', 0)}"

    def get_email_history(
        self,
        session: Session,
        tenant_id: str,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Retrieve historical email notification delivery records for a given tenant."""
        emails = (
            session.query(EmailNotification)
            .filter(EmailNotification.tenant_id == tenant_id)
            .order_by(EmailNotification.created_at.desc())
            .limit(min(limit, 200))
            .all()
        )
        return [
            {
                "id": e.id,
                "recipient": e.recipient_email,
                "report_type": e.report_type,
                "status": e.status,
                "error_message": e.error_message,
                "created_at": e.created_at.isoformat() if e.created_at else None,
                "sent_at": e.sent_at.isoformat() if e.sent_at else None,
            }
            for e in emails
        ]
