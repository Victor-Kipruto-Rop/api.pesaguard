"""Support and public-contact SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)

from pesaguard.infrastructure.database.base import Base


class FeatureInterestEntry(Base):
    """Voluntary product-research response, with optional follow-up consent."""

    __tablename__ = "feature_interest_entries"
    __table_args__ = (Index("ix_feature_interest_feature_created", "feature", "created_at"),)

    request_id = Column(String(36), primary_key=True)
    feature = Column(String(32), nullable=False)
    answers = Column(JSON, nullable=False)
    follow_up_email = Column(String(254))
    consent_version = Column(String(32))
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class DeveloperWaitlistEntry(Base):
    """Opt-in to receive a Developer Platform early-access invitation."""

    __tablename__ = "developer_waitlist_entries"

    email = Column(String(254), primary_key=True)
    consent_version = Column(String(32), nullable=False)
    joined_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class PublicContactEnquiry(Base):
    """Public website contact requests and their delivery state."""

    __tablename__ = "public_contact_enquiries"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_public_contact_idempotency"),
        CheckConstraint("length(full_name) > 0", name="ck_public_contact_full_name_nonempty"),
        CheckConstraint("length(work_email) > 0", name="ck_public_contact_email_nonempty"),
        CheckConstraint("length(message) >= 10", name="ck_public_contact_message_min_length"),
        CheckConstraint(
            "enquiry_type IN ('contact', 'sales', 'support', 'security')",
            name="ck_public_contact_enquiry_type",
        ),
        CheckConstraint(
            "privacy_consent IS NULL OR privacy_consent = TRUE",
            name="ck_public_contact_privacy_consent",
        ),
        CheckConstraint(
            "status IN ('new', 'open', 'under_review', 'assigned', 'in_progress', "
            "'waiting_for_customer', 'escalated', 'resolved', 'closed', 'reopened', "
            "'rejected', 'cancelled')",
            name="ck_public_contact_status",
        ),
        CheckConstraint(
            "priority IN ('low', 'normal', 'high', 'urgent', 'critical')",
            name="ck_public_contact_priority",
        ),
        CheckConstraint(
            "sales_stage IS NULL OR sales_stage IN "
            "('new_lead', 'qualified', 'demo_scheduled', 'proposal_sent', 'negotiation', 'won', 'lost')",
            name="ck_public_contact_sales_stage",
        ),
        CheckConstraint("escalation_level >= 0", name="ck_public_contact_escalation_level"),
        Index("ix_public_contact_created_at", "created_at"),
        Index("ix_public_contact_type_created", "enquiry_type", "created_at"),
        Index("ix_public_contact_sales_stage_created", "sales_stage", "created_at"),
        Index("ix_public_contact_support_sla", "status", "sla_due_at"),
    )

    id = Column(String(36), primary_key=True)
    reference_number = Column(String(32), nullable=False, unique=True)
    idempotency_key = Column(String(36), nullable=False)
    payload_fingerprint = Column(String(64), nullable=False)
    idempotency_client_fingerprint = Column(String(64), nullable=True)
    tenant_id = Column(String(128), nullable=True)
    requester_id = Column(String(128), nullable=True)
    category_id = Column(String(64), nullable=True)
    request_type_id = Column(String(64), nullable=True)
    department_id = Column(String(128), nullable=True)
    enquiry_type = Column(String(16), nullable=False, default="contact", server_default="contact")
    source = Column(String(32), nullable=False, default="website", server_default="website")
    sales_stage = Column(String(32), nullable=True)
    details_json = Column(JSON, nullable=False, default=dict)
    privacy_consent = Column(Boolean, nullable=True)
    privacy_consent_at = Column(DateTime(timezone=True), nullable=True)
    privacy_consent_version = Column(String(64), nullable=True)
    full_name = Column(String(150), nullable=False)
    work_email = Column(String(254), nullable=False)
    organization = Column(String(200), nullable=True)
    subject = Column(String(160), nullable=False)
    message = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="new", server_default="new")
    priority = Column(String(16), nullable=False, default="normal", server_default="normal")
    assigned_to = Column(String(128), nullable=True)
    is_read = Column(Boolean, nullable=False, default=False, server_default="false")
    notification_sent = Column(Boolean, nullable=False, default=False, server_default="false")
    acknowledgement_sent = Column(Boolean, nullable=False, default=False, server_default="false")
    first_response_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    sla_due_at = Column(DateTime(timezone=True), nullable=True)
    escalation_level = Column(Integer, nullable=False, default=0, server_default="0")
    next_follow_up_at = Column(DateTime(timezone=True), nullable=True)
    demo_scheduled_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class PublicContactMessage(Base):
    """Immutable customer-facing messages belonging to a public enquiry."""

    __tablename__ = "public_contact_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_contact_message_enquiry",
        ),
        UniqueConstraint(
            "enquiry_id",
            "idempotency_key",
            name="uq_public_contact_message_idempotency",
        ),
        CheckConstraint(
            "sender_type IN ('customer', 'administrator', 'system')",
            name="ck_public_contact_message_sender_type",
        ),
        CheckConstraint(
            "direction IN ('inbound', 'outbound')",
            name="ck_public_contact_message_direction",
        ),
        Index(
            "ix_public_contact_messages_enquiry_created",
            "enquiry_id",
            "created_at",
        ),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    idempotency_key = Column(String(255), nullable=False)
    sender_type = Column(String(20), nullable=False)
    sender_id = Column(String(128), nullable=True)
    message = Column(Text, nullable=False)
    direction = Column(String(16), nullable=False)
    message_type = Column(String(32), nullable=False, default="reply", server_default="reply")
    email_delivery_status = Column(
        String(24),
        nullable=False,
        default="not_applicable",
        server_default="not_applicable",
    )
    email_provider = Column(String(64), nullable=True)
    email_message_id = Column(String(255), nullable=True)
    in_reply_to = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class PublicRequestTrackingSession(Base):
    """Short-lived guest access to one public contact request."""

    __tablename__ = "public_request_tracking_sessions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_request_tracking_session_enquiry",
        ),
        UniqueConstraint("token_hash", name="uq_public_request_tracking_session_token_hash"),
        Index(
            "ix_public_request_tracking_session_enquiry_expiry",
            "enquiry_id",
            "expires_at",
        ),
        Index("ix_public_request_tracking_session_expiry", "expires_at"),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    token_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class PublicRequestNotificationRead(Base):
    """Read receipts for customer-visible events in a verified public request session."""

    __tablename__ = "public_request_notification_reads"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_request_notification_read_enquiry",
        ),
        UniqueConstraint(
            "enquiry_id",
            "event_key",
            name="uq_public_request_notification_read_event",
        ),
        Index(
            "ix_public_request_notification_read_request",
            "enquiry_id",
            "read_at",
        ),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    event_key = Column(String(128), nullable=False)
    read_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class PublicContactStatusHistory(Base):
    """Append-only customer-visible lifecycle transitions for a public request."""

    __tablename__ = "public_contact_status_history"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            name="fk_public_contact_status_history_enquiry",
        ),
        CheckConstraint(
            "actor_type IN ('customer', 'administrator', 'system')",
            name="ck_public_contact_status_history_actor_type",
        ),
        CheckConstraint(
            "to_status IN ('new', 'open', 'under_review', 'assigned', "
            "'in_progress', 'waiting_for_customer', 'escalated', 'resolved', "
            "'closed', 'reopened', 'rejected', 'cancelled')",
            name="ck_public_contact_status_history_to_status",
        ),
        Index(
            "ix_public_contact_status_history_enquiry_created",
            "enquiry_id",
            "created_at",
        ),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    from_status = Column(String(32), nullable=True)
    to_status = Column(String(32), nullable=False)
    actor_type = Column(String(20), nullable=False)
    actor_id = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class RequestCategory(Base):
    __tablename__ = "request_categories"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_request_category_slug"),
        Index("ix_request_category_active", "active", "name"),
    )

    id = Column(String(64), primary_key=True)
    name = Column(String(120), nullable=False)
    slug = Column(String(120), nullable=False)
    description = Column(Text, nullable=False)
    default_priority = Column(String(16), nullable=False, default="normal", server_default="normal")
    approval_required = Column(Boolean, nullable=False, default=False, server_default="false")
    active = Column(Boolean, nullable=False, default=True, server_default="true")
    sla_policy_id = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestType(Base):
    __tablename__ = "request_types"
    __table_args__ = (
        ForeignKeyConstraint(
            ["category_id"],
            ["request_categories.id"],
            ondelete="CASCADE",
            name="fk_request_type_category",
        ),
        UniqueConstraint("category_id", "slug", name="uq_request_type_category_slug"),
        Index("ix_request_type_category", "category_id", "active"),
    )

    id = Column(String(64), primary_key=True)
    category_id = Column(String(64), nullable=False)
    name = Column(String(120), nullable=False)
    slug = Column(String(120), nullable=False)
    description = Column(Text, nullable=False)
    required_attachments = Column(Boolean, nullable=False, default=False, server_default="false")
    approval_required = Column(Boolean, nullable=True)
    active = Column(Boolean, nullable=False, default=True, server_default="true")
    form_fields = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestAssignment(Base):
    __tablename__ = "request_assignments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_assignment_request",
        ),
        Index("ix_request_assignment_request", "request_id", "created_at"),
        Index("ix_request_assignment_staff", "assigned_to", "released_at"),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(36), nullable=False)
    tenant_id = Column(String(128), nullable=True)
    assigned_to = Column(String(128), nullable=False)
    assigned_by = Column(String(128), nullable=False)
    reason = Column(Text, nullable=True)
    accepted_at = Column(DateTime(timezone=True), nullable=True)
    released_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestDocumentRequirement(Base):
    __tablename__ = "request_document_requirements"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_document_requirement_request",
        ),
        CheckConstraint(
            "status IN ('requested', 'submitted', 'accepted', 'rejected', "
            "'replacement_required', 'fulfilled', 'cancelled')",
            name="ck_request_document_requirement_status",
        ),
        Index(
            "ix_request_document_requirement_request",
            "request_id",
            "status",
            "created_at",
        ),
        UniqueConstraint(
            "request_id",
            "idempotency_key",
            name="uq_request_document_requirement_idempotency",
        ),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(36), nullable=False)
    idempotency_key = Column(String(255), nullable=False)
    tenant_id = Column(String(128), nullable=True)
    title = Column(String(200), nullable=False)
    description = Column(String(1000), nullable=False)
    required = Column(Boolean, nullable=False, default=True, server_default="true")
    status = Column(String(32), nullable=False, default="requested", server_default="requested")
    requested_by = Column(String(128), nullable=False)
    due_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestAttachment(Base):
    __tablename__ = "request_attachments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_attachment_request",
        ),
        ForeignKeyConstraint(
            ["requirement_id"],
            ["request_document_requirements.id"],
            ondelete="SET NULL",
            name="fk_request_attachment_requirement",
        ),
        Index("ix_request_attachment_request", "request_id", "created_at"),
        CheckConstraint(
            "review_status IN ('pending_review', 'accepted', 'rejected', 'replacement_required')",
            name="ck_request_attachment_review_status",
        ),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(36), nullable=False)
    requirement_id = Column(String(64), nullable=True)
    tenant_id = Column(String(128), nullable=True)
    uploaded_by = Column(String(128), nullable=False)
    file_name = Column(String(255), nullable=False)
    content_type = Column(String(100), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    content_sha256 = Column(String(64), nullable=False)
    object_key = Column(String(1024), nullable=True)
    visibility = Column(String(16), nullable=False, default="customer", server_default="customer")
    storage_status = Column(String(16), nullable=False, default="stored", server_default="stored")
    review_status = Column(String(32), nullable=False, default="pending_review", server_default="pending_review")
    review_message = Column(String(1000), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    replaces_attachment_id = Column(
        String(64),
        ForeignKey("request_attachments.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestApproval(Base):
    __tablename__ = "request_approvals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_approval_request",
        ),
        Index("ix_request_approval_pending", "request_id", "status", "due_at"),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(36), nullable=False)
    tenant_id = Column(String(128), nullable=True)
    approval_level = Column(Integer, nullable=False, default=1, server_default="1")
    approver_id = Column(String(128), nullable=True)
    status = Column(String(24), nullable=False, default="pending", server_default="pending")
    decision_note = Column(Text, nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    due_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestEscalation(Base):
    __tablename__ = "request_escalations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_escalation_request",
        ),
        Index("ix_request_escalation_open", "request_id", "status", "deadline_at"),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(36), nullable=False)
    tenant_id = Column(String(128), nullable=True)
    level = Column(Integer, nullable=False, default=1, server_default="1")
    reason = Column(Text, nullable=False)
    responsible_id = Column(String(128), nullable=True)
    status = Column(String(16), nullable=False, default="open", server_default="open")
    deadline_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestSlaPolicy(Base):
    __tablename__ = "request_sla_policies"
    __table_args__ = (
        Index("ix_request_sla_policy_priority", "priority", "active"),
    )

    id = Column(String(64), primary_key=True)
    name = Column(String(120), nullable=False)
    priority = Column(String(16), nullable=False)
    response_target_minutes = Column(Integer, nullable=False)
    resolution_target_minutes = Column(Integer, nullable=False)
    warning_50_enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    warning_75_enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    warning_90_enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    pause_statuses = Column(JSON, nullable=False, default=list, server_default="[]")
    business_days = Column(JSON, nullable=False, default=list, server_default='["mon","tue","wed","thu","fri"]')
    holidays = Column(JSON, nullable=False, default=list, server_default="[]")
    timezone = Column(String(64), nullable=False, default="Africa/Nairobi", server_default="Africa/Nairobi")
    active = Column(Boolean, nullable=False, default=True, server_default="true")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestSlaEvent(Base):
    __tablename__ = "request_sla_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_request_sla_event_request",
        ),
        Index("ix_request_sla_event_request", "request_id", "created_at"),
    )

    id = Column(String(64), primary_key=True)
    request_id = Column(String(36), nullable=False)
    tenant_id = Column(String(128), nullable=True)
    event_type = Column(String(24), nullable=False)
    paused = Column(Boolean, nullable=False, default=False, server_default="false")
    details = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RequestResolutionRecord(Base):
    __tablename__ = "request_resolution_records"

    request_id = Column(String(36), primary_key=True)
    tenant_id = Column(String(128), nullable=True)
    resolved_by = Column(String(128), nullable=True)
    summary = Column(Text, nullable=False)
    customer_confirmation = Column(String(24), nullable=True)
    confirmed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class PublicContactInternalNote(Base):
    """Private administrator-only notes for a public enquiry."""

    __tablename__ = "public_contact_internal_notes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_contact_note_enquiry",
        ),
        Index(
            "ix_public_contact_notes_enquiry_created",
            "enquiry_id",
            "created_at",
        ),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    administrator_id = Column(String(128), nullable=False)
    note = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PublicContactActivity(Base):
    """Durable administrative activity for Sales leads and Support tickets."""

    __tablename__ = "public_contact_activities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_contact_activity_enquiry",
        ),
        CheckConstraint(
            "activity_type IN ('call', 'email', 'meeting', 'note', 'follow_up', "
            "'demo_scheduled', 'support_escalated', 'support_resolved', "
            "'security_escalated', 'security_resolved')",
            name="ck_public_contact_activity_type",
        ),
        Index(
            "ix_public_contact_activities_enquiry_created",
            "enquiry_id",
            "created_at",
        ),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    administrator_id = Column(String(128), nullable=False)
    activity_type = Column(String(32), nullable=False)
    summary = Column(String(2000), nullable=False)
    scheduled_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class PublicContactEmailEvent(Base):
    """Verified provider delivery events associated with a contact conversation."""

    __tablename__ = "public_contact_email_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            ondelete="CASCADE",
            name="fk_public_contact_email_event_enquiry",
        ),
        ForeignKeyConstraint(
            ["message_id"],
            ["public_contact_messages.id"],
            ondelete="SET NULL",
            name="fk_public_contact_email_event_message",
        ),
        UniqueConstraint(
            "provider",
            "provider_event_id",
            name="uq_public_contact_email_event_provider_id",
        ),
        Index(
            "ix_public_contact_email_events_enquiry_time",
            "enquiry_id",
            "event_timestamp",
        ),
    )

    id = Column(String(36), primary_key=True)
    enquiry_id = Column(String(36), nullable=False)
    message_id = Column(String(36), nullable=True)
    provider = Column(String(64), nullable=False)
    provider_event_id = Column(String(255), nullable=False)
    event_type = Column(String(32), nullable=False)
    event_timestamp = Column(DateTime(timezone=True), nullable=False)
    event_metadata = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
