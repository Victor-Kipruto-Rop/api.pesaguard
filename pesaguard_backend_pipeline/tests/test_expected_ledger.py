import io
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from action_audit import ActionAuditEntry
from action_audit import Base as AuditBase
from base_connector import ConnectorConfigurationError, ConnectorRegistry
from batch_ingestion import BatchImportError, ObjectStorage
from expected_ledger import (
    ExpectedLedgerConnector,
    ExpectedLedgerImportService,
    IdempotencyConflictError,
    resolve_expected_ledger_timezone,
)
from models import Base, ExpectedLedgerEntry, ExpectedPaymentChange, Organization
from r2_storage import R2StorageError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def _csv(*rows):
    content = ["expected_reference,amount,currency,payer_phone,expected_at"]
    content.extend(rows)
    return ("\n".join(content) + "\n").encode()


def _service(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'expected-ledger.db'}")
    Base.metadata.create_all(engine)
    AuditBase.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    with Session() as session:
        for tenant_id, organization_id in (
            ("tenant-a", "organization-a"),
            ("tenant-a", "organization-b"),
            ("tenant-b", "organization-tenant-b"),
        ):
            session.add(Organization(
                id=organization_id,
                tenant_id=tenant_id,
                name=f"Test organization {organization_id}",
                slug=f"test-{organization_id}",
                status="active",
                settings={},
            ))
        session.commit()
    service = ExpectedLedgerImportService(ObjectStorage(str(tmp_path / "objects")))
    return engine, Session, service


def test_preview_validates_versioned_csv_without_persisting_rows(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-2,12.345,KES,0712345678,2026-03-01T12:00:00+03:00",
    )

    result = service.preview(filename="ledger.csv", content=io.BytesIO(content))

    assert result["schema_version"] == "1"
    assert result["records_received"] == 3
    assert result["records_accepted"] == 1
    assert result["records_rejected"] == 1
    assert result["records_duplicates"] == 1
    assert result["errors"] == [
        {"row": 3, "code": "duplicate_reference"},
        {"row": 4, "code": "invalid_amount"},
    ]
    with Session() as session:
        assert session.query(ExpectedLedgerEntry).count() == 0
        assert session.query(ActionAuditEntry).count() == 0
    engine.dispose()


def test_submit_is_idempotent_and_rejects_reused_key_for_different_file(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00")

    with Session() as session:
        original, replayed = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="request-1",
        )
        replay, is_replay = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="request-1",
        )
        assert replayed is False
        assert is_replay is True
        assert replay.id == original.id
        assert (
            session.query(ActionAuditEntry)
            .filter_by(
                tenant_id="tenant-a",
                resource_type="expected_ledger_import",
            )
            .count()
            == 1
        )

        with pytest.raises(IdempotencyConflictError):
            service.submit(
                session,
                tenant_id="tenant-a",
                organization_id="organization-a",
                filename="ledger.csv",
                content=_csv(
                    "invoice-2,20.00,KES,0712345678,2026-03-01T12:00:00+03:00"
                ),
                idempotency_key="request-1",
            )
    engine.dispose()


def test_submit_rejects_missing_or_cross_tenant_organization(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00")
    with Session() as session:
        with pytest.raises(BatchImportError, match="organization context is required"):
            service.submit(
                session,
                tenant_id="tenant-a",
                filename="ledger.csv",
                content=io.BytesIO(content),
                idempotency_key="missing-organization",
            )
        with pytest.raises(BatchImportError, match="not valid for this tenant"):
            service.submit(
                session,
                tenant_id="tenant-a",
                organization_id="organization-tenant-b",
                filename="ledger.csv",
                content=io.BytesIO(content),
                idempotency_key="cross-tenant-organization",
            )
    engine.dispose()


def test_submit_is_scoped_by_tenant_and_accepts_same_key_for_different_tenants(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(
        "invoice-golden-1,125.50,KES,254712345678,2026-11-24T09:15:00+03:00"
    )

    with Session() as session:
        tenant_a_job, tenant_a_replay = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="merchant-ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-synthetic-key",
        )
        tenant_b_job, tenant_b_replay = service.submit(
            session,
            tenant_id="tenant-b",
            organization_id="organization-tenant-b",
            filename="merchant-ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-synthetic-key",
        )

        assert tenant_a_replay is False
        assert tenant_b_replay is False
        assert tenant_a_job.id != tenant_b_job.id
        assert tenant_a_job.tenant_id == "tenant-a"
        assert tenant_b_job.tenant_id == "tenant-b"

        tenant_b_processed = service.process(
            session,
            tenant_b_job.id,
            tenant_id="tenant-b",
        )
        assert tenant_b_processed.status == "completed"
        assert tenant_b_processed.records_valid == 1

        with pytest.raises(BatchImportError):
            service.process(
                session,
                tenant_a_job.id,
                tenant_id="tenant-b",
            )
    engine.dispose()


def test_submit_idempotency_is_scoped_by_organization(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(
        "invoice-org-1,125.50,KES,254712345678,2026-11-24T09:15:00+03:00"
    )

    with Session() as session:
        org_a, org_a_replayed = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-key",
        )
        org_b, org_b_replayed = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-b",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-key",
        )
        org_a_replay, replayed = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=io.BytesIO(content),
            idempotency_key="shared-key",
        )

        assert org_a_replayed is False
        assert org_b_replayed is False
        assert replayed is True
        assert org_a.id != org_b.id
        assert org_a_replay.id == org_a.id
        assert org_a.organization_id == "organization-a"
        assert org_b.organization_id == "organization-b"
    engine.dispose()


def test_processing_persists_only_valid_rows_and_connector_is_tenant_scoped(tmp_path):
    engine, Session, service = _service(tmp_path)
    event_time = datetime(2026, 3, 1, 9, 0, tzinfo=UTC)
    content = _csv(
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "invoice-2,12.345,KES,0712345678,2026-03-01T12:00:00+03:00",
    )
    with Session() as session:
        job, _ = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=content,
            idempotency_key="tenant-a-import",
        )
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "completed"
        assert processed.records_received == 3
        assert processed.records_valid == 1
        assert processed.records_failed == 1
        assert processed.records_duplicates == 1
        assert processed.error_summary == [
            {"row": 3, "code": "duplicate_reference"},
            {"row": 4, "code": "invalid_amount"},
        ]
        imported_entry = session.query(ExpectedLedgerEntry).filter_by(
            tenant_id="tenant-a", import_id=job.id
        ).one()
        creation_history = session.query(ExpectedPaymentChange).filter_by(
            tenant_id="tenant-a",
            organization_id="organization-a",
            expected_payment_id=imported_entry.id,
            action="created",
        ).one()
        assert creation_history.actor_id == "expected_ledger_import_worker"
        assert creation_history.new_values["source_reference"] == job.id
        assert creation_history.new_values["row_number"] == imported_entry.row_number
        assert (
            session.query(ActionAuditEntry)
            .filter_by(
                tenant_id="tenant-a",
                resource_type="expected_ledger_import",
            )
            .count()
            == 2
        )

    connector = ConnectorRegistry(session_factory=Session).get_connector("tenant-a")
    assert isinstance(connector, ExpectedLedgerConnector)
    assert connector is not None
    candidates = connector.fetch_candidate_records(
        since_minutes=15,
        amount=Decimal("12.30"),
        phone_number="254712345678",
        tolerance=Decimal("0.01"),
        event_timestamp=event_time,
    )
    assert candidates == [
        {
            "internal_ref": "invoice-1",
            "reference": "invoice-1",
            "amount": Decimal("12.30"),
            "phone_number": "254712345678",
            "timestamp": event_time.isoformat(),
            "status": "pending",
            "tenant_id": "tenant-a",
            "currency": "KES",
            "payment_method": None,
        }
    ]
    with pytest.raises(ConnectorConfigurationError):
        ExpectedLedgerConnector("tenant-b", Session).fetch_candidate_records()
    engine.dispose()


def test_reconciliation_candidates_include_manual_expected_payments_without_import(tmp_path):
    engine, Session, _service_instance = _service(tmp_path)
    expected_at = datetime(2026, 3, 1, 9, tzinfo=UTC)
    with Session() as session:
        for payment_id, organization_id in (
            ("manual-expected-payment", "organization-a"),
            ("other-organization-payment", "organization-b"),
        ):
            session.add(ExpectedLedgerEntry(
                id=payment_id,
                tenant_id="tenant-a",
                organization_id=organization_id,
                import_id=None,
                row_number=1,
                expected_reference=payment_id,
                expected_reference_normalized=payment_id.upper(),
                expected_amount=Decimal("25.00"),
                currency="KES",
                payment_method="mpesa",
                payer_phone="254712345678",
                expected_at=expected_at,
                due_at=expected_at.date(),
                source_type="manual",
                source_reference="manual",
            ))
        session.commit()

    candidates = ExpectedLedgerConnector(
        "tenant-a",
        Session,
        organization_id="organization-a",
    ).fetch_candidate_records(
        event_timestamp=expected_at,
        phone_number="+254 712 345 678",
    )
    assert len(candidates) == 1
    assert candidates[0]["internal_ref"] == "manual-expected-payment"
    assert candidates[0]["payment_method"] == "mpesa"
    engine.dispose()


def test_expected_ledger_accepts_timezone_free_iso_values_and_csv_contract(tmp_path):
    engine, _Session, service = _service(tmp_path)
    with pytest.raises(BatchImportError):
        service.preview(
            filename="ledger.txt",
            content=b"expected_reference,amount,currency,payer_phone,expected_at\n",
        )
    result = service.preview(
        filename="ledger.csv",
        content=_csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00"),
    )
    assert result["records_accepted"] == 1
    assert result["preview"][0]["expected_at"] == "2026-03-01T12:00:00+00:00"
    assert result["interpreted_timezone"] == "UTC"
    invalid_currency = service.preview(
        filename="ledger.csv",
        content=_csv("invoice-2,12.30,,0712345678,2026-03-01T12:00:00+03:00"),
    )
    assert invalid_currency["errors"] == [{"row": 2, "code": "invalid_currency"}]
    engine.dispose()


def test_resolve_expected_ledger_timezone_uses_organization_settings():
    configured = Organization(
        id="organization-configured",
        tenant_id="tenant-a",
        name="Configured timezone",
        slug="configured-timezone",
        status="active",
        settings={"time_zone": "Europe/London"},
    )
    kenya = Organization(
        id="organization-kenya",
        tenant_id="tenant-a",
        name="Kenyan organization",
        slug="kenyan-organization",
        status="active",
        settings={"country": "Kenya"},
    )
    legacy_kenya = Organization(
        id="organization-kes",
        tenant_id="tenant-a",
        name="Legacy Kenyan organization",
        slug="legacy-kenyan-organization",
        status="active",
        settings={"currency": "KES"},
    )

    assert resolve_expected_ledger_timezone(configured) == "Europe/London"
    assert resolve_expected_ledger_timezone(kenya) == "Africa/Nairobi"
    assert resolve_expected_ledger_timezone(legacy_kenya) == "Africa/Nairobi"
    assert resolve_expected_ledger_timezone(None) == "UTC"


def test_invalid_organization_timezone_is_rejected(tmp_path):
    _, _, service = _service(tmp_path)
    with pytest.raises(BatchImportError, match="timezone configuration is invalid"):
        service.preview(
            filename="ledger.csv",
            content=_csv("invoice-1,12.30,KES,0712345678,2026-03-01"),
            default_timezone="Not/A_Timezone",
        )


def test_preview_auto_maps_expected_date_header(tmp_path):
    engine, _Session, service = _service(tmp_path)
    content = (
        b"expected_reference,amount,currency,payer_phone,expected_date\n"
        b"invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00\n"
    )

    result = service.preview(filename="ledger.csv", content=content)

    assert result["records_received"] == 1
    assert result["records_accepted"] == 1
    assert result["records_rejected"] == 0
    assert result["records_duplicates"] == 0
    engine.dispose()


@pytest.mark.parametrize(
    "headers",
    [
        "expected_reference,amount,currency,payer_phone,expected_date",
        "Expected Reference,Amount,Currency,Payer Phone,Expected Date",
        "expectedReference,amount,currency,payerPhone,expectedDate",
        "\ufeff EXPECTED_REFERENCE , Amount , CURRENCY , Payer_Phone , Expected_Date ",
    ],
)
def test_preview_auto_maps_header_naming_styles(tmp_path, headers):
    engine, _Session, service = _service(tmp_path)
    content = (
        f"{headers}\n"
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00\n"
    ).encode("utf-8")

    result = service.preview(filename="ledger.csv", content=content)

    assert result["records_accepted"] == 1
    assert result["records_rejected"] == 0
    assert result["records_duplicates"] == 0
    engine.dispose()


@pytest.mark.parametrize(
    ("timestamp", "expected_utc"),
    [
        ("2026-03-01", "2026-02-28T21:00:00+00:00"),
        ("2026-03-01T12:00:00", "2026-03-01T09:00:00+00:00"),
        ("2026-03-01T12:00:00+05:30", "2026-03-01T06:30:00+00:00"),
        ("2026-03-01T12:00:00Z", "2026-03-01T12:00:00+00:00"),
    ],
)
def test_preview_normalizes_expected_at_values_to_utc(tmp_path, timestamp, expected_utc):
    engine, _Session, service = _service(tmp_path)

    result = service.preview(
        filename="ledger.csv",
        content=_csv(f"invoice-1,12.30,KES,0712345678,{timestamp}"),
        default_timezone="Africa/Nairobi",
    )

    assert result["records_accepted"] == 1
    assert result["preview"][0]["expected_at"] == expected_utc
    assert result["interpreted_timezone"] == "Africa/Nairobi"
    engine.dispose()


def test_preview_rejects_invalid_calendar_date(tmp_path):
    engine, _Session, service = _service(tmp_path)

    result = service.preview(
        filename="ledger.csv",
        content=_csv("invoice-1,12.30,KES,0712345678,2026-02-30"),
        default_timezone="Africa/Nairobi",
    )

    assert result["records_rejected"] == 1
    assert result["errors"] == [{"row": 2, "code": "invalid_expected_at"}]
    engine.dispose()


def test_preview_counts_case_insensitive_duplicate_references(tmp_path):
    engine, _Session, service = _service(tmp_path)
    content = _csv(
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "INVOICE-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
    )

    result = service.preview(filename="ledger.csv", content=content)

    assert result["records_accepted"] == 1
    assert result["records_duplicates"] == 1
    assert result["errors"] == [{"row": 3, "code": "duplicate_reference"}]
    engine.dispose()


def test_import_process_counts_case_insensitive_duplicate_references(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(
        "invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
        "INVOICE-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00",
    )

    with Session() as session:
        job, _ = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=content,
            idempotency_key="case-insensitive-duplicates",
        )
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.records_received == 2
        assert processed.records_valid == 1
        assert processed.records_duplicates == 1
        assert processed.records_failed == 0
    engine.dispose()


def test_preview_reports_when_row_level_errors_are_truncated(tmp_path):
    engine, _Session, service = _service(tmp_path)
    content = _csv(*[
        f"invoice-{index},invalid,KES,0712345678,2026-03-01T12:00:00+03:00"
        for index in range(1005)
    ])

    result = service.preview(filename="ledger.csv", content=content)

    assert result["records_received"] == 1005
    assert result["records_rejected"] == 1005
    assert len(result["errors"]) == 1000
    assert result["errors_truncated"] is True
    engine.dispose()


def test_preview_counts_existing_organization_references(tmp_path):
    engine, _Session, service = _service(tmp_path)
    content = _csv(
        "invoice-existing,12.30,KES,0712345678,2026-03-01T12:00:00+03:00"
    )

    result = service.preview(
        filename="ledger.csv",
        content=content,
        existing_reference_lookup=lambda references: references & {"INVOICE-EXISTING"},
    )

    assert result["records_accepted"] == 0
    assert result["records_duplicates"] == 1
    assert result["errors"] == [{"row": 2, "code": "duplicate_reference"}]
    engine.dispose()


def test_import_processes_one_thousand_valid_rows(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv(*[
        f"invoice-{index:04d},12.30,KES,0712345678,2026-03-01"
        for index in range(1, 1001)
    ])

    preview = service.preview(
        filename="ledger.csv",
        content=content,
        default_timezone="Africa/Nairobi",
    )
    assert preview["records_received"] == 1000
    assert preview["records_accepted"] == 1000
    assert preview["records_rejected"] == 0
    assert preview["records_duplicates"] == 0

    with Session() as session:
        job, replayed = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=content,
            idempotency_key="one-thousand-records",
            expected_at_timezone="Africa/Nairobi",
        )
        assert replayed is False
        processed = service.process(session, job.id, tenant_id="tenant-a")
        assert processed.status == "completed"
        assert processed.records_received == 1000
        assert processed.records_valid == 1000
        assert processed.records_failed == 0
        assert processed.records_duplicates == 0
        assert session.query(ExpectedLedgerEntry).filter_by(
            tenant_id="tenant-a",
            organization_id="organization-a",
        ).count() == 1000
        first_timestamp = session.query(ExpectedLedgerEntry.expected_at).filter_by(
            tenant_id="tenant-a",
            organization_id="organization-a",
        ).order_by(ExpectedLedgerEntry.expected_reference).first()[0]
        assert first_timestamp.isoformat() == "2026-02-28T21:00:00"
    engine.dispose()


def test_storage_failure_is_reported_as_failed_job_without_leaking_provider_details(tmp_path):
    engine, Session, service = _service(tmp_path)
    content = _csv("invoice-1,12.30,KES,0712345678,2026-03-01T12:00:00+03:00")
    with Session() as session:
        job, _ = service.submit(
            session,
            tenant_id="tenant-a",
            organization_id="organization-a",
            filename="ledger.csv",
            content=content,
            idempotency_key="storage-failure",
        )

        class FailingStorage(ObjectStorage):
            def open(self, _object_key):
                raise R2StorageError("sanitized storage failure")

        failed = ExpectedLedgerImportService(FailingStorage(str(tmp_path / "objects"))).process(
            session,
            job.id,
            tenant_id="tenant-a",
        )

        assert failed.status == "failed"
        assert failed.error_summary == [{"row": 0, "code": "storage_unavailable"}]
        assert "sanitized storage failure" not in str(failed.error_summary)
    engine.dispose()
