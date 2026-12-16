import json
from datetime import datetime, timezone
from decimal import Decimal
from types import SimpleNamespace

import requests
import pytest

import base_connector
from base_connector import (
    ConnectorConfigurationError,
    ConnectorUnavailableError,
    ConnectorRegistry,
    GoogleSheetsConnector,
    PostgresConnector,
    RestConnector,
)
from connectors.registry import get_connector
from event_store import ProcessResult
from ingestion import IngestionService


class FakeEventStore:
    def mark_processed(
        self,
        payload,
        *,
        tenant_id,
        organization_id,
        idempotency_key_override,
        provenance_required=False,
    ):
        return ProcessResult.STORED


def test_connectors_share_the_same_lifecycle_and_emit_contract():
    service = IngestionService(FakeEventStore())
    connector = get_connector("safaricom-api", service, {"enabled": True})
    results = connector.ingest(
        {"data": {
            "transactionId": "SF-1",
            "amount": "12.50",
            "accountId": "acct-1",
            "transactionTime": "2026-09-23T18:29:54Z",
        }},
        tenant_id="tenant-a",
        organization_id="org-a",
    )
    assert len(results) == 1
    assert results[0].result is ProcessResult.STORED
    assert results[0].envelope.canonical.transaction_id.startswith("txn_")
    assert results[0].envelope.canonical.provider_transaction_id == "SF-1"


def test_connector_registry_removes_provider_conditionals():
    service = IngestionService(FakeEventStore())
    for source in ("mpesa", "airtel-money", "bank", "pos", "csv"):
        connector = get_connector(source, service)
        assert connector.source


def test_google_sheets_naive_timestamps_are_normalized_as_utc(monkeypatch):
    timestamp = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
    worksheet = SimpleNamespace(get_all_records=lambda: [{
        "internal_ref": "order-1",
        "amount": 10,
        "phone_number": "254700000000",
        "created_at": timestamp,
        "status": "paid",
    }])
    connector = GoogleSheetsConnector("sheet-1")
    monkeypatch.setattr(
        connector,
        "_get_client",
        lambda: SimpleNamespace(
            open_by_key=lambda _sheet_id: SimpleNamespace(worksheet=lambda _name: worksheet)
        ),
    )

    records = connector.fetch_recent_records()

    assert records[0]["timestamp"].endswith("+00:00")


def test_rest_connector_does_not_log_credentials_from_endpoint_or_exception(caplog):
    secret = "credential-value"
    connector = RestConnector(f"https://ledger.example.test/orders?api_key={secret}")

    def fail_request(*_args, **_kwargs):
        raise requests.ConnectionError(
            f"Connection failed for https://ledger.example.test/orders?api_key={secret}"
        )

    connector._session.get = fail_request
    with caplog.at_level("ERROR", logger="pesaguard.connectors"):
        with pytest.raises(ConnectorUnavailableError):
            connector.fetch_recent_records()

    assert secret not in caplog.text
    assert "ledger.example.test" not in caplog.text
    assert "error_type=ConnectionError" in caplog.text


def test_postgres_connector_returns_decimal_records_and_bounds_candidates(monkeypatch):
    observed = {}
    timestamp = datetime.now(timezone.utc)

    class Result:
        def fetchall(self):
            return [("order-1", Decimal("12.30"), "254700000000", timestamp, "paid")]

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def execute(self, query, parameters):
            observed["query"] = str(query)
            observed["parameters"] = parameters
            return Result()

    class Engine:
        def connect(self):
            return Connection()

    connector = PostgresConnector("postgresql://ledger.invalid/test")
    monkeypatch.setattr(connector, "_get_engine", lambda: Engine())

    records = connector.fetch_candidate_records(
        amount=Decimal("12.30"),
        tolerance=Decimal("0.10"),
        limit=10_000,
    )

    assert records == [{
        "internal_ref": "order-1",
        "amount": Decimal("12.30"),
        "phone_number": "254700000000",
        "timestamp": timestamp.isoformat(),
        "status": "paid",
    }]
    assert isinstance(records[0]["amount"], Decimal)
    assert observed["parameters"]["limit"] == 5000
    assert "LIMIT :limit" in observed["query"]
    assert observed["parameters"]["lower_amount"] == Decimal("12.20")


def test_postgres_connector_builds_one_engine_through_shared_database_seam(monkeypatch):
    observed = {}
    engine = object()

    def build_engine(database_url, **kwargs):
        observed["database_url"] = database_url
        observed["kwargs"] = kwargs
        return engine

    monkeypatch.setattr(base_connector, "create_database_engine", build_engine)
    monkeypatch.setenv("CONNECTOR_DB_POOL_SIZE", "3")
    monkeypatch.setenv("CONNECTOR_DB_MAX_OVERFLOW", "4")
    connector = PostgresConnector("postgresql://ledger.invalid/test")

    assert connector._get_engine() is engine
    assert connector._get_engine() is engine
    assert observed == {
        "database_url": "postgresql://ledger.invalid/test",
        "kwargs": {
            "pool_size": 3,
            "max_overflow": 4,
            "connect_timeout": None,
            "sqlite_pool_mode": "sqlalchemy_default",
        },
    }


def test_missing_postgres_connection_is_not_a_successful_empty_result():
    connector = PostgresConnector("")

    with pytest.raises(ConnectorConfigurationError):
        connector.fetch_recent_records()


def test_connector_registry_never_uses_application_database_url(monkeypatch):
    monkeypatch.delenv("PESAGUARD_LEDGER_CONNECTORS_JSON", raising=False)
    monkeypatch.delenv("INTERNAL_LEDGER_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://application.invalid/pesaguard")

    registry = ConnectorRegistry.from_env()

    assert registry.get_connector("default") is None


def test_connector_registry_loads_explicit_tenant_mapping(monkeypatch):
    monkeypatch.delenv("INTERNAL_LEDGER_DATABASE_URL", raising=False)
    monkeypatch.setenv(
        "PESAGUARD_LEDGER_CONNECTORS_JSON",
        json.dumps({
            "tenant-a": {
                "type": "postgres",
                "connection_string": "postgresql://ledger.invalid/tenant_a",
            },
            "tenant-b": {
                "type": "rest",
                "endpoint": "https://ledger.example.test/api",
                "auth_value": "secret-value",
            },
        }),
    )

    registry = ConnectorRegistry.from_env()

    assert isinstance(registry.get_connector("tenant-a"), PostgresConnector)
    assert registry.get_connector("tenant-a") is not registry.get_connector("tenant-b")
    assert registry.get_connector("tenant-c") is None
