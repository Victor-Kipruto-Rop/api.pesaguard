from datetime import datetime, timezone
from types import SimpleNamespace

import requests

from base_connector import GoogleSheetsConnector, RestConnector
from connectors.registry import get_connector
from event_store import ProcessResult
from ingestion import IngestionService


class FakeEventStore:
    def mark_processed(
        self,
        payload,
        *,
        tenant_id,
        idempotency_key_override,
        provenance_required=False,
    ):
        return ProcessResult.STORED


def test_connectors_share_the_same_lifecycle_and_emit_contract():
    service = IngestionService(FakeEventStore())
    connector = get_connector("safaricom-api", service, {"enabled": True})
    results = connector.ingest(
        {"data": {"transactionId": "SF-1", "amount": "12.50", "accountId": "acct-1"}},
        tenant_id="tenant-a",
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
        assert connector.fetch_recent_records() == []

    assert secret not in caplog.text
    assert "ledger.example.test" not in caplog.text
    assert "error_type=ConnectionError" in caplog.text
