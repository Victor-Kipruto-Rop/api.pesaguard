from datetime import datetime, timezone
from status_measurements import finalize_measurements, REQUIRED


def test_missing_coverage_is_not_green(monkeypatch):
    monkeypatch.setattr("status_measurements.runtime_environment", lambda: "production")
    monkeypatch.setattr("status_measurements._database_signals", lambda _: {
        "authentication-access": "operational", "transaction-ingestion": "operational", "webhooks": "operational"})
    monkeypatch.setattr("status_measurements._rq_signal", lambda: "unknown")
    now = datetime.now(timezone.utc).isoformat()
    payload = {"services": [{"id": "core-api", "name": "Core", "status": "operational", "observedAt": now}]}
    result = finalize_measurements(payload, None)
    assert {row["id"] for row in result["services"]} == REQUIRED
    assert result["overall"]["status"] == "unknown"
    assert result["measurementContract"] == "1.1.0"
    assert all(row["status"] != "unknown" or not row["verified"] for row in result["services"])
