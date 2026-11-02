from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from data_quality import DataQualityStatus, dq_report, run_data_quality
from models import Base, QuarantineRecord
from provenance import DataProvenance, ProvenanceError


def _payload(**overrides):
    payload = {
        "TransID": "dq-1",
        "TenantID": "tenant-a",
        "Provider": "mpesa",
        "TransAmount": "100.00",
        "Currency": "KES",
        "BillRefNumber": "member-1",
        "schema_version": "1.0",
    }
    payload.update(overrides)
    return payload


def test_data_quality_report_scores_all_dimensions():
    result = run_data_quality(_payload())

    assert result.status == DataQualityStatus.PASS
    assert result.dimension_scores == {
        "completeness": 1.0,
        "uniqueness": None,
        "validity": 1.0,
        "consistency": 1.0,
        "accuracy": None,
        "timeliness": None,
    }
    assert result.dimension_status == {
        "completeness": "measured",
        "uniqueness": "not_measured",
        "validity": "measured",
        "consistency": "measured",
        "accuracy": "not_measured",
        "timeliness": "not_measured",
    }
    assert dq_report(result)["dimension_scores"] == result.dimension_scores


def test_invalid_data_is_quarantined_with_dimension_scores(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'quality.db'}")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        decision = DataProvenance().process(
            _payload(TransAmount="-1", Currency="GBP"),
            session,
            trusted_tenant_id="tenant-a",
        )
        session.commit()
        quarantine = session.query(QuarantineRecord).one()

    assert decision["decision"] == "quarantined"
    assert decision["quality"]["status"] == DataQualityStatus.FAIL
    assert quarantine.rejection_context["dq_status"] == DataQualityStatus.FAIL
    assert quarantine.rejection_context["dimension_scores"]["validity"] == 0.0


def test_data_quality_rejects_non_finite_monetary_values():
    for amount in ("NaN", "Infinity", "-Infinity", float("inf"), float("-inf"), float("nan")):
        result = run_data_quality(_payload(TransAmount=amount))
        assert result.status == DataQualityStatus.FAIL, amount
        failures = [failure for failure in result.failures if failure.rule.code == "amount_positive"]
        assert failures, amount


def test_data_quality_rejects_boolean_and_malformed_monetary_values():
    for amount in (True, False, "not-a-number", None):
        result = run_data_quality(_payload(TransAmount=amount))
        assert result.status == DataQualityStatus.FAIL, repr(amount)
        assert any(failure.rule.code == "amount_positive" for failure in result.failures)


def test_data_quality_accepts_exact_decimal_string():
    result = run_data_quality(_payload(TransAmount="90071992547409.93"))
    assert result.status == DataQualityStatus.PASS



def test_provenance_requires_trusted_tenant_context():
    orchestrator = DataProvenance()
    try:
        orchestrator.evaluate(_payload())
    except ProvenanceError as error:
        assert "trusted tenant context" in str(error)
    else:
        raise AssertionError("payload tenant fields must not establish trusted tenant scope")


def test_provenance_rejects_payload_tenant_spoofing():
    orchestrator = DataProvenance()
    try:
        orchestrator.evaluate(_payload(TenantID="tenant-b"), trusted_tenant_id="tenant-a")
    except ProvenanceError as error:
        assert "conflicts with trusted integration tenant" in str(error)
    else:
        raise AssertionError("a callback must not override the integration's trusted tenant")


def test_provenance_uses_trusted_tenant_when_payload_omits_tenant():
    result = DataProvenance().evaluate(
        _payload(TenantID=None),
        trusted_tenant_id="tenant-a",
    )
    assert result.tenant_id == "tenant-a"



def test_data_quality_does_not_accept_out_of_scope_payment_rails():
    result = run_data_quality(_payload(Provider="africas_talking"))
    assert result.status == DataQualityStatus.FAIL
    assert any(
        failure.rule.code == "provider_valid"
        for failure in result.failures
    )


def test_dq_report_exposes_unmeasured_dimensions_without_fake_scores():
    report = dq_report(run_data_quality(_payload()))
    assert report["dimension_scores"]["uniqueness"] is None
    assert report["dimension_scores"]["accuracy"] is None
    assert report["dimension_scores"]["timeliness"] is None
    assert report["dimension_status"]["uniqueness"] == "not_measured"


def test_unsupported_schema_version_is_quarantined_as_quality_failure(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'schema.db'}")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)

    with session_factory() as session:
        decision = DataProvenance().process(
            _payload(schema_version="99.0"),
            session,
            trusted_tenant_id="tenant-a",
        )
        session.commit()
        quarantine = session.query(QuarantineRecord).one()

    assert decision["decision"] == "quarantined"
    assert decision["quality"]["status"] == DataQualityStatus.FAIL
    assert any(
        failure["rule"] == "schema_compatibility"
        for failure in decision["quality"]["failures"]
    )
    assert quarantine.rejection_context["dq_status"] == DataQualityStatus.FAIL
    assert quarantine.failure_rule == "schema_compatibility"



def test_measured_dimensions_come_from_the_executed_rule_set():
    result = run_data_quality(_payload())
    assert result.measured_dimensions == frozenset({"completeness", "validity", "consistency"})
    assert result.dimension_status["accuracy"] == "not_measured"
    assert result.dimension_status["timeliness"] == "not_measured"
    assert result.dimension_status["uniqueness"] == "not_measured"



def test_dq_metrics_record_unmeasured_dimensions_without_float_conversion(monkeypatch):
    import metrics

    class Metric:
        def __init__(self):
            self.calls = []

        def labels(self, **labels):
            self.current_labels = labels
            return self

        def inc(self):
            self.calls.append(("inc", self.current_labels))

        def set(self, value):
            self.calls.append(("set", self.current_labels, value))

    checks = Metric()
    scores = Metric()
    measurement = Metric()
    monkeypatch.setattr(metrics, "HAS_PROMETHEUS_CLIENT", True)
    monkeypatch.setattr(metrics, "_dq_checks", checks)
    monkeypatch.setattr(metrics, "_dq_scores", scores)
    monkeypatch.setattr(metrics, "_dq_measurement_status", measurement)

    result = run_data_quality(_payload())
    metrics.record_data_quality(result)

    assert len([call for call in checks.calls if call[0] == "inc"]) == 6
    assert len([call for call in scores.calls if call[0] == "set"]) == 3
    assert len([call for call in measurement.calls if call[0] == "set" and call[2] == 1]) == 3
    assert len([call for call in measurement.calls if call[0] == "set" and call[2] == 0]) == 3
