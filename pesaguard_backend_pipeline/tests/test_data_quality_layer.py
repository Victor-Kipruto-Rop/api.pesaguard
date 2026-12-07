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
        "TransTime": "20261102123000",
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
    assert result.quality_rule_version == "transaction-v2"


def test_data_quality_rejects_missing_malformed_and_future_timestamps():
    for timestamp in (None, "not-a-date", "2027-01-01T12:00:00Z"):
        result = run_data_quality(_payload(TransTime=timestamp))
        assert result.status == DataQualityStatus.FAIL
        assert any(failure.rule.code == "transaction_timestamp_valid" for failure in result.failures)


def test_data_quality_rejects_malformed_references_and_amount_scale():
    for reference in (None, "null", "x" * 129, "\x00bad"):
        result = run_data_quality(_payload(BillRefNumber=reference))
        assert result.status == DataQualityStatus.FAIL
        assert any(failure.rule.code == "reference_valid" for failure in result.failures)
    result = run_data_quality(_payload(TransAmount="1.001"))
    assert result.status == DataQualityStatus.FAIL
    assert any(failure.rule.code == "amount_positive" for failure in result.failures)


def test_data_quality_rejects_conflicting_amount_and_timestamp_aliases():
    result = run_data_quality(_payload(TransAmount="10.00", amount="11.00"))
    assert any(failure.rule.code == "transaction_amount_consistent" for failure in result.failures)
    result = run_data_quality(_payload(TransTime="20261102123000", timestamp="2026-11-02T13:30:00Z"))
    assert any(failure.rule.code == "transaction_timestamp_valid" for failure in result.failures)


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
