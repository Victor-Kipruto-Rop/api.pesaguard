from reconciliation_engine import ReconciliationEngine, _find_best_match


def _event(name: str):
    return {
        "TransID": "payment-1",
        "TransAmount": "100.00",
        "Currency": "KES",
        "TransTime": "20261013120000",
        "TransName": name,
    }


def _record(name: str):
    return {
        "internal_ref": "invoice-1",
        "amount": "100.00",
        "currency": "KES",
        "timestamp": "2026-10-13T09:00:00Z",
        "debtor_name": name,
    }


def test_normalized_levenshtein_name_match_can_resolve_a_missing_reference():
    match = _find_best_match(
        _event("  Acme Holdings, Ltd. "),
        [_record("ACME Holdngs Ltd")],
        window_minutes=15,
    )

    assert match is not None
    assert match["match_type"] == "fuzzy_exact"
    assert match["reasons"]["name_similarity"] >= 0.85


def test_name_similarity_below_threshold_does_not_become_a_fuzzy_exact_match():
    match = _find_best_match(
        _event("Acme Holdings Ltd"),
        [_record("Unrelated Trading Group")],
        window_minutes=15,
    )

    assert match is not None
    assert match["match_type"] != "fuzzy_exact"


def test_a_conflicting_phone_number_prevents_name_similarity_from_confirming_a_match():
    event = _event("Acme Holdings Ltd")
    event["MSISDN"] = "254700000001"
    record = _record("ACME Holdings Ltd")
    record["phone_number"] = "254700000002"

    match = _find_best_match(event, [record], window_minutes=15)

    assert match is not None
    assert match["match_type"] != "fuzzy_exact"


def test_reconciliation_engine_uses_normalized_name_similarity_to_rank_candidates():
    event = _event("  Acme Holdings, Ltd. ")
    event.pop("BillRefNumber", None)
    records = [
        {
            **_record("ACME Holdngs Ltd"),
            "internal_ref": "likely-debtor",
            "reference": "unrelated-1",
        },
        {
            **_record("Unrelated Trading Group"),
            "internal_ref": "unrelated-debtor",
            "reference": "unrelated-2",
        },
    ]

    result = ReconciliationEngine().reconcile(event, records)

    assert result["status"] == "PARTIAL"
    assert result["evidence"]["matched_record"]["internal_ref"] == "likely-debtor"
    assert result["evidence"]["name_similarity"] >= 0.85
    assert "name_similarity_match" in result["evidence"]["matching_rules"]
    assert result["evidence"]["engine_version"] == "phase3.4"


def test_reconciliation_engine_reports_name_similarity_below_threshold():
    event = _event("Acme Holdings Ltd")
    event.pop("BillRefNumber", None)
    result = ReconciliationEngine().reconcile(
        event,
        [{
            **_record("Unrelated Trading Group"),
            "reference": "unrelated",
        }],
    )

    assert result["status"] == "PARTIAL"
    assert "name_similarity_below_threshold" in result["evidence"]["matching_rules"]
    assert result["evidence"]["name_similarity"] < 0.85


def test_reconciliation_engine_uses_configured_exact_identifier_mapping():
    event = {
        **_event("Acme Holdings Ltd"),
        "invoice_id": "INV-204",
        "BillRefNumber": "unrelated-provider-reference",
    }
    record = {
        **_record("Acme Holdings Ltd"),
        "internal_ref": "ledger-row-204",
        "invoice_id": "INV-204",
        "reference": "unrelated-ledger-reference",
    }
    engine = ReconciliationEngine(matching_passes=[
        {
            "id": "exact",
            "enabled": True,
            "order": 1,
            "primary_field": "invoice_id",
            "comparison_field": "invoice_id",
        },
        {
            "id": "composite",
            "enabled": True,
            "order": 2,
            "signals": ["amount", "phone"],
            "time_window_minutes": 15,
        },
        {
            "id": "fuzzy",
            "enabled": False,
            "order": 3,
            "primary_field": "customer_name",
            "comparison_field": "debtor_name",
            "threshold": 0.85,
        },
    ])

    result = engine.reconcile(event, [record])

    assert result["status"] == "MATCHED"
    assert result["evidence"]["matched_record"]["internal_ref"] == "ledger-row-204"
    assert "configured_exact_identifier" in result["evidence"]["matching_rules"]


def test_reconciliation_engine_respects_configured_fuzzy_similarity_threshold():
    event = {**_event("Acme Holdings Ltd"), "BillRefNumber": "provider-ref"}
    record = {
        **_record("ACME Holdngs Ltd"),
        "reference": "different-ref",
    }
    result = ReconciliationEngine(matching_passes=[
        {
            "id": "exact",
            "enabled": False,
            "order": 1,
            "primary_field": "provider_reference",
            "comparison_field": "reference",
        },
        {
            "id": "composite",
            "enabled": False,
            "order": 2,
            "signals": ["amount", "phone"],
            "time_window_minutes": 15,
        },
        {
            "id": "fuzzy",
            "enabled": True,
            "order": 3,
            "primary_field": "customer_name",
            "comparison_field": "debtor_name",
            "threshold": 0.99,
        },
    ]).reconcile(event, [record])

    assert result["status"] == "UNMATCHED"


def test_reconciliation_engine_uses_configured_composite_signals_and_time_window():
    event = {
        **_event("Acme Holdings Ltd"),
        "BillRefNumber": "provider-ref",
        "MSISDN": "254700000001",
    }
    record = {
        **_record("Unrelated Trading Group"),
        "reference": "different-ref",
        "phone_number": "254700000001",
    }
    result = ReconciliationEngine(matching_passes=[
        {
            "id": "exact",
            "enabled": False,
            "order": 1,
            "primary_field": "provider_reference",
            "comparison_field": "reference",
        },
        {
            "id": "composite",
            "enabled": True,
            "order": 2,
            "signals": ["amount", "phone"],
            "time_window_minutes": 15,
        },
        {
            "id": "fuzzy",
            "enabled": True,
            "order": 3,
            "primary_field": "customer_name",
            "comparison_field": "debtor_name",
            "threshold": 0.85,
        },
    ]).reconcile(event, [record])

    assert result["status"] == "MATCHED"
    assert result["evidence"]["matching_rules"] == [
        "configured_composite_match",
        "composite_amount_match",
        "composite_phone_match",
        "amount_exact",
        "timestamp_within_window",
    ]


def test_configured_exact_matching_does_not_match_when_identifiers_are_missing():
    event = {**_event("Acme Holdings Ltd"), "BillRefNumber": "provider-ref"}
    record = {**_record("Acme Holdings Ltd"), "reference": ""}
    result = ReconciliationEngine(matching_passes=[
        {
            "id": "exact",
            "enabled": True,
            "order": 1,
            "primary_field": "provider_reference",
            "comparison_field": "reference",
        },
        {
            "id": "composite",
            "enabled": False,
            "order": 2,
            "signals": ["amount", "phone"],
            "time_window_minutes": 15,
        },
        {
            "id": "fuzzy",
            "enabled": False,
            "order": 3,
            "primary_field": "customer_name",
            "comparison_field": "debtor_name",
            "threshold": 0.85,
        },
    ]).reconcile(event, [record])

    assert result["status"] == "UNMATCHED"


def test_configured_fuzzy_name_match_does_not_override_conflicting_phone():
    event = {
        **_event("Acme Holdings Ltd"),
        "BillRefNumber": "provider-ref",
        "MSISDN": "254700000001",
    }
    record = {
        **_record("ACME Holdings Ltd"),
        "reference": "different-ref",
        "phone_number": "254700000002",
    }
    result = ReconciliationEngine(matching_passes=[
        {
            "id": "exact",
            "enabled": False,
            "order": 1,
            "primary_field": "provider_reference",
            "comparison_field": "reference",
        },
        {
            "id": "composite",
            "enabled": False,
            "order": 2,
            "signals": ["amount", "phone"],
            "time_window_minutes": 15,
        },
        {
            "id": "fuzzy",
            "enabled": True,
            "order": 3,
            "primary_field": "customer_name",
            "comparison_field": "debtor_name",
            "threshold": 0.85,
        },
    ]).reconcile(event, [record])

    assert result["status"] == "UNMATCHED"
