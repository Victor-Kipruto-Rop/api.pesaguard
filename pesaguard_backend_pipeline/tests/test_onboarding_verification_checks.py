import hashlib
from io import BytesIO

from PIL import Image

from onboarding_verification_checks import (
    analyze_document_checks,
    registry_name_match_check,
)


def valid_pin():
    return "A123456789X"


def analyze(**overrides):
    options = {
        "content": b"%PDF-1.7\ncertificate",
        "expected_sha256": "23ad009a6c6a800174b916e93664d3599483dd2783c0d1074c3c7b3db29fe4e2",
        "expected_entity_name": "Acme Limited",
        "expected_registration_number": "C.123/456",
        "document_type": None,
        "tax_identifier": valid_pin(),
        "expected_incorporation_date": "",
        "content_type": "application/pdf",
        "metadata": {},
        "ocr_text": "ACME LIMITED\nRegistration No: C.123/456",
        "is_duplicate": False,
    }
    options.update(overrides)
    options["expected_sha256"] = overrides.get(
        "expected_sha256",
        hashlib.sha256(options["content"]).hexdigest(),
    )
    return analyze_document_checks(**options)


def status_by_type(checks):
    return {check["type"]: check["status"] for check in checks}


def test_document_pipeline_passes_hash_entity_and_tax_checks():
    checks = analyze()

    assert status_by_type(checks) == {
        "document_integrity": "passed",
        "document_duplication": "passed",
        "document_metadata": "passed",
        "document_entity_match": "passed",
        "tax_identifier_format": "passed",
    }


def test_duplicate_document_is_flagged_for_review():
    checks = analyze(is_duplicate=True)

    assert status_by_type(checks)["document_duplication"] == "review_required"


def test_editing_software_metadata_flags_but_does_not_auto_reject():
    checks = analyze(metadata={"producer": "Adobe Photoshop 2026"})

    assert status_by_type(checks)["document_metadata"] == "review_required"


def test_entity_name_and_registration_mismatches_are_flagged():
    checks = analyze(
        expected_entity_name="Different Company Limited",
        ocr_text="ACME LIMITED\nRegistration No: X999/888",
    )

    assert status_by_type(checks)["document_entity_match"] == "review_required"


def test_entity_name_substring_in_another_legal_name_is_not_a_match():
    checks = analyze(
        expected_entity_name="Acme Limited",
        ocr_text="Acme Limited Holdings\nRegistration No: C.123/456",
    )

    assert status_by_type(checks)["document_entity_match"] == "review_required"


def test_registration_number_must_match_a_complete_normalized_token():
    checks = analyze(
        expected_registration_number="C.123/456",
        ocr_text="ACME LIMITED\nRegistration No: C.123/4567",
    )

    assert status_by_type(checks)["document_entity_match"] == "review_required"


def test_document_created_before_incorporation_is_flagged_for_review():
    checks = analyze(
        expected_incorporation_date="2010-01-01",
        metadata={"creationDate": "D:20090101000000"},
    )

    metadata_check = next(check for check in checks if check["type"] == "document_metadata")
    assert metadata_check["status"] == "review_required"
    assert metadata_check["reason_code"] == "document_predates_incorporation"


def test_certificate_ocr_incorporation_date_must_match_profile():
    checks = analyze(
        document_type="certificate_of_incorporation",
        expected_incorporation_date="2010-03-12",
        ocr_text="ACME LIMITED\nDate of Incorporation: 12/03/2010\nRegistration No: C.123/456",
    )

    date_check = next(check for check in checks if check["type"] == "document_incorporation_date")
    assert date_check["status"] == "passed"
    assert date_check["reason_code"] == "ocr_incorporation_date_match"


def test_certificate_ocr_incorporation_date_mismatch_requires_review():
    checks = analyze(
        document_type="certificate_of_incorporation",
        expected_incorporation_date="2010-03-12",
        ocr_text="ACME LIMITED\nDate of Incorporation: 13/03/2010\nRegistration No: C.123/456",
    )

    date_check = next(check for check in checks if check["type"] == "document_incorporation_date")
    assert date_check["status"] == "review_required"
    assert date_check["reason_code"] == "ocr_incorporation_date_mismatch"


def test_missing_certificate_ocr_incorporation_date_requires_review():
    checks = analyze(
        document_type="certificate_of_incorporation",
        expected_incorporation_date="2010-03-12",
        ocr_text="ACME LIMITED\nRegistration No: C.123/456",
    )

    date_check = next(check for check in checks if check["type"] == "document_incorporation_date")
    assert date_check["status"] == "review_required"
    assert date_check["reason_code"] == "ocr_incorporation_date_unavailable"


def test_non_certificate_documents_do_not_require_incorporation_date_ocr():
    checks = analyze(
        document_type="memorandum_articles",
        expected_incorporation_date="2010-03-12",
    )

    assert "document_incorporation_date" not in status_by_type(checks)


def test_jpeg_ela_is_reported_as_advisory_not_as_an_authenticity_decision():
    image_bytes = BytesIO()
    Image.new("RGB", (32, 32), "white").save(image_bytes, format="JPEG", quality=90)

    ela_check = next(
        check
        for check in analyze(content=image_bytes.getvalue(), content_type="image/jpeg")
        if check["type"] == "image_error_level_analysis"
    )

    assert ela_check["status"] == "informational"
    assert ela_check["reason_code"] == "ela_signal_requires_human_interpretation"
    assert 0 <= ela_check["mean_pixel_error"] <= 255
    assert 0 <= ela_check["high_difference_pixel_ratio"] <= 1


def test_registry_name_mismatch_and_unavailable_results_require_review():
    assert registry_name_match_check(False) == {
        "type": "registry_name_match",
        "status": "review_required",
        "reason_code": "registry_name_mismatch",
    }
    assert registry_name_match_check(None) == {
        "type": "registry_name_match",
        "status": "review_required",
        "reason_code": "registry_name_comparison_unavailable",
    }
    assert registry_name_match_check(True) == {
        "type": "registry_name_match",
        "status": "passed",
        "reason_code": "registry_name_match_passed",
    }


def test_invalid_tax_identifier_format_is_flagged_for_review():
    checks = analyze(tax_identifier="A12345678!")

    assert status_by_type(checks)["tax_identifier_format"] == "review_required"


def test_digest_mismatch_stops_the_verification_pipeline():
    checks = analyze(expected_sha256="0" * 64)

    assert len(checks) == 1
    assert checks[0]["type"] == "document_integrity"
    assert checks[0]["status"] == "failed"
