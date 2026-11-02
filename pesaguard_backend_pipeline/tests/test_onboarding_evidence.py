import pytest

from onboarding_evidence import (
    MAX_ONBOARDING_EVIDENCE_BYTES,
    OnboardingEvidenceError,
    normalize_authorized_representatives,
    normalize_ownership_records,
    normalize_verification_people,
    required_evidence_types,
    validate_evidence_file,
)


@pytest.mark.parametrize(
    ("filename", "content_type", "content"),
    [
        ("certificate.pdf", "application/pdf", b"%PDF-1.7\ncertificate"),
        ("memorandum.jpg", "image/jpeg", b"\xff\xd8\xff\xe0\x00\x10JFIF"),
        ("disclosure.png", "image/png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"),
    ],
)
def test_accepts_supported_evidence_when_extension_type_and_magic_bytes_match(
    filename, content_type, content
):
    assert validate_evidence_file(filename, content_type, content) == content_type


def test_uses_file_signature_when_browser_reports_generic_binary_type():
    assert validate_evidence_file(
        "certificate.pdf",
        "application/octet-stream",
        b"%PDF-1.7\ncertificate",
    ) == "application/pdf"


@pytest.mark.parametrize(
    ("filename", "content_type", "content"),
    [
        ("certificate.exe", "application/pdf", b"%PDF-1.7"),
        ("certificate.pdf", "application/pdf", b"<html>not a PDF</html>"),
        ("certificate.png", "image/png", b"\xff\xd8\xff\xe0"),
        ("certificate.svg", "image/svg+xml", b"<svg/>"),
    ],
)
def test_rejects_unsupported_or_mismatched_evidence_files(filename, content_type, content):
    with pytest.raises(OnboardingEvidenceError):
        validate_evidence_file(filename, content_type, content)


def test_rejects_empty_and_oversized_evidence():
    with pytest.raises(OnboardingEvidenceError, match="empty"):
        validate_evidence_file("certificate.pdf", "application/pdf", b"")

    with pytest.raises(OnboardingEvidenceError, match="5 MB"):
        validate_evidence_file(
            "certificate.pdf",
            "application/pdf",
            b"%PDF-" + b"x" * MAX_ONBOARDING_EVIDENCE_BYTES,
        )


def test_normalizes_valid_director_and_ubo_details_without_verification_claims():
    people = normalize_verification_people(
        [
            {
                "name": "  Amina Njeri  ",
                "role": "director_ubo",
                "id_type": "national_id",
                "id_number": "  12345678 ",
                "email": "amina@example.com",
                "phone": "+254712345678",
            }
        ]
    )

    assert people == [
        {
            "name": "Amina Njeri",
            "role": "director_ubo",
            "id_type": "national_id",
            "id_number": "12345678",
            "email": "amina@example.com",
            "phone": "+254712345678",
        }
    ]


@pytest.mark.parametrize(
    "people",
    [
        [{"name": "Amina"}],
        [
            {
                "name": "Amina",
                "role": "ubo",
                "id_type": "national_id",
                "id_number": "12345678",
                "email": "amina@example.com",
                "phone": "+254712345678",
            },
            {
                "name": "Another person",
                "role": "director",
                "id_type": "passport",
                "id_number": "12345678",
                "email": "another@example.com",
                "phone": "+254712345679",
            },
        ],
        [
            {
                "name": "Amina",
                "role": "director",
                "id_type": "national_id",
                "id_number": "12345678",
                "email": "invalid",
                "phone": "+254712345678",
            }
        ],
    ],
)
def test_rejects_incomplete_or_duplicate_director_and_ubo_details(people):
    with pytest.raises(OnboardingEvidenceError):
        normalize_verification_people(people)


def test_allows_empty_people_as_a_draft_and_requires_core_and_sector_evidence():
    assert normalize_verification_people([]) == []
    assert required_evidence_types(
        "banking",
    ) == {
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
        "regulatory_license",
    }
    assert required_evidence_types(
        "not_applicable",
    ) == {
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
    }


def test_normalizes_database_ready_ownership_draft_records():
    records = normalize_ownership_records([
        {
            "id": "owner-1",
            "owner_type": "individual",
            "name": "  Amina Njeri ",
            "relationship": " Shareholder ",
            "percentage": "60.00",
            "voting_rights": "60",
            "control_basis": " Equity ",
            "directness": "direct",
            "parent_entity": "",
            "country": "ke",
            "evidence": " Share register ",
        }
    ])

    assert records == [{
        "id": "owner-1",
        "owner_type": "individual",
        "name": "Amina Njeri",
        "relationship": "Shareholder",
        "percentage": "60.00",
        "voting_rights": "60",
        "control_basis": "Equity",
        "directness": "direct",
        "parent_entity": "",
        "country": "KE",
        "evidence": "Share register",
    }]


def test_rejects_out_of_range_ownership_percentages_and_duplicate_ids():
    base = {
        "id": "owner-1",
        "owner_type": "individual",
        "name": "Amina Njeri",
        "relationship": "",
        "percentage": "100.01",
        "voting_rights": "",
        "control_basis": "",
        "directness": "direct",
        "parent_entity": "",
        "country": "KE",
        "evidence": "",
    }

    with pytest.raises(OnboardingEvidenceError):
        normalize_ownership_records([base])

    valid = {**base, "percentage": ""}
    with pytest.raises(OnboardingEvidenceError):
        normalize_ownership_records([valid, valid])


def test_normalizes_representative_records_without_verification_status():
    records = normalize_authorized_representatives([
        {
            "id": "representative-1",
            "name": "  Amina Njeri ",
            "role": " Finance Lead ",
            "email": " amina@example.com ",
            "phone": "+254712345678",
            "permissions": [" View reports ", "Manage settings"],
            "authority_basis": " Board resolution ",
        }
    ])

    assert records == [{
        "id": "representative-1",
        "name": "Amina Njeri",
        "role": "Finance Lead",
        "email": "amina@example.com",
        "phone": "+254712345678",
        "permissions": ["View reports", "Manage settings"],
        "authority_basis": "Board resolution",
    }]


def test_rejects_unknown_representative_fields_instead_of_accepting_fake_status():
    representative = {
        "id": "representative-1",
        "name": "",
        "role": "",
        "email": "",
        "phone": "",
        "permissions": [],
        "authority_basis": "",
        "status": "verified",
    }

    with pytest.raises(OnboardingEvidenceError):
        normalize_authorized_representatives([representative])


def test_onboarding_ownership_and_representative_collections_allow_empty_drafts():
    assert normalize_ownership_records([]) == []
    assert normalize_authorized_representatives([]) == []


def test_core_organization_documents_are_always_required():
    assert required_evidence_types("not_applicable") == {
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
    }


def test_core_organization_documents_are_always_required():
    assert required_evidence_types("not_applicable") == {
        "certificate_of_incorporation",
        "memorandum_articles",
        "beneficial_ownership_disclosure",
    }
