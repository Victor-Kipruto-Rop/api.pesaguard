from io import BytesIO

from flask import Flask, request

from security_helpers import is_payload_within_limit, public_application_body_limit


def test_certificate_body_limit_applies_only_to_unified_application_post():
    default_limit = 1024 * 1024
    upload_limit = 10 * 1024 * 1024 + 64 * 1024
    assert public_application_body_limit(
        "POST", "/auth/onboarding/public/organization-applications", default_limit,
    ) == upload_limit
    assert public_application_body_limit(
        "GET", "/auth/onboarding/public/organization-applications", default_limit,
    ) == default_limit
    assert public_application_body_limit(
        "POST", "/auth/onboarding/public/assisted-requests", default_limit,
    ) == default_limit


def test_chunked_request_body_is_bounded_and_oversize_is_rejected():
    app = Flask(__name__)
    body = BytesIO(b"12345")

    with app.test_request_context(
        "/",
        method="POST",
        input_stream=body,
        content_length=None,
    ):
        request.environ.pop("CONTENT_LENGTH", None)
        request.environ["wsgi.input_terminated"] = True
        request.max_content_length = 4

        assert request.content_length is None
        assert is_payload_within_limit(request, max_body_bytes=4) is False
