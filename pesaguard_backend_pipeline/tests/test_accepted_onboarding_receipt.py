"""Exercise the actual Core receipt helper without external delivery."""
from contextlib import nullcontext
from datetime import datetime, timezone
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import api_core_jobs


def test_accepted_receipt_is_revision_scoped_and_does_not_restate_review_status(monkeypatch):
    queue = Mock(return_value=object())
    monkeypatch.setitem(sys.modules, "communications.email_catalog", SimpleNamespace(
        queue_catalog_email_for_account=queue,
    ))
    monkeypatch.setitem(sys.modules, "data_protection", SimpleNamespace(
        decrypt_value=lambda snapshot: snapshot,
    ))
    monkeypatch.setitem(sys.modules, "models", SimpleNamespace(UserIdentity=object()))
    submission = SimpleNamespace(
        id="submission-a", tenant_id="tenant-a", organization_id="organization-a",
        application_reference="PG-APP-2026-ABCDEF1234",
        status="active", application_status="ACTIVE",
    )
    account = SimpleNamespace(id="account-a", tenant_id="tenant-a", username="Amina Example")
    revision = SimpleNamespace(
        id="revision-a", tenant_id="tenant-a", organization_id="organization-a",
        submission_id="submission-a", submitted_by_user_id="account-a",
        queued_at=datetime(2026, 12, 17, 22, 30, tzinfo=timezone.utc),
        status="SUPERSEDED",
        encrypted_snapshot={"onboarding_data": {"organization_name": "Example Umoja SACCO"}},
    )
    session = Mock()
    session.query.return_value.filter_by.return_value.one_or_none.return_value = None
    api_core_jobs.queue_accepted_onboarding_receipt(session, submission, revision, account)
    first = queue.call_args.kwargs
    assert first["details"]["current_application_status"] == "Submission received"
    assert first["details"]["submission_date"] == "December 18, 2026"
    assert first["details"]["organization_name"] == "Example Umoja SACCO"
    assert first["organization_id"] == "organization-a"
    assert first["recipient_name"] == "Amina"
    api_core_jobs.queue_accepted_onboarding_receipt(session, submission, revision, account)
    assert queue.call_args.kwargs["idempotency_key"] == first["idempotency_key"]

    revision.id = "revision-b"
    api_core_jobs.queue_accepted_onboarding_receipt(session, submission, revision, account)
    assert queue.call_args.kwargs["idempotency_key"] != first["idempotency_key"]

    queue.reset_mock()
    revision.queued_at = None
    with pytest.raises(RuntimeError, match="not been accepted"):
        api_core_jobs.queue_accepted_onboarding_receipt(session, submission, revision, account)
    revision.queued_at = datetime(2026, 12, 17, tzinfo=timezone.utc)
    revision.submitted_by_user_id = "another-account"
    with pytest.raises(ValueError, match="scope did not match"):
        api_core_jobs.queue_accepted_onboarding_receipt(session, submission, revision, account)
    queue.assert_not_called()


def test_rq_waits_for_acceptance_and_uses_requested_revision_after_a_decision(monkeypatch):
    models = SimpleNamespace(
        OnboardingSubmission=object(),
        OnboardingSubmissionRevision=object(),
        UserAccount=object(),
    )
    submission = SimpleNamespace(application_reference="PG-APP-2026-ABCDEF1234", status="active")
    revision = SimpleNamespace(submitted_by_user_id="account-a", queued_at=None, status="QUEUING")
    account = object()
    session = Mock()
    session.begin.return_value = nullcontext()
    session.query.side_effect = lambda model: SimpleNamespace(filter_by=lambda **kw: lookup(model, kw))

    def lookup(model, kw):
        assert kw["tenant_id"] == "tenant-a"
        if model is models.OnboardingSubmissionRevision:
            assert kw == dict(id="revision-a", submission_id="submission-a",
                              organization_id="organization-a", tenant_id="tenant-a")
        result = {
            models.OnboardingSubmission: submission,
            models.OnboardingSubmissionRevision: revision,
            models.UserAccount: account,
        }[model]
        match = SimpleNamespace(one_or_none=lambda: result)
        match.with_for_update = lambda: match
        return match

    monkeypatch.setitem(sys.modules, "models", models)
    monkeypatch.setitem(sys.modules, "reconciliation_job", SimpleNamespace(
        AuditSession=lambda: nullcontext(session),
    ))
    queue = Mock()
    monkeypatch.setattr(api_core_jobs, "queue_accepted_onboarding_receipt", queue)
    args = ("tenant-a", "organization-a", "submission-a", "revision-a")
    with pytest.raises(RuntimeError, match="Waiting for durable"):
        api_core_jobs.process_onboarding_submission(*args)
    queue.assert_not_called()

    revision.status = "QUEUE_FAILED"
    assert api_core_jobs.process_onboarding_submission(*args) == {"status": "queue_failed"}
    queue.assert_not_called()

    revision.status = "SUPERSEDED"
    revision.queued_at = datetime(2026, 12, 17, tzinfo=timezone.utc)
    assert api_core_jobs.process_onboarding_submission(*args) == {
        "status": "receipt_queued", "application_reference": submission.application_reference,
    }
    queue.assert_called_once_with(session, submission, revision, account)
