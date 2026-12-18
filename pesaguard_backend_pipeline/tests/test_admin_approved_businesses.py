from datetime import UTC, datetime

from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from pesaguard.modules.onboarding import workflow_routes
from pesaguard_backend_pipeline.models import Base, OnboardingSubmission, Organization


def test_approved_businesses_include_active_and_provisioning_but_exclude_rejected(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(workflow_routes, "_session_factory", lambda: factory)
    statuses = ["APPROVED", "PROVISIONING", "PROVISIONING_FAILED", "ACTIVE", "REJECTED", "SUBMITTED"]
    with Session(engine) as session:
        for index, status in enumerate(statuses):
            session.add(Organization(id=f"org-{index}", tenant_id=f"tenant-{index}", name=status, slug=f"org-{index}"))
            session.add(OnboardingSubmission(id=f"submission-{index}", tenant_id=f"tenant-{index}", organization_id=f"org-{index}",
                requested_by_user_id="owner", application_reference=f"PG-{index}", onboarding_method="SELF_SERVICE",
                application_status=status, idempotency_key=f"request-{index}", activation_workflow_id=f"workflow-{index}", current_step="review", status="submitted",
                created_at=datetime.now(UTC), updated_at=datetime.now(UTC), submitted_at=datetime.now(UTC)))
        session.commit()
    app = Flask(__name__)
    try:
        with app.test_request_context("/?status_group=approved"):
            result = workflow_routes.onboarding_admin_applications.__wrapped__()
            response = result[0] if isinstance(result, tuple) else result
            assert {item["status"] for item in response.get_json()["items"]} == set(statuses[:4])
        with app.test_request_context("/?status_group=invalid"):
            assert workflow_routes.onboarding_admin_applications.__wrapped__()[1] == 400
    finally:
        engine.dispose()
