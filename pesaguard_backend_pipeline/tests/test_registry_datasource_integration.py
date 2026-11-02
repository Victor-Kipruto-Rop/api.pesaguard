import pytest

from auth_rbac import AuthRBAC


@pytest.fixture()
def dashboard_client(monkeypatch):
    monkeypatch.setenv("PESAGUARD_API_AUTH_REQUIRED", "1")
    import app_4_advanced_features as advanced_module

    advanced_module.Base.metadata.create_all(advanced_module.engine)
    from auth_rbac import _RevocationBase

    _RevocationBase.metadata.create_all(advanced_module.engine)
    session = advanced_module.SessionLocal()
    try:
        session.query(advanced_module.UserAccount).filter_by(
            id="registry-user",
            tenant_id="tenant-registry",
        ).delete()
        session.add(advanced_module.UserAccount(
            id="registry-user",
            tenant_id="tenant-registry",
            username="registry-user",
            roles=["operator"],
            permissions=[],
            status="active",
            authorization_version=1,
        ))
        session.commit()
    finally:
        session.close()
    advanced_module.app.config.update(TESTING=False)
    with advanced_module.app.test_client() as client:
        yield client, advanced_module
    session = advanced_module.SessionLocal()
    try:
        session.query(advanced_module.UserAccount).filter_by(
            id="registry-user",
            tenant_id="tenant-registry",
        ).delete()
        session.commit()
    finally:
        session.close()


def _token():
    return AuthRBAC.generate_token(
        user_id="registry-user",
        username="registry-user",
        tenant_id="tenant-registry",
        roles=["operator"],
    )


def test_authenticated_onboarding_lookup_uses_saved_registration_and_is_non_authoritative(
    dashboard_client,
    monkeypatch,
):
    client, dashboard_app = dashboard_client
    session = dashboard_app.SessionLocal()
    try:
        account = session.query(dashboard_app.UserAccount).filter_by(id="registry-user").one()
        account.attributes = {
            "onboarding": {
                "required": True,
                "data": {"registration_number": "CPR-123"},
            },
        }
        session.commit()
    finally:
        session.close()

    import app_4_advanced_features as advanced_module

    requested = []
    monkeypatch.setattr(
        advanced_module,
        "lookup_registry_registration",
        lambda registration: (
            requested.append(registration)
            or {
                "found": True,
                "organization": {
                    "legal_name": "Example Limited",
                    "registration_number": registration,
                    "registry_record_status": "active",
                    "data_quality_status": "unverified",
                },
                "last_imported_at": "2026-10-24T10:00:00+00:00",
            }
        ),
    )

    response = client.get(
        "/auth/onboarding/registry-lookup",
        headers={"Authorization": f"Bearer {_token()}"},
    )

    assert response.status_code == 200
    assert requested == ["CPR-123"]
    payload = response.get_json()
    assert payload["status"] == "candidate_found"
    assert payload["authoritative"] is False
    assert payload["verification_effect"] == "none"
    assert payload["organization"]["legal_name"] == "Example Limited"


def test_onboarding_lookup_does_not_accept_caller_supplied_registration_number(
    dashboard_client,
    monkeypatch,
):
    client, dashboard_app = dashboard_client
    session = dashboard_app.SessionLocal()
    try:
        account = session.query(dashboard_app.UserAccount).filter_by(id="registry-user").one()
        account.attributes = {"onboarding": {"required": True, "data": {}}}
        session.commit()
    finally:
        session.close()

    import app_4_advanced_features as advanced_module

    monkeypatch.setattr(
        advanced_module,
        "lookup_registry_registration",
        lambda _registration: pytest.fail("lookup ran without a saved registration number"),
    )

    response = client.get(
        "/auth/onboarding/registry-lookup?reg_no=CPR-CALLER-CONTROLLED",
        headers={"Authorization": f"Bearer {_token()}"},
    )

    assert response.status_code == 422
    assert response.get_json()["error"]["code"] == "registration_number_required"
