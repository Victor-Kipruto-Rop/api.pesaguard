"""Partner directory contract through the ASGI composition entry point."""

from unittest import TestCase
from unittest.mock import patch

from fastapi import APIRouter
from fastapi.testclient import TestClient

from pesaguard.bootstrap import ApplicationDependencies, create_app
from pesaguard.modules.support import public_partners


PATH = "/api/v1/public/partners"
ORIGIN = "https://www.pesaguard.co.ke"
FIXTURE = {
    "name": "Directory test fixture",
    "category": "implementation",
    "description": "A synthetic record used only in tests.",
    "approved_for_publication": True,
}


def unexpected_dependency(*args, **kwargs):
    raise AssertionError("Directory delegated to a mounted app or service")


class PublicPartnersTests(TestCase):
    def setUp(self):
        self.client = TestClient(
            create_app(
                ApplicationDependencies(
                    authentication_app=unexpected_dependency,
                    webhook_app=unexpected_dependency,
                    dashboard_app=unexpected_dependency,
                    admin_router=APIRouter(),
                    build_health_payload=unexpected_dependency,
                    sanitize_health_payload=unexpected_dependency,
                    build_mail_config_diagnostics=unexpected_dependency,
                    runtime_environment=lambda: "test",
                    init_opentelemetry=lambda **_: None,
                    cors_allowed_origins=(ORIGIN,),
                )
            )
        )
        self.addCleanup(self.client.close)

    def test_default_catalog_is_empty_and_public(self):
        response = self.client.get(PATH, headers={"Origin": ORIGIN})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"partners": []})
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], ORIGIN)

    def test_catalog_projects_only_approved_public_fields(self):
        with patch.object(
            public_partners,
            "APPROVED_PARTNER_CATALOG",
            (
                {**FIXTURE, "private_note": "never returned"},
                {**FIXTURE, "name": "Not approved", "approved_for_publication": False},
                {**FIXTURE, "name": "Not a boolean", "approved_for_publication": "true"},
            ),
        ):
            response = self.client.get(PATH)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"partners": [{k: FIXTURE[k] for k in ("name", "category", "description")}]},
        )

    def test_malformed_approved_catalog_fails_visibly_without_disclosing_data(self):
        for change in (
            {"category": "unsupported-category"},
            {"name": "a" * 121},
            {"description": "a" * 501},
            {"name": " whitespace "},
            {"description": "not\nplain"},
            {"name": 10},
        ):
            with self.subTest(change=change), patch.object(
                public_partners, "APPROVED_PARTNER_CATALOG", ({**FIXTURE, **change},)
            ):
                response = self.client.get(PATH)
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertEqual(
                    response.json(), {"detail": "The partner directory is temporarily unavailable."}
                )

    def test_catalog_limit_is_enforced(self):
        with patch.object(public_partners, "APPROVED_PARTNER_CATALOG", (FIXTURE,) * 101):
            self.assertEqual(self.client.get(PATH).status_code, 503)

    def test_openapi_lists_get_only(self):
        response = self.client.get("/openapi.json")
        self.assertEqual(set(response.json()["paths"][PATH]), {"get"})
