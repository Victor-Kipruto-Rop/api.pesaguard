"""Same-origin, opt-in enrollment UI that never issues an authenticated session."""

from __future__ import annotations

import json
import logging
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response

from . import first_operator as setup

log = logging.getLogger(__name__)
router = APIRouter(include_in_schema=False)
COOKIE = "__Host-pesaguard-platform-enrollment"

_HEADERS = {
    "Cache-Control": "no-store, private",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-Robots-Tag": "noindex, nofollow",
}
_PAGE = Path(__file__).with_name("first_operator_page.html")


def _settings(request: Request) -> setup.Config | None:
    try:
        settings = setup.config()
    except (setup.SetupUnavailable, RuntimeError):
        return None
    return settings if request.headers.get("host") == urlsplit(settings.origin).netloc else None


def _reply(status: int, **data) -> JSONResponse:
    return JSONResponse(data, status_code=status, headers=_HEADERS)


@router.get(setup.PATH)
def enrollment_page(request: Request):
    if not _settings(request):
        return Response(status_code=404, headers=_HEADERS)
    # GET never reads or writes enrollment state, and URL fragments stay in the browser.
    nonce = secrets.token_urlsafe(24)
    headers = {
        **_HEADERS,
        "Content-Security-Policy": (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        ),
    }
    return HTMLResponse(_PAGE.read_text(encoding="utf-8").replace("__PAGE_NONCE__", nonce), headers=headers)


async def _payload(request: Request, settings: setup.Config) -> dict | None:
    if request.headers.get("origin") != settings.origin:
        return None
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        return None
    from starlette.requests import ClientDisconnect

    raw = bytearray()
    try:
        async for chunk in request.stream():
            if len(raw) + len(chunk) > 4096:
                return None
            raw.extend(chunk)
    except ClientDisconnect:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        return None
    return data if isinstance(data, dict) and all(isinstance(value, str) for value in data.values()) else None


def _auth():
    from pesaguard_backend_pipeline import app_4_advanced_features
    return app_4_advanced_features


@router.post(setup.PATH + "/claim")
async def claim_setup(request: Request):
    settings = _settings(request)
    if not settings:
        return _reply(404, message="Not found.")
    data = await _payload(request, settings)
    if data is None or set(data) != {"token", "code"}:
        return _reply(400, message="Invalid setup request.")
    try:
        auth = _auth()
        result = await run_in_threadpool(setup.claim, auth.SessionLocal, settings,
                                         data["token"], data["code"].strip().lower(), auth.encrypt_value)
    except setup.SetupUnavailable:
        result = None
    except Exception as error:
        log.warning("Platform setup claim unavailable (%s)", type(error).__name__)
        return _reply(503, message="Setup is temporarily unavailable.")
    if not result:
        return _reply(400, message="The link or setup code is invalid, already used, or expired.")
    browser, secret = result
    response = _reply(200, secret=secret)
    response.set_cookie(COOKIE, browser, max_age=int(setup.LIFETIME.total_seconds()),
                        secure=True, httponly=True, samesite="strict", path="/")
    return response


@router.post(setup.PATH + "/finish")
async def finish_setup(request: Request):
    settings = _settings(request)
    if not settings:
        return _reply(404, message="Not found.")
    data = await _payload(request, settings)
    if data is None or set(data) != {"password", "confirmation", "code"}:
        return _reply(400, message="Invalid setup request.")
    if data["password"] != data["confirmation"]:
        return _reply(400, message="The passwords do not match.")
    try:
        codes, problem = await run_in_threadpool(
            setup.finish, _auth().SessionLocal, settings, request.cookies.get(COOKIE, ""),
            data["password"], data["code"].strip(),
        )
    except setup.SetupUnavailable:
        return _reply(409, message="Setup cannot continue. Contact your PesaGuard operator.")
    except Exception as error:
        log.warning("Platform setup completion unavailable (%s)", type(error).__name__)
        return _reply(503, message="Setup is temporarily unavailable.")
    if not codes:
        return _reply(400, message=problem or "This setup is no longer active. Request a new link.")
    response = _reply(200, recovery_codes=codes, admin_url=settings.admin_origin)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict", path="/")
    return response
