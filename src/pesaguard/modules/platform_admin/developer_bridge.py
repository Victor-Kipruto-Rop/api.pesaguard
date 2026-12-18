"""Narrow server-side bridge from verified platform admins to developer operations.

Developer accounts and data remain in the independent Java service. The browser
only holds its Core API admin session; a short-lived operator credential is minted
and spent inside the private Docker network.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid

import requests
from fastapi import HTTPException

from pesaguard_backend_pipeline.auth_rbac import User

_TARGET = "http://developer-api:8080/internal/"
_RESOURCES = {
    "organizations": ("organizations", "ORGANIZATIONS_READ"),
    "projects": ("projects", "PROJECTS_READ"),
    "credentials": ("credentials", "CREDENTIALS_READ"),
    "support-tickets": ("support/tickets", "SUPPORT_READ"),
}
_MAX_RESPONSE_BYTES = 262_144
_TICKET_ID = re.compile(r"^SUP-[A-F0-9]{16}$")


def _operator_token(principal: User, capability: str) -> str:
    encoded_key = os.getenv("PESAGUARD_DEVELOPER_OPERATOR_HMAC_KEY", "").strip()
    try:
        key = base64.b64decode(encoded_key, validate=True)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail={"error": "developer_operations_unavailable"}) from exc
    if len(key) < 32:
        raise HTTPException(status_code=503, detail={"error": "developer_operations_unavailable"})
    try:
        operator_id = uuid.UUID(principal.user_id)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=403, detail={"error": "platform_admin_required"}) from exc
    subject = principal.username.strip().replace("\n", " ").replace("\r", " ")[:120]
    if not subject:
        subject = str(operator_id)
    payload = f"{operator_id}\n{subject}\n{int(time.time()) + 60}\n{capability},"
    signature = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    body = base64.urlsafe_b64encode(payload.encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"pgop_{body}.{signature}"


def read_developer_resource(principal: User, resource: str, page: int, page_size: int) -> dict:
    target = _RESOURCES.get(resource)
    if target is None:
        raise HTTPException(status_code=404, detail={"error": "not_found"})
    if page < 0 or page_size < 1 or page_size > 100:
        raise HTTPException(status_code=422, detail={"error": "invalid_page"})
    path, capability = target
    try:
        with requests.Session() as client:
            client.trust_env = False
            with client.get(
                _TARGET + path,
                params={"page": page, "pageSize": page_size},
                headers={"Authorization": f"Bearer {_operator_token(principal, capability)}"},
                timeout=(2, 7),
                allow_redirects=False,
                stream=True,
            ) as response:
                if response.status_code in (401, 403):
                    raise HTTPException(status_code=502, detail={"error": "developer_operator_denied"})
                if response.status_code != 200:
                    raise HTTPException(status_code=503, detail={"error": "developer_operations_unavailable"})
                try:
                    declared_size = int(response.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"}) from exc
                if declared_size > _MAX_RESPONSE_BYTES:
                    raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"})
                body = response.raw.read(_MAX_RESPONSE_BYTES + 1, decode_content=True)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"})
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail={"error": "developer_operations_unavailable"}) from exc
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"}) from exc
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"})
    return data


def resolve_developer_ticket(principal: User, ticket_id: str, note: str, reason: str) -> dict:
    """Resolve a developer ticket under a separate write capability and audit reason."""
    if (not _TICKET_ID.fullmatch(ticket_id) or not 1 <= len(note.strip()) <= 1000
            or not 1 <= len(reason.strip()) <= 500
            or any(ord(char) < 32 or ord(char) == 127 for char in reason)):
        raise HTTPException(status_code=422, detail={"error": "invalid_developer_action"})
    token = _operator_token(principal, "SUPPORT_RESOLVE")
    try:
        with requests.Session() as client:
            client.trust_env = False
            with client.post(
                _TARGET + f"support/tickets/{ticket_id}/resolve",
                headers={"Authorization": f"Bearer {token}",
                         "X-Operator-Reason": reason.strip(), "Content-Type": "application/json"},
                json={"note": note.strip()}, timeout=(2, 7), allow_redirects=False,
                stream=True,
            ) as response:
                if response.status_code in (401, 403):
                    raise HTTPException(status_code=502, detail={"error": "developer_operator_denied"})
                if response.status_code == 404:
                    raise HTTPException(status_code=404, detail={"error": "ticket_not_found"})
                if response.status_code == 409:
                    raise HTTPException(status_code=409, detail={"error": "ticket_not_resolvable"})
                if response.status_code != 200:
                    raise HTTPException(status_code=503, detail={"error": "developer_operations_unavailable"})
                body = response.raw.read(_MAX_RESPONSE_BYTES + 1, decode_content=True)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"})
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail={"error": "developer_operations_unavailable"}) from exc
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"}) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise HTTPException(status_code=502, detail={"error": "developer_response_invalid"})
    return payload["data"]
