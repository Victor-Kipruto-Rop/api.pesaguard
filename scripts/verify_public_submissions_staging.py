#!/usr/bin/env python3
"""Staging-only end-to-end smoke test for the four public website submissions.

This sends real notification emails through the configured staging outbox worker.
Use only an operator-controlled test mailbox and never a customer address.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


base_url = os.environ.get("PESAGUARD_STAGING_API_URL", "").strip().rstrip("/")
test_email = os.environ.get("PESAGUARD_STAGING_TEST_EMAIL", "").strip()
confirmation = os.environ.get("PESAGUARD_CONFIRM_STAGING_SUBMISSIONS", "")

if confirmation != "YES":
    fail("Set PESAGUARD_CONFIRM_STAGING_SUBMISSIONS=YES after confirming this is staging.")
if not base_url or not test_email:
    fail("Set PESAGUARD_STAGING_API_URL and PESAGUARD_STAGING_TEST_EMAIL.")
parsed = urlparse(base_url)
if parsed.scheme != "https" or not parsed.hostname:
    fail("The staging API URL must be a valid HTTPS URL.")
if parsed.hostname in {"api.pesaguard.co.ke", "pesaguard.co.ke", "www.pesaguard.co.ke"}:
    fail("Refusing to send synthetic submissions to the production domain.")
if "staging" not in parsed.hostname:
    fail("The API hostname must visibly contain 'staging'; refusing an ambiguous target.")

origin = "https://pesaguard.co.ke"


def request(path: str, *, payload: dict | None = None, key: str | None = None):
    headers = {"Origin": origin}
    data = None
    method = "OPTIONS" if payload is None else "POST"
    if method == "OPTIONS":
        headers.update({
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,idempotency-key",
        })
    if payload is not None:
        headers.update({"Content-Type": "application/json", "Idempotency-Key": key or str(uuid.uuid4())})
        data = json.dumps(payload).encode("utf-8")
    req = Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=25) as response:
            body = response.read().decode("utf-8")
            return response.status, dict(response.headers.items()), json.loads(body) if body else {}
    except HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        fail(f"{method} {path} returned HTTP {error.code}: {body[:500]}")
    except URLError as error:
        fail(f"{method} {path} could not connect: {error}")


status, headers, _ = request("/contact")
allow_origin = headers.get("Access-Control-Allow-Origin")
allow_methods = headers.get("Access-Control-Allow-Methods", "").upper()
allow_headers = headers.get("Access-Control-Allow-Headers", "").lower()
if status not in (200, 204):
    fail(f"CORS preflight returned unexpected HTTP {status}")
if allow_origin != origin or "POST" not in allow_methods or "idempotency-key" not in allow_headers:
    fail("CORS preflight did not allow the public website origin, POST, and Idempotency-Key.")
print("PASS: CORS preflight")

nonce = uuid.uuid4().hex[:10]
common = {
    "full_name": "PesaGuard Staging Verification",
    "work_email": test_email,
    "organization": "PesaGuard Internal Staging Test",
}
cases = [
    ("/contact", {**common, "subject": "Staging verification", "message": f"Synthetic contact submission {nonce}."}),
    ("/sales/enquiries", {**common, "job_title": "QA", "organization_type": "Fintech", "areas_of_interest": ["M-Pesa integration"], "additional_information": f"Synthetic staging enquiry {nonce}."}),
    ("/sales/demo-requests", {**common, "job_title": "QA", "organization_type": "Fintech", "areas_of_interest": ["Product demonstration"], "additional_information": f"Synthetic demo request {nonce}."}),
    ("/support/tickets", {**common, "tenant_reference": "STAGING-ONLY", "issue_category": "API and webhooks", "priority": "normal", "subject": "Staging API verification", "message": f"Synthetic support submission {nonce}."}),
]

first_key = str(uuid.uuid4())
first_reference = None
for index, (path, payload) in enumerate(cases):
    key = first_key if index == 0 else str(uuid.uuid4())
    status, _, result = request(path, payload=payload, key=key)
    if status != 201 or result.get("status") != "received" or not result.get("reference"):
        fail(f"{path} did not return the expected durable receipt contract: {result}")
    if index == 0:
        first_reference = result["reference"]
    print(f"PASS: {path} -> {result['reference']}")

status, _, replay = request(cases[0][0], payload=cases[0][1], key=first_key)
if status != 200 or replay.get("reference") != first_reference:
    fail("Idempotent replay did not return the original submission reference.")
print(f"PASS: idempotent replay -> {first_reference}")
print("All staging public-submission smoke checks passed.")
