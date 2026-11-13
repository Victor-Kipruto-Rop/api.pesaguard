#!/usr/bin/env python3
"""Create or reconcile the PesaGuard Textbee webhook subscription.

Required environment:
  TEXTBEE_API_KEY
  TEXTBEE_WEBHOOK_SECRET (at least 20 characters)
  TEXTBEE_WEBHOOK_URL (public HTTPS URL ending in /webhooks/textbee)
"""
from __future__ import annotations

import os
import sys
from urllib.parse import urlparse

import requests


EVENTS = [
    "MESSAGE_RECEIVED",
    "MESSAGE_SENT",
    "MESSAGE_DELIVERED",
    "MESSAGE_FAILED",
    "UNKNOWN_STATE",
]


def main(http=requests) -> int:
    api_key = os.getenv("TEXTBEE_API_KEY", "").strip()
    signing_secret = os.getenv("TEXTBEE_WEBHOOK_SECRET", "")
    delivery_url = os.getenv("TEXTBEE_WEBHOOK_URL", "").strip()
    if not api_key:
        print("TEXTBEE_API_KEY is required", file=sys.stderr)
        return 2
    if len(signing_secret) < 20:
        print("TEXTBEE_WEBHOOK_SECRET must contain at least 20 characters", file=sys.stderr)
        return 2
    parsed = urlparse(delivery_url)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.path.endswith("/webhooks/textbee"):
        print("TEXTBEE_WEBHOOK_URL must be a public HTTPS URL ending in /webhooks/textbee", file=sys.stderr)
        return 2

    api_base = os.getenv("TEXTBEE_BASE_URL", "https://api.textbee.dev/api/v1").rstrip("/")
    headers = {"x-api-key": api_key, "Accept": "application/json"}
    try:
        response = http.get(f"{api_base}/webhooks", headers=headers, timeout=15)
        if response.status_code != 200:
            print(f"Textbee could not list webhook subscriptions (HTTP {response.status_code})", file=sys.stderr)
            return 1
        body = response.json()
        subscriptions = body.get("data", []) if isinstance(body, dict) else []
        if not isinstance(subscriptions, list):
            print("Textbee returned an unexpected webhook list", file=sys.stderr)
            return 1

        existing = next(
            (item for item in subscriptions
             if isinstance(item, dict) and item.get("deliveryUrl") == delivery_url),
            None,
        )
        payload = {
            "name": "PesaGuard two-way SMS",
            "deliveryUrl": delivery_url,
            "signingSecret": signing_secret,
            "events": EVENTS,
            "isActive": True,
        }
        headers["Content-Type"] = "application/json"
        if existing:
            webhook_id = existing.get("_id")
            if not webhook_id:
                print("Matching Textbee subscription has no ID; refusing to create a duplicate", file=sys.stderr)
                return 1
            current_events = set(existing.get("events") or [])
            same_secret = existing.get("signingSecret") == signing_secret
            if existing.get("isActive") and current_events == set(EVENTS) and same_secret:
                print(f"Textbee webhook already active and correctly configured (id={webhook_id})")
                return 0
            result = http.patch(
                f"{api_base}/webhooks/{webhook_id}",
                headers=headers,
                json=payload,
                timeout=15,
            )
            action = "updated"
        else:
            result = http.post(
                f"{api_base}/webhooks",
                headers=headers,
                json=payload,
                timeout=15,
            )
            action = "created"
        if result.status_code not in {200, 201}:
            print(f"Textbee webhook {action} request failed (HTTP {result.status_code})", file=sys.stderr)
            return 1
        result_body = result.json() if hasattr(result, "json") else {}
        data = result_body.get("data", result_body) if isinstance(result_body, dict) else {}
        webhook_id = data.get("_id") if isinstance(data, dict) else None
        print(f"Textbee webhook {action} successfully" + (f" (id={webhook_id})" if webhook_id else ""))
        return 0
    except (requests.RequestException, ValueError) as exc:
        print(f"Textbee webhook setup failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
