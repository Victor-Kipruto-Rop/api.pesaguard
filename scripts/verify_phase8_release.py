"""Fail closed unless production-release evidence matches the staged artifact."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Mapping


REQUIRED_EVIDENCE = (
    "phase6_acceptance_evidence",
    "staging_acceptance_evidence",
    "pilot_acceptance_evidence",
    "product_owner_approval",
    "engineering_approval",
    "security_approval",
    "finance_data_approval",
    "operations_approval",
    "legal_privacy_approval",
    "residency_decision",
    "production_secret_isolation_review",
    "monitoring_approval",
    "backup_restore_evidence",
    "rollback_evidence",
    "incident_response_evidence",
    "production_change_window",
)


def verify(
    evidence: Mapping[str, object],
    *,
    expected_revision: str,
    expected_digest: str,
) -> dict[str, object]:
    missing = [
        key
        for key in REQUIRED_EVIDENCE
        if not isinstance(evidence.get(key), str) or not str(evidence[key]).strip()
    ]
    invalid = []
    for key in ("release_revision", "staging_revision"):
        value = evidence.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
            invalid.append(key)
        elif value != expected_revision:
            invalid.append(key)
    digest = evidence.get("image_digest")
    if (
        not isinstance(digest, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        or digest != expected_digest
    ):
        invalid.append("image_digest")
    return {
        "complete": not missing and not invalid,
        "missing": missing,
        "invalid": invalid,
        "required": list(REQUIRED_EVIDENCE),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-revision", required=True)
    parser.add_argument("--expected-digest", required=True)
    args = parser.parse_args()

    raw_evidence = os.environ.get("PRODUCTION_RELEASE_EVIDENCE_JSON", "")
    try:
        evidence = json.loads(raw_evidence)
    except json.JSONDecodeError:
        print(
            json.dumps(
                {"complete": False, "error": "production release evidence is missing or invalid JSON"},
                sort_keys=True,
            )
        )
        return 2
    if not isinstance(evidence, dict):
        print(json.dumps({"complete": False, "error": "production release evidence must be a JSON object"}))
        return 2

    result = verify(
        evidence,
        expected_revision=args.expected_revision,
        expected_digest=args.expected_digest,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
