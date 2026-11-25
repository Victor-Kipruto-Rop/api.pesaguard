"""Verify Phase 6 evidence without changing staging or production."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


REQUIRED_EVIDENCE = (
    "tenant_security_signoff",
    "sanitized_log_review",
    "r2_staging_restart_test",
    "restore_report",
    "rollback_report",
    "alert_injection_report",
    "maintenance_public_read",
)


def verify(evidence: dict[str, object]) -> dict[str, object]:
    missing = [
        key
        for key in REQUIRED_EVIDENCE
        if not isinstance(evidence.get(key), str) or not str(evidence[key]).strip()
    ]
    return {
        "complete": not missing,
        "missing": missing,
        "required": list(REQUIRED_EVIDENCE),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    evidence: dict[str, object] = {}
    if args.evidence:
        parsed = json.loads(args.evidence.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("evidence JSON must contain an object")
        evidence = parsed
    result = verify(evidence)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
