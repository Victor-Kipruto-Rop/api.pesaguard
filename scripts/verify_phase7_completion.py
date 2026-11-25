"""Verify Phase 7 staging and pilot evidence without provisioning resources."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


STAGING_EVIDENCE = (
    "staging_deployment_revision",
    "staging_database_migration_revision",
    "staging_health_passed",
    "synthetic_callback_passed",
    "synthetic_reconciliation_passed",
    "tenant_isolation_passed",
    "restore_report",
    "rollback_report",
    "monitoring_alert_report",
)

PILOT_EVIDENCE = (
    "customer_consent",
    "approved_data_handling",
    "approved_integration",
    "approved_expected_ledger",
    "finance_signoff",
    "synthetic_or_anonymized_data",
    "customer_walkthrough",
    "incident_register",
)


def verify(evidence: dict[str, object]) -> dict[str, object]:
    missing_staging = [
        key for key in STAGING_EVIDENCE
        if not isinstance(evidence.get(key), str) or not str(evidence[key]).strip()
    ]
    missing_pilot = [
        key for key in PILOT_EVIDENCE
        if evidence.get(key) is not True
    ]
    return {
        "staging_complete": not missing_staging,
        "pilot_complete": not missing_pilot,
        "complete": not missing_staging and not missing_pilot,
        "missing_staging": missing_staging,
        "missing_pilot": missing_pilot,
        "required_staging": list(STAGING_EVIDENCE),
        "required_pilot": list(PILOT_EVIDENCE),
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
