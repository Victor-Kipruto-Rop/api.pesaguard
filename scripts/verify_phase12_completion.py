"""Verify that Phase 1 and Phase 2 completion evidence is explicit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


REQUIRED_EXTERNAL_EVIDENCE = (
    "canonical_dashboard_owner",
    "dashboard_staging_smoke",
    "finance_csv_approval",
    "r2_staging_round_trip",
    "postgres_schema_review",
    "staging_migration_approval",
    "restore_rollback_evidence",
)


def verify(evidence: dict[str, object]) -> dict[str, object]:
    missing = [
        key
        for key in REQUIRED_EXTERNAL_EVIDENCE
        if not isinstance(evidence.get(key), str) or not str(evidence[key]).strip()
    ]
    return {
        "complete": not missing,
        "missing": missing,
        "required": list(REQUIRED_EXTERNAL_EVIDENCE),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence",
        type=Path,
        help="JSON file containing named evidence references.",
    )
    args = parser.parse_args()

    evidence: dict[str, object] = {}
    if args.evidence:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        if not isinstance(evidence, dict):
            raise ValueError("evidence JSON must contain an object")

    result = verify(evidence)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
