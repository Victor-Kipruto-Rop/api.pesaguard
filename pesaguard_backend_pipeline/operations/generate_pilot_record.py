"""Create an in-memory synthetic pilot acceptance record."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone


def main() -> int:
    if os.getenv("PESAGUARD_RUN_SYNTHETIC_PILOT") != "1":
        raise RuntimeError(
            "Set PESAGUARD_RUN_SYNTHETIC_PILOT=1 only for an authorized isolated staging pilot"
        )
    if os.getenv("PESAGUARD_ENVIRONMENT", "").strip().lower() not in {"staging", "test"}:
        raise RuntimeError("Synthetic pilot records require staging or test environment")

    record = {
        "synthetic": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tenant_id": "pilot-synthetic-tenant",
        "customer": "Synthetic Merchant",
        "data_mode": "synthetic_or_anonymized",
        "money_movement": "none",
        "provider": "daraja_sandbox",
        "expected_ledger": "synthetic-csv-v1",
        "onboarding": "pending_external_staging_walkthrough",
        "reconciliation": "pending_external_staging_result",
        "exceptions": "pending_external_staging_review",
        "finance_signoff": False,
        "customer_consent": False,
        "approved_data_handling": False,
    }
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
