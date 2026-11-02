"""Service capabilities shown during financial onboarding."""

SERVICE_CATALOG = (
    {
        "id": "mpesa_transaction_reconciliation",
        "name": "M-Pesa transaction reconciliation",
        "category": "Reconciliation",
        "description": "Compare supported M-Pesa transaction events and authorized financial records.",
        "availability_status": "limited",
        "capabilities": [
            "Reference and amount comparison",
            "Missing, duplicate, and inconsistent transaction signals",
            "Versioned tenant reconciliation rules",
        ],
        "required_source_ids": ["mpesa", "csv"],
        "limitations": "Live Safaricom access requires provider authorization and configured credentials; this selection does not connect an account.",
    },
    {
        "id": "data_quality_checks",
        "name": "Data quality checks",
        "category": "Data quality",
        "description": "Validate supported financial records during ingestion and surface invalid or incomplete rows.",
        "availability_status": "available",
        "capabilities": [
            "Supported schema and required-field checks",
            "Amount, currency, and timestamp validation",
            "Import record error summaries",
        ],
        "required_source_ids": ["csv"],
        "limitations": "",
    },
    {
        "id": "financial_reporting",
        "name": "Financial reporting and analytics",
        "category": "Reporting",
        "description": "Explore authorized transaction and reconciliation summaries in the PesaGuard dashboard.",
        "availability_status": "limited",
        "capabilities": [
            "Dashboard transaction summaries",
            "Reconciliation and discrepancy views",
        ],
        "required_source_ids": [],
        "limitations": "Scheduled delivery and configurable report exports are not enabled by this onboarding selection.",
    },
    {
        "id": "transaction_monitoring",
        "name": "Transaction monitoring",
        "category": "Monitoring",
        "description": "Surface rule-based transaction and processing signals for investigation.",
        "availability_status": "limited",
        "capabilities": [
            "Rule-based transaction anomaly signals",
            "Import and processing job status",
        ],
        "required_source_ids": ["mpesa"],
        "limitations": "Monitoring cadence depends on ingestion; manual file imports are not real-time monitoring.",
    },
    {
        "id": "fraud_anomaly_detection",
        "name": "Fraud and anomaly detection",
        "category": "Risk signals",
        "description": "Identify potentially suspicious transaction patterns that may need further review.",
        "availability_status": "limited",
        "capabilities": [
            "Rule-based risk signals",
            "Duplicate and unusual activity indicators",
        ],
        "required_source_ids": ["mpesa"],
        "limitations": "Signals are not confirmed fraud; no machine-learning model or automatic blocking is enabled.",
    },
    {
        "id": "bank_transaction_reconciliation",
        "name": "Bank transaction reconciliation",
        "category": "Reconciliation",
        "description": "Compare supported bank transaction records with authorized internal records.",
        "availability_status": "limited",
        "capabilities": [
            "Supported bank and statement file ingestion",
            "Reference and amount comparison",
        ],
        "required_source_ids": ["bank", "csv"],
        "limitations": "A bank catalog entry is not a direct bank connection; available ingestion methods depend on the configured provider.",
    },
    {
        "id": "payment_bank_settlement_reconciliation",
        "name": "Payment-to-bank settlement reconciliation",
        "category": "Reconciliation",
        "description": "Express interest in comparing payment records with bank settlement records.",
        "availability_status": "in_development",
        "capabilities": [],
        "required_source_ids": ["mpesa", "bank"],
        "limitations": "A settlement-specific execution workflow is not available yet.",
    },
    {
        "id": "pos_sales_reconciliation",
        "name": "POS and sales reconciliation",
        "category": "Reconciliation",
        "description": "Express interest in comparing point-of-sale records with payment records.",
        "availability_status": "in_development",
        "capabilities": [],
        "required_source_ids": ["pos", "mpesa"],
        "limitations": "A POS-specific reconciliation workflow is not available yet.",
    },
    {
        "id": "custom_financial_controls",
        "name": "Custom rules and financial controls",
        "category": "Controls",
        "description": "Express interest in organization-specific validation, matching, and exception rules.",
        "availability_status": "in_development",
        "capabilities": [],
        "required_source_ids": [],
        "limitations": "A user-defined rule builder is not available yet.",
    },
    {
        "id": "api_webhook_monitoring",
        "name": "API and webhook monitoring",
        "category": "Monitoring",
        "description": "Express interest in detailed monitoring for integration and webhook operations.",
        "availability_status": "in_development",
        "capabilities": [],
        "required_source_ids": [],
        "limitations": "A consolidated API and webhook monitoring service is not available yet.",
    },
)

SERVICE_IDS = frozenset(service["id"] for service in SERVICE_CATALOG)


def missing_required_source_ids(
    selected_service_ids: list[str],
    selected_source_ids: list[str],
) -> list[str]:
    selected_services = set(selected_service_ids)
    selected_sources = set(selected_source_ids)
    required_sources = {
        source_id
        for service in SERVICE_CATALOG
        if service["id"] in selected_services
        and service["availability_status"] in {"available", "limited"}
        for source_id in service["required_source_ids"]
    }
    return sorted(required_sources - selected_sources)
