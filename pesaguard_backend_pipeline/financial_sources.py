SUPPORTED_FINANCIAL_SOURCES = (
    {
        "id": "mpesa",
        "name": "M-Pesa",
        "category": "Mobile money",
        "description": "Accepts M-Pesa transaction events through configured ingestion routes; selecting this source does not connect a Daraja account.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "safaricom-api",
        "name": "Safaricom API",
        "category": "Mobile money",
        "description": "Normalizes Safaricom transaction events received by PesaGuard; selecting this source does not establish a direct Safaricom API connection.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "airtel-money",
        "name": "Airtel Money",
        "category": "Mobile money",
        "description": "Normalizes Airtel Money records received by PesaGuard; selecting this source does not establish a direct Airtel API connection.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "bank",
        "name": "Bank",
        "category": "Banking",
        "description": "Accepts supported bank transaction records through ingestion or file import; direct bank connectivity is not established by onboarding.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "pos",
        "name": "Point of sale",
        "category": "Payments",
        "description": "Normalizes supported POS records received by PesaGuard; selecting this source does not establish a POS vendor connection.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "csv",
        "name": "CSV import",
        "category": "File import",
        "description": "Imports CSV, JSON, XLSX, or Parquet records. Use this source for ledger exports; onboarding does not provide column mapping or preview.",
        "ingestion_methods": ("file_import",),
    },
    {
        "id": "equity",
        "name": "Equity Bank",
        "category": "Banking",
        "description": "Accepts supported Equity Bank records through ingestion or file import; direct bank connectivity is not established by onboarding.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "kcb",
        "name": "KCB",
        "category": "Banking",
        "description": "Accepts supported KCB records through ingestion or file import; direct bank connectivity is not established by onboarding.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "absa",
        "name": "Absa",
        "category": "Banking",
        "description": "Accepts supported Absa records through ingestion or file import; direct bank connectivity is not established by onboarding.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "visa",
        "name": "Visa",
        "category": "Card networks",
        "description": "Normalizes supported Visa records received by PesaGuard; selecting this source does not establish a card-network connection.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "mastercard",
        "name": "Mastercard",
        "category": "Card networks",
        "description": "Normalizes supported Mastercard records received by PesaGuard; selecting this source does not establish a card-network connection.",
        "ingestion_methods": ("provider_events", "file_import"),
    },
    {
        "id": "accounting-erp",
        "name": "Accounting & ERP",
        "category": "Accounting & ERP",
        "description": "Configuration can be recorded, but direct ERP connectivity and transaction ingestion are not implemented.",
        "ingestion_methods": (),
        "configuration_only": True,
    },
    {
        "id": "sacco",
        "name": "SACCO management system",
        "category": "SACCO management",
        "description": "Configuration can be recorded, but direct SACCO connectivity and transaction ingestion are not implemented.",
        "ingestion_methods": (),
        "configuration_only": True,
    },
    {
        "id": "custom-api",
        "name": "Custom API & webhooks",
        "category": "Custom APIs",
        "description": "Configuration can be recorded, but endpoint verification and custom webhook ingestion are not implemented.",
        "ingestion_methods": (),
        "configuration_only": True,
    },
)

SUPPORTED_FINANCIAL_SOURCE_IDS = tuple(source["id"] for source in SUPPORTED_FINANCIAL_SOURCES)
CONFIGURABLE_FINANCIAL_SOURCE_IDS = frozenset({"mpesa", "payment"})
SUPPORTED_TRANSACTION_PROVIDER_IDS = tuple(
    source["id"] for source in SUPPORTED_FINANCIAL_SOURCES
    if source["id"] != "csv" and not source.get("configuration_only")
) + ("safaricom",)

FINANCIAL_SOURCE_ROLES = {
    "mpesa": "payment_source",
    "safaricom-api": "payment_source",
    "airtel-money": "payment_source",
    "bank": "bank_settlement",
    "equity": "bank_settlement",
    "kcb": "bank_settlement",
    "absa": "bank_settlement",
    "pos": "pos_sales",
    "csv": "ledger",
    "visa": "payment_source",
    "mastercard": "payment_source",
}

RECONCILIATION_METHOD_SOURCE_ROLES = {
    "payment_to_ledger": ("payment_source", "ledger"),
    "bank_to_ledger": ("bank_settlement", "ledger"),
    "pos_to_payment": ("pos_sales", "payment_source"),
    "payment_to_bank": ("payment_source", "bank_settlement"),
}
