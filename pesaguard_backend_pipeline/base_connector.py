"""
Enterprise-grade base interface and connectors for internal ledger/order systems.

Supports multi-tenant Postgres databases, REST API ledgers, and Google Sheets integrations
with automatic retry backoff, SQL identifier sanitization, and normalized schema parsing.
"""

from __future__ import annotations

import json
import logging
import os
import re
from decimal import Decimal, InvalidOperation
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from sqlalchemy import text
from pesaguard.infrastructure.database import create_database_engine

logger = logging.getLogger("pesaguard.connectors")

# Defense-in-depth SQL identifier allowlist validation
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_TENANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class ConnectorError(RuntimeError):
    """Base class for explicit ledger connector failures."""


class ConnectorConfigurationError(ConnectorError):
    """Raised when a tenant connector is missing or misconfigured."""


class ConnectorUnavailableError(ConnectorError):
    """Raised when a configured ledger cannot be queried."""


class ConnectorResponseError(ConnectorError):
    """Raised when a ledger response violates the normalized record contract."""


def _decimal_amount(value: Any) -> Decimal:
    try:
        amount = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ConnectorResponseError("ledger record contains an invalid amount") from exc
    if not amount.is_finite():
        raise ConnectorResponseError("ledger record contains an invalid amount")
    return amount


def _validate_identifier(name: str, kind: str) -> str:
    """Validate database object identifiers to prevent SQL injection during interpolation."""
    if not name or not _SAFE_IDENTIFIER.match(name):
        raise ValueError(
            f"Unsafe {kind} identifier rejected: {name!r}. Must contain only ASCII letters, "
            f"digits, and underscores, and must not start with a digit."
        )
    return name


class BaseConnector(ABC):
    """
    Abstract Base Class for all internal order/ledger connectors.
    
    All connectors must yield records matching the normalized PesaGuard ledger shape:
    {
        "internal_ref": str,        # Order/Invoice ID in the customer's ledger system
        "amount": Decimal | str,    # Expected monetary amount
        "phone_number": str,        # Payer phone number
        "timestamp": str,           # ISO8601 UTC timestamp
        "status": str,              # Status (e.g. "pending", "paid", "failed")
    }
    """

    @abstractmethod
    def fetch_recent_records(self, since_minutes: int = 15) -> Iterable[Dict[str, Any]]:
        """Return internal records created or modified within the last N minutes."""
        raise NotImplementedError

    def fetch_candidate_records(
        self,
        since_minutes: int = 15,
        amount: Optional[Decimal] = None,
        phone_number: Optional[str] = None,
        tolerance: Optional[Decimal] = None,
        limit: int = 500,
        event_timestamp: Optional[datetime] = None,
    ) -> Iterable[Dict[str, Any]]:
        """Return a bounded candidate set; non-SQL connectors use a capped fallback."""
        return list(self.fetch_recent_records(since_minutes=since_minutes))[:max(1, min(limit, 5000))]


# Default field mapping for internal ledger columns
_DEFAULT_MAPPING: Dict[str, str] = {
    "internal_ref": "internal_ref",
    "amount": "amount",
    "phone_number": "phone_number",
    "timestamp": "created_at",
    "status": "status",
}


def _merge_mapping(defaults: Dict[str, str], override: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Merge custom column mappings safely over default field keys."""
    merged = dict(defaults)
    if override:
        merged.update(override)
    return merged


class PostgresConnector(BaseConnector):
    """Connector for pilot customers whose internal orders live in PostgreSQL."""

    def __init__(self, connection_string: str, table_name: str = "orders", mapping: Optional[Dict[str, str]] = None):
        self.connection_string = connection_string
        self.table_name = table_name
        self.mapping = _merge_mapping(_DEFAULT_MAPPING, mapping)
        self._engine = None

    def _get_engine(self):
        """Lazy-initialize a single connection pool per connector instance."""
        if self._engine is None:
            if not self.connection_string:
                raise ValueError("PostgresConnector requires a valid database connection string.")
            self._engine = create_database_engine(
                self.connection_string,
                pool_size=int(os.getenv("CONNECTOR_DB_POOL_SIZE", "5")),
                max_overflow=int(os.getenv("CONNECTOR_DB_MAX_OVERFLOW", "10")),
                connect_timeout=None,
                sqlite_pool_mode="sqlalchemy_default",
            )
        return self._engine

    def fetch_recent_records(self, since_minutes: int = 15) -> List[Dict[str, Any]]:
        """Query recent internal transactions from Postgres safely."""
        return self.fetch_candidate_records(since_minutes=since_minutes, limit=5000)

    def fetch_candidate_records(
        self,
        since_minutes: int = 15,
        amount: Optional[Decimal] = None,
        phone_number: Optional[str] = None,
        tolerance: Optional[Decimal] = None,
        limit: int = 500,
        event_timestamp: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """Push bounded candidate filtering into PostgreSQL before Python scoring."""
        if not self.connection_string:
            raise ConnectorConfigurationError("Postgres ledger connection is not configured")
        try:
            bounded_since = max(1, min(int(since_minutes), 10080))
            bounded_limit = max(1, min(int(limit), 5000))
            safe_table = _validate_identifier(self.table_name, "table")
            safe_columns = {
                key: _validate_identifier(value, f"column mapping for '{key}'")
                for key, value in self.mapping.items()
            }
        except (TypeError, ValueError) as exc:
            logger.error("Postgres connector configuration is invalid error_type=%s", type(exc).__name__)
            raise ConnectorConfigurationError("Postgres ledger configuration is invalid") from exc

        anchor = event_timestamp or datetime.now(timezone.utc)
        if anchor.tzinfo is None or anchor.utcoffset() is None:
            raise ConnectorConfigurationError("Ledger event timestamp must be timezone-aware")
        window = timedelta(minutes=bounded_since)
        conditions = [
            f"{safe_columns['timestamp']} >= :since",
            f"{safe_columns['timestamp']} <= :until",
        ]
        params: Dict[str, Any] = {
            "since": anchor - window,
            "until": anchor + window,
            "limit": bounded_limit,
        }
        if amount is not None and tolerance is not None:
            conditions.append(f"{safe_columns['amount']} BETWEEN :lower_amount AND :upper_amount")
            params["lower_amount"] = max(Decimal("0"), amount - tolerance)
            params["upper_amount"] = amount + tolerance
        if phone_number:
            conditions.append(f"{safe_columns['phone_number']} = :phone_number")
            params["phone_number"] = phone_number
        query = text(
            f"SELECT {safe_columns['internal_ref']}, {safe_columns['amount']}, "
            f"{safe_columns['phone_number']}, {safe_columns['timestamp']}, "
            f"{safe_columns['status']} FROM {safe_table} "
            f"WHERE {' AND '.join(conditions)} "
            f"ORDER BY {safe_columns['timestamp']} DESC LIMIT :limit"
        )
        try:
            engine = self._get_engine()
            with engine.connect() as connection:
                rows = connection.execute(query, params).fetchall()
        except Exception as exc:
            logger.error("Postgres ledger query failed error_type=%s", type(exc).__name__)
            raise ConnectorUnavailableError("Postgres ledger query failed") from exc
        records = []
        for row in rows:
            raw_timestamp = row[3]
            if row[0] is None or raw_timestamp is None:
                raise ConnectorResponseError("ledger record is missing a reference or timestamp")
            records.append({
                "internal_ref": str(row[0]),
                "amount": _decimal_amount(row[1]),
                "phone_number": str(row[2] or ""),
                "timestamp": (
                    raw_timestamp.isoformat()
                    if hasattr(raw_timestamp, "isoformat")
                    else str(raw_timestamp)
                ),
                "status": str(row[4] or "pending"),
            })
        logger.info("Fetched %d internal records from Postgres ledger", len(records))
        return records


class GoogleSheetsConnector(BaseConnector):
    """Production-ready Google Sheets ledger connector using Service Account Auth."""

    def __init__(
        self,
        sheet_id: str,
        worksheet_name: str = "Orders",
        credentials_json: Optional[str] = None,
        mapping: Optional[Dict[str, str]] = None,
    ):
        self.sheet_id = sheet_id
        self.worksheet_name = worksheet_name
        self.credentials_json = credentials_json or os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON", "")
        self.mapping = _merge_mapping(_DEFAULT_MAPPING, mapping)
        self._client = None

    def _get_client(self):
        """Initialize gspread client with Service Account credentials."""
        if self._client is not None:
            return self._client

        if not self.credentials_json:
            raise ValueError("GoogleSheetsConnector requires Service Account JSON credentials.")

        try:
            import gspread
            from google.oauth2.service_account import Credentials

            scopes = ["https://www.googleapis.com/auth/spreadsheets.readonly"]
            if self.credentials_json.startswith("{"):
                cred_dict = json.loads(self.credentials_json)
                creds = Credentials.from_service_account_info(cred_dict, scopes=scopes)
            else:
                creds = Credentials.from_service_account_file(self.credentials_json, scopes=scopes)

            self._client = gspread.authorize(creds)
            return self._client
        except ImportError:
            logger.error("gspread or google-auth package is not installed.")
            raise RuntimeError("Missing required dependencies: 'gspread' and 'google-auth'.")

    def fetch_recent_records(self, since_minutes: int = 15) -> List[Dict[str, Any]]:
        """Fetch and parse records from the designated Google Sheet worksheet."""
        if not self.sheet_id:
            raise ConnectorConfigurationError("Google Sheets ledger is not configured")

        try:
            client = self._get_client()
            sheet = client.open_by_key(self.sheet_id)
            worksheet = sheet.worksheet(self.worksheet_name)
            rows = worksheet.get_all_records()

            records = []
            now_ts = datetime.now(timezone.utc).timestamp()
            cutoff_ts = now_ts - (since_minutes * 60)

            ref_col = self.mapping["internal_ref"]
            amount_col = self.mapping["amount"]
            phone_col = self.mapping["phone_number"]
            time_col = self.mapping["timestamp"]
            status_col = self.mapping["status"]

            for row in rows:
                if not any(value not in (None, "") for value in row.values()):
                    continue
                raw_time = str(row.get(time_col, "")).strip()
                record_dt = None

                # Parse timestamp formats safely
                if raw_time:
                    try:
                        record_dt = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
                        if record_dt.tzinfo is None:
                            record_dt = record_dt.replace(tzinfo=timezone.utc)
                        else:
                            record_dt = record_dt.astimezone(timezone.utc)
                    except ValueError:
                        pass

                if record_dt and record_dt.timestamp() < cutoff_ts:
                    continue

                records.append({
                    "internal_ref": str(row.get(ref_col, "")),
                    "amount": _decimal_amount(row.get(amount_col)),
                    "phone_number": str(row.get(phone_col, "")),
                    "timestamp": record_dt.isoformat() if record_dt else raw_time,
                    "status": str(row.get(status_col, "pending")),
                })

            logger.info("Fetched %d internal records from Google Sheets ledger", len(records))
            return records

        except Exception as exc:
            if isinstance(exc, ConnectorError):
                raise
            logger.error("Google Sheets ledger query failed error_type=%s", type(exc).__name__)
            raise ConnectorUnavailableError("Google Sheets ledger query failed") from exc


class RestConnector(BaseConnector):
    """Robust REST API ledger connector with exponential retries and error handling."""

    def __init__(
        self,
        endpoint: str,
        auth_type: str = "api_key",
        auth_value: str = "",
        mapping: Optional[Dict[str, str]] = None,
        timeout_seconds: int = 10,
    ):
        self.endpoint = endpoint
        self.auth_type = auth_type
        self.auth_value = auth_value
        self.timeout_seconds = timeout_seconds
        self.mapping = _merge_mapping(
            {"internal_ref": "id", "amount": "amount", "phone_number": "phone", "timestamp": "created_at", "status": "status"},
            mapping,
        )
        self._session = self._build_http_session()

    def _build_http_session(self) -> requests.Session:
        """Construct an HTTP session with automated retry logic on transient errors."""
        session = requests.Session()
        retries = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET"],
        )
        adapter = HTTPAdapter(max_retries=retries)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    def fetch_recent_records(self, since_minutes: int = 15) -> List[Dict[str, Any]]:
        """Execute REST query to retrieve recent order payload."""
        if not self.endpoint:
            raise ConnectorConfigurationError("REST ledger endpoint is not configured")

        headers = {"Accept": "application/json"}
        if self.auth_type == "bearer" and self.auth_value:
            headers["Authorization"] = f"Bearer {self.auth_value}"
        elif self.auth_type == "api_key" and self.auth_value:
            headers["X-API-Key"] = self.auth_value

        params = {"since_minutes": since_minutes}

        try:
            response = self._session.get(
                self.endpoint,
                headers=headers,
                params=params,
                timeout=self.timeout_seconds,
            )
            response.raise_for_status()

            payload = response.json()
            items = payload.get("items", payload) if isinstance(payload, dict) else payload

            if not isinstance(items, list):
                raise ConnectorResponseError("REST ledger response must contain a list")

            records = []
            for item in items:
                if not isinstance(item, dict):
                    raise ConnectorResponseError("REST ledger response contains an invalid record")
                records.append({
                    "internal_ref": str(item.get(self.mapping["internal_ref"], "")),
                    "amount": _decimal_amount(item.get(self.mapping["amount"])),
                    "phone_number": str(item.get(self.mapping["phone_number"], "")),
                    "timestamp": str(item.get(self.mapping["timestamp"], "")),
                    "status": str(item.get(self.mapping["status"], "pending")),
                })

            logger.info("Fetched %d internal records via REST connector", len(records))
            return records

        except requests.RequestException as exc:
            logger.error("REST connector HTTP request failed: error_type=%s", type(exc).__name__)
            raise ConnectorUnavailableError("REST ledger request failed") from exc
        except ConnectorError:
            raise
        except Exception as exc:
            logger.error("REST ledger response processing failed error_type=%s", type(exc).__name__)
            raise ConnectorResponseError("REST ledger response is invalid") from exc


class ConnectorRegistry:
    """Multi-tenant connector registry supporting dynamic per-tenant configuration."""

    def __init__(
        self,
        connectors: Optional[Dict[str, BaseConnector]] = None,
        *,
        session_factory: Any = None,
    ):
        self.connectors: Dict[str, BaseConnector] = connectors or {}
        self.session_factory = session_factory

    @classmethod
    def from_env(cls, *, session_factory: Any = None) -> "ConnectorRegistry":
        """Build explicitly tenant-scoped ledger connectors without reusing the PesaGuard DB URL."""
        encoded = os.getenv("PESAGUARD_LEDGER_CONNECTORS_JSON", "").strip()
        if encoded:
            try:
                configuration = json.loads(encoded)
            except json.JSONDecodeError as exc:
                raise ConnectorConfigurationError(
                    "PESAGUARD_LEDGER_CONNECTORS_JSON is invalid"
                ) from exc
            if not isinstance(configuration, dict) or not configuration:
                raise ConnectorConfigurationError(
                    "PESAGUARD_LEDGER_CONNECTORS_JSON must be a non-empty tenant map"
                )
            connectors = {}
            for tenant_id, connector_config in configuration.items():
                if not isinstance(tenant_id, str) or not _SAFE_TENANT_ID.fullmatch(tenant_id):
                    raise ConnectorConfigurationError("Ledger connector tenant ID is invalid")
                if not isinstance(connector_config, dict):
                    raise ConnectorConfigurationError("Ledger connector configuration is invalid")
                connectors[tenant_id] = cls._from_config(connector_config)
            return cls(connectors, session_factory=session_factory)

        connection_string = os.getenv("INTERNAL_LEDGER_DATABASE_URL", "").strip()
        if not connection_string:
            return cls({}, session_factory=session_factory)
        tenant_id = (
            os.getenv("INTERNAL_LEDGER_TENANT_ID")
            or os.getenv("TENANT_ID")
            or "default"
        ).strip()
        if not _SAFE_TENANT_ID.fullmatch(tenant_id):
            raise ConnectorConfigurationError("Ledger connector tenant ID is invalid")
        mapping_value = os.getenv("INTERNAL_LEDGER_POSTGRES_MAPPING", "").strip()
        try:
            mapping = json.loads(mapping_value) if mapping_value else None
        except json.JSONDecodeError as exc:
            raise ConnectorConfigurationError(
                "INTERNAL_LEDGER_POSTGRES_MAPPING is invalid"
            ) from exc
        if mapping is not None and (
            not isinstance(mapping, dict)
            or any(not isinstance(key, str) or not isinstance(value, str) for key, value in mapping.items())
        ):
            raise ConnectorConfigurationError("Internal ledger mapping is invalid")
        return cls({
            tenant_id: PostgresConnector(
                connection_string=connection_string,
                table_name=os.getenv("INTERNAL_LEDGER_RECORDS_TABLE", "orders"),
                mapping=mapping,
            )
        }, session_factory=session_factory)

    @staticmethod
    def _from_config(configuration: Dict[str, Any]) -> BaseConnector:
        connector_type = configuration.get("type")
        if connector_type == "postgres":
            allowed = {"type", "connection_string", "table_name", "mapping"}
            if set(configuration) - allowed:
                raise ConnectorConfigurationError("Postgres ledger configuration has unsupported fields")
            connection_string = configuration.get("connection_string")
            table_name = configuration.get("table_name", "orders")
            mapping = configuration.get("mapping")
            if not isinstance(connection_string, str) or not connection_string.strip():
                raise ConnectorConfigurationError("Postgres ledger connection is not configured")
            if not isinstance(table_name, str):
                raise ConnectorConfigurationError("Postgres ledger table configuration is invalid")
            if mapping is not None and (
                not isinstance(mapping, dict)
                or any(not isinstance(key, str) or not isinstance(value, str) for key, value in mapping.items())
            ):
                raise ConnectorConfigurationError("Postgres ledger mapping is invalid")
            return PostgresConnector(connection_string, table_name, mapping)
        if connector_type == "google_sheets":
            allowed = {"type", "sheet_id", "worksheet_name", "credentials_json"}
            if set(configuration) - allowed:
                raise ConnectorConfigurationError("Google Sheets ledger configuration has unsupported fields")
            return GoogleSheetsConnector(
                sheet_id=str(configuration.get("sheet_id") or ""),
                worksheet_name=str(configuration.get("worksheet_name") or "Orders"),
                credentials_json=str(configuration.get("credentials_json") or ""),
            )
        if connector_type == "rest":
            allowed = {"type", "endpoint", "auth_type", "auth_value", "mapping", "timeout_seconds"}
            if set(configuration) - allowed:
                raise ConnectorConfigurationError("REST ledger configuration has unsupported fields")
            mapping = configuration.get("mapping")
            if mapping is not None and (
                not isinstance(mapping, dict)
                or any(not isinstance(key, str) or not isinstance(value, str) for key, value in mapping.items())
            ):
                raise ConnectorConfigurationError("REST ledger mapping is invalid")
            timeout = configuration.get("timeout_seconds", 10)
            if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 30:
                raise ConnectorConfigurationError("REST ledger timeout is invalid")
            return RestConnector(
                endpoint=str(configuration.get("endpoint") or ""),
                auth_type=str(configuration.get("auth_type") or "api_key"),
                auth_value=str(configuration.get("auth_value") or ""),
                mapping=mapping,
                timeout_seconds=timeout,
            )
        raise ConnectorConfigurationError("Ledger connector type is unsupported")

    def get_connector(self, tenant_id: str) -> Optional[BaseConnector]:
        """Retrieve an explicit connector or the tenant's imported expected ledger."""
        connector = self.connectors.get(tenant_id)
        if connector is not None or self.session_factory is None:
            return connector
        if not isinstance(tenant_id, str) or not _SAFE_TENANT_ID.fullmatch(tenant_id):
            raise ConnectorConfigurationError("Ledger connector tenant ID is invalid")
        from expected_ledger import ExpectedLedgerConnector

        connector = ExpectedLedgerConnector(tenant_id, self.session_factory)
        self.connectors[tenant_id] = connector
        return connector
