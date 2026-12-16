"""Compatibility entry point for the scheduled report worker."""

from pesaguard.modules.reporting.scheduled_reports import (
    generate_report_for_tenant,
    get_all_active_tenants,
)

__all__ = ["generate_report_for_tenant", "get_all_active_tenants"]