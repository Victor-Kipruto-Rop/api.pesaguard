import pytest

from pesaguard.workers.reporting.reports import _list_tenant_ids


def test_report_worker_fails_closed_when_tenant_scope_is_unavailable():
    with pytest.raises(RuntimeError, match="tenant_scope_unavailable"):
        _list_tenant_ids(object())
