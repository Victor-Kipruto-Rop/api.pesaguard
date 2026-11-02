import importlib.util
from pathlib import Path


def test_communications_worker_runtime_grants_are_limited_to_required_operations():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261022_communications_worker_runtime_grants.py"
    )
    assert migration_path.is_file()
    spec = importlib.util.spec_from_file_location(
        "communications_worker_runtime_grants_migration", migration_path
    )
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration._COMMUNICATION_WORKER_PRIVILEGES == {
        "communication_outbox_entries": ("SELECT", "UPDATE"),
        "communication_notifications": ("SELECT", "UPDATE"),
        "communication_attempts": ("INSERT",),
        "communication_incidents": ("SELECT", "INSERT", "UPDATE"),
    }
