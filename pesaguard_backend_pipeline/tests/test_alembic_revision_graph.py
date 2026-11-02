"""Keep the Alembic migration graph connected after the DQ schema migration."""

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory


ROOT = Path(__file__).resolve().parents[2]


def test_alembic_has_one_head_and_dq_revision_merges_both_prior_heads():
    config = Config(str(ROOT / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    assert scripts.get_heads() == ["20261102_dq_measurement_semantics"]

    revision = scripts.get_revision("20261102_dq_measurement_semantics")
    assert set(revision.down_revision) == {
        "20261018_tenant_workflows",
        "20261007_api_key_sync_idem",
    }
