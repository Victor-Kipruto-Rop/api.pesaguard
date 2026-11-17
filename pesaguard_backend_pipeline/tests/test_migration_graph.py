from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory


ROOT = Path(__file__).resolve().parents[2]


def test_alembic_revision_graph_has_one_merge_head():
    config = Config(str(ROOT / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    assert scripts.get_heads() == ["20261117_merge_status_delivery_heads"]


def test_merge_revision_joins_status_and_textbee_heads():
    config = Config(str(ROOT / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)
    merge = scripts.get_revision("20261117_merge_status_delivery_heads")

    assert set(merge.down_revision) == {
        "20261106_status_resend_events",
        "20261113_textbee_two_way_sms",
    }
