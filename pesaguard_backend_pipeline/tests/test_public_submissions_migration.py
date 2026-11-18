"""Validate that the public-submissions migration closes the current Alembic graph."""

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def _script_directory() -> ScriptDirectory:
    config = Config(str(REPOSITORY_ROOT / "alembic.ini"))
    config.set_main_option(
        "script_location",
        str(REPOSITORY_ROOT / "pesaguard_backend_pipeline" / "alembic"),
    )
    return ScriptDirectory.from_config(config)


def test_public_submissions_migration_is_the_single_alembic_head():
    script = _script_directory()
    assert script.get_heads() == ["20261119_public_submissions"]


def test_public_submissions_migration_merges_both_existing_heads():
    revision = _script_directory().get_revision("20261119_public_submissions")
    assert set(revision.down_revision) == {
        "20261113_textbee_two_way_sms",
        "20261106_status_resend_events",
    }
