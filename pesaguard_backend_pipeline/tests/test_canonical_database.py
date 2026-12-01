from sqlalchemy import text

from pesaguard.infrastructure.database import (
    create_database_engine,
    create_session_factory,
)


def test_canonical_database_engine_and_session_factory():
    engine = create_database_engine("sqlite://")
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        assert session.execute(text("SELECT 1")).scalar_one() == 1
    engine.dispose()
