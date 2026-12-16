from unittest.mock import Mock

import pytest
import sqlalchemy as sa
from sqlalchemy.pool import NullPool

from pesaguard_backend_pipeline.communications import worker


def test_postgres_worker_uses_one_nonretaining_pool(monkeypatch):
    engine = sa.create_engine("sqlite://", poolclass=NullPool)
    closed = []
    sa.event.listen(engine, "close", lambda *_: closed.append(True))
    create_engine = Mock(return_value=engine)
    monkeypatch.setattr(sa, "create_engine", create_engine)
    monkeypatch.setattr(worker, "required_env", lambda _: "postgresql://fixture@postgres/testing")
    selected, factory = worker._build_worker_database()
    assert selected is engine
    for _ in range(3):
        with factory() as session:
            assert session.execute(sa.text("SELECT 1")).scalar_one() == 1
    assert len(closed) == 3
    create_engine.assert_called_once()
    assert create_engine.call_args.kwargs["poolclass"] is NullPool
    assert create_engine.call_args.kwargs["connect_args"]["application_name"] == "pesaguard-communications"


@pytest.mark.parametrize("fail", [False, True])
def test_worker_main_keeps_one_factory_and_always_disposes(monkeypatch, fail):
    engine = Mock()
    factory = Mock()
    build = Mock(return_value=(engine, factory))
    def run(actual):
        assert actual is factory
        if fail:
            raise RuntimeError("fixture exit")
    monkeypatch.setattr(worker, "_build_worker_database", build)
    monkeypatch.setattr(worker, "run_worker", run)
    if fail:
        with pytest.raises(RuntimeError, match="fixture exit"):
            worker.main()
    else:
        worker.main()
    build.assert_called_once()
    engine.dispose.assert_called_once()
