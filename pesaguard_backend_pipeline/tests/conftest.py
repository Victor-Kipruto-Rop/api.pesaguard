import os
import sys
import tempfile

import pytest

TESTS_DIR = os.path.dirname(__file__)
PACKAGE_DIR = os.path.dirname(TESTS_DIR)
REPOSITORY_ROOT = os.path.dirname(PACKAGE_DIR)

for path in (REPOSITORY_ROOT, PACKAGE_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

if len(os.environ.get("JWT_SECRET_KEY", "").encode("utf-8")) < 32:
    os.environ["JWT_SECRET_KEY"] = "test-secret-key-with-at-least-32-bytes"
test_db_fd, test_db_path = tempfile.mkstemp(
    prefix="pesaguard-test-",
    suffix=".sqlite3",
)
os.close(test_db_fd)
os.environ["PYTEST_TEST_DB_URL"] = f"sqlite:///{test_db_path}"

from test_config import configure_test_database  # noqa: E402


configure_test_database()

from app_4_advanced_features import engine  # noqa: E402
from auth_rbac import _RevocationBase, configure_revocation_store  # noqa: E402
from action_audit import ActionAuditRecord, Base as AuditBase  # noqa: E402, F401
from models import Base  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402


Base.metadata.create_all(engine)
AuditBase.metadata.create_all(engine)
_RevocationBase.metadata.create_all(engine)
configure_revocation_store(
    engine,
    sessionmaker(bind=engine, expire_on_commit=False),
)


@pytest.fixture(autouse=True)
def reset_in_memory_login_rate_limits(monkeypatch, request):
    if request.node.get_closest_marker("integration"):
        yield
        return
    from app_4_advanced_features import _LOGIN_PROTECTION_LIMITERS
    import rate_limiter
    from rate_limiter import TokenBucketRateLimiter, _memory_limiter

    class InMemoryRedisLimiter:
        def __init__(self):
            self.limiter = TokenBucketRateLimiter()

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            self.limiter.set_limits(max_per_minute)
            return self.limiter.is_allowed(client_id, endpoint, tokens_required)

        def record_distinct(self, client_id, endpoint, value, window_seconds):
            return self.limiter.record_distinct(client_id, endpoint, value, window_seconds)

        def release_distinct(self, client_id, endpoint, value):
            self.limiter.release_distinct(client_id, endpoint, value)

        def reserve_distinct(self, client_id, endpoint, value, window_seconds, max_values):
            return self.limiter.reserve_distinct(
                client_id, endpoint, value, window_seconds, max_values
            )

        def reset(self, client_id, endpoint):
            self.limiter.reset(client_id, endpoint)

    test_redis_limiter = InMemoryRedisLimiter()
    monkeypatch.setattr(rate_limiter, "RedisRateLimiter", InMemoryRedisLimiter)
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(rate_limiter, "_redis_limiter", test_redis_limiter)

    original_fail_closed = {
        limiter: limiter.fail_closed
        for limiter in _LOGIN_PROTECTION_LIMITERS.values()
    }
    for limiter in _LOGIN_PROTECTION_LIMITERS.values():
        limiter.fail_closed = False
        with limiter._memory._lock:
            limiter._memory.buckets.clear()
            limiter._memory.distinct_values.clear()
    with _memory_limiter._lock:
        _memory_limiter.buckets.clear()
        _memory_limiter.distinct_values.clear()
    yield
    for limiter, fail_closed in original_fail_closed.items():
        limiter.fail_closed = fail_closed


@pytest.fixture(autouse=True)
def restore_revocation_store():
    import auth_rbac

    previous_engine = auth_rbac._revocation_engine
    previous_session_factory = auth_rbac._RevocationSession
    previous_checked = auth_rbac._revocation_store_checked
    yield
    current_engine = auth_rbac._revocation_engine
    auth_rbac.configure_revocation_store(previous_engine, previous_session_factory)
    auth_rbac._revocation_store_checked = previous_checked
    if current_engine is not None and current_engine is not previous_engine:
        current_engine.dispose()
