import os

DEFAULT_USE_IN_MEMORY_DB = True
DEFAULT_IN_MEMORY_DB_URL = "sqlite:///:memory:"


def should_use_in_memory_db() -> bool:
    """Return whether tests should default to an in-memory SQLite database."""
    explicit_value = os.getenv("USE_IN_MEMORY_TEST_DB")
    if explicit_value is not None:
        return explicit_value.strip().lower() not in {"0", "false", "no"}

    return DEFAULT_USE_IN_MEMORY_DB


def configure_test_database() -> str:
    """Set DATABASE_URL for tests, optionally using an in-memory SQLite database."""
    db_url = os.getenv("PYTEST_TEST_DB_URL") or os.getenv("TEST_DATABASE_URL")
    if db_url:
        os.environ["DATABASE_URL"] = db_url
        return db_url

    if should_use_in_memory_db():
        os.environ["DATABASE_URL"] = DEFAULT_IN_MEMORY_DB_URL
        return DEFAULT_IN_MEMORY_DB_URL

    return os.environ.get("DATABASE_URL", DEFAULT_IN_MEMORY_DB_URL)


def post_public_registration(client, app, data):
    """Configure public registration and submit its expected legacy tenant value."""
    missing = object()
    previous = app.config.get("PUBLIC_REGISTRATION_TENANT_ID", missing)
    app.config["PUBLIC_REGISTRATION_TENANT_ID"] = data["tenant_id"]
    try:
        return client.post("/auth/register", json=data)
    finally:
        if previous is missing:
            app.config.pop("PUBLIC_REGISTRATION_TENANT_ID", None)
        else:
            app.config["PUBLIC_REGISTRATION_TENANT_ID"] = previous


def post_login_and_verify_email_otp(client, data):
    """Complete the email MFA challenge when a successful login requires it."""
    response = client.post("/auth/login", json=data)
    if response.status_code != 401:
        return response
    challenge = (response.get_json() or {}).get("error", {})
    if not isinstance(challenge, dict) or challenge.get("code") != "LOGIN_EMAIL_MFA_REQUIRED":
        return response
    code = challenge.get("verification_code")
    assert code, "Test login must expose the email OTP"
    return client.post(
        "/auth/login/email-otp/verify",
        json={
            "challenge_id": challenge["loginChallengeId"],
            "code": code,
            "tenant_id": data.get("tenant_id") or challenge["loginChallengeTenantId"],
        },
    )


def patch_distributed_auth_rate_limiter(monkeypatch):
    """Provide a deterministic shared backend for auth tests without Redis."""
    import rate_limiter

    class TestDistributedLimiter:
        def __init__(self):
            self.limiter = rate_limiter.TokenBucketRateLimiter()

        def is_allowed(self, client_id, endpoint, max_per_minute, tokens_required=1):
            self.limiter.set_limits(max_per_minute)
            return self.limiter.is_allowed(client_id, endpoint, tokens_required)

        def record_distinct(self, client_id, endpoint, value, window_seconds):
            return self.limiter.record_distinct(client_id, endpoint, value, window_seconds)

        def reset(self, client_id, endpoint):
            self.limiter.reset(client_id, endpoint)

    limiter = TestDistributedLimiter()
    monkeypatch.setattr(rate_limiter, "ENABLE_REDIS_RATE_LIMITING", True)
    monkeypatch.setattr(rate_limiter, "get_redis_limiter", lambda: limiter)
