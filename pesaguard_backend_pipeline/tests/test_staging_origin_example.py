"""The staging sample must keep email and browser origins aligned."""
from pathlib import Path
from urllib.parse import urlsplit


def test_staging_browser_origins_match_onboarding_links():
    example = Path(__file__).resolve().parents[2] / ".env.staging.example"
    settings = {
        key: value
        for line in example.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#") and "=" in line
        for key, value in [line.split("=", 1)]
    }
    cors_origins = set(settings["PESAGUARD_CORS_ALLOWED_ORIGINS"].split(","))
    for key in ("PESAGUARD_APP_URL", "PESAGUARD_ADMIN_APP_URL"):
        origin = settings[key]
        parsed = urlsplit(origin)
        assert parsed.scheme == "https" and parsed.hostname
        assert not (parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password)
        assert origin in cors_origins
    assert "*" not in cors_origins

