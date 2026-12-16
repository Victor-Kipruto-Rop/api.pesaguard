from pathlib import Path

from export_status_heartbeats import export


def test_export_excludes_provider_credentials(tmp_path: Path):
    target = tmp_path / "status-alerts.env"
    export(target, {
        "BETTERSTACK_API_TOKEN": "must-not-leak",
        "RESEND_SMTP_PASSWORD": "also-must-not-leak",
        "STATUS_EXTERNAL_HEARTBEAT_URL": "https://uptime.betterstack.com/api/v1/heartbeat/worker",
        "STATUS_BACKUP_HEARTBEAT_URL": "https://uptime.betterstack.com/api/v1/heartbeat/backup",
    })
    content = target.read_text()
    assert "must-not-leak" not in content
    assert content.count("_HEARTBEAT_URL=") == 2
    assert target.stat().st_mode & 0o777 == 0o600
