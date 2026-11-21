import os
import subprocess
import sys
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "verify_daraja_env.py"


def test_daraja_environment_check_is_networkless_and_redacts_values(tmp_path):
    env_file = tmp_path / ".env"
    secret_values = (
        "DARAJA_CONSUMER_KEY=consumer-key-never-print\n"
        "DARAJA_CONSUMER_SECRET=consumer-secret-never-print\n"
        "DARAJA_PASSKEY=passkey-never-print\n"
    )
    env_file.write_text(
        "DARAJA_BASE_URL=https://sandbox.safaricom.co.ke\n"
        + secret_values
        + "MPESA_CREDENTIALS_ENCRYPTION_KEY=" + "12" * 32 + "\n"
        + "MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION=1\n",
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--env-file", str(env_file)],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": ""},
    )

    assert result.returncode == 0
    assert "Daraja endpoint: sandbox" in result.stdout
    assert "Credential encryption key: valid" in result.stdout
    assert "Provider requests: disabled" in result.stdout
    for secret in (
        "consumer-key-never-print",
        "consumer-secret-never-print",
        "passkey-never-print",
    ):
        assert secret not in result.stdout + result.stderr
