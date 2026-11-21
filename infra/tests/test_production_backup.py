import base64
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKUP_SCRIPT = ROOT / "scripts/backup_postgres_production.sh"


def _write_executable(path: Path, source: str) -> None:
    path.write_text(source, encoding="utf-8")
    path.chmod(0o700)


def _backup_environment(tmp_path: Path, *, fail_rclone: str = "") -> tuple[dict[str, str], Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    remote_dir = tmp_path / "remote"
    remote_dir.mkdir()
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir()
    (runtime_dir / "api.env").write_text(
        "POSTGRES_USER=backup-test\nPOSTGRES_DB=backup-test\n",
        encoding="utf-8",
    )
    (runtime_dir / "api.env").chmod(0o600)
    rclone_config = tmp_path / "rclone.conf"
    rclone_config.write_text("[test]\ntype = local\n", encoding="utf-8")
    rclone_config.chmod(0o600)

    _write_executable(
        bin_dir / "docker",
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.stdout.buffer.write(b'synthetic database dump')\n",
    )
    _write_executable(
        bin_dir / "age",
        "#!/usr/bin/env python3\n"
        "import base64, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "target = pathlib.Path(args[args.index('--output') + 1])\n"
        "target.write_bytes(base64.b64encode(sys.stdin.buffer.read()))\n",
    )
    _write_executable(
        bin_dir / "rclone",
        "#!/usr/bin/env python3\n"
        "import os, pathlib, shutil, sys\n"
        "args = sys.argv[1:]\n"
        "operation = next((name for name in ('copyto', 'check') if name in args), '')\n"
        "if os.getenv('TEST_RCLONE_FAIL') == operation:\n"
        "    print('provider credential leaked', file=sys.stderr)\n"
        "    raise SystemExit(9)\n"
        "if not operation:\n"
        "    raise SystemExit(2)\n"
        "index = args.index(operation)\n"
        "operands = [arg for arg in args[index + 1:] if not arg.startswith('-')]\n"
        "source, destination = pathlib.Path(operands[0]), operands[1]\n"
        "remote = pathlib.Path(os.environ['TEST_REMOTE_ROOT']) / pathlib.Path(destination).name\n"
        "if operation == 'copyto':\n"
        "    shutil.copyfile(source, remote)\n"
        "elif source.read_bytes() != remote.read_bytes():\n"
        "    raise SystemExit(4)\n",
    )

    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "PESAGUARD_ROOT": str(ROOT),
        "PESAGUARD_RUNTIME_ENV_DIR": str(runtime_dir),
        "PESAGUARD_BACKUP_DIR": str(tmp_path / "backups"),
        "PESAGUARD_BACKUP_AGE_RECIPIENT": "age1testrecipient",
        "PESAGUARD_BACKUP_REMOTE": "test:backups",
        "PESAGUARD_BACKUP_RCLONE_CONFIG": str(rclone_config),
        "PESAGUARD_PYTHON": sys.executable,
        "TEST_REMOTE_ROOT": str(remote_dir),
    }
    if fail_rclone:
        env["TEST_RCLONE_FAIL"] = fail_rclone
    return env, remote_dir


def test_production_backup_encrypts_and_verifies_remote_artifact(tmp_path):
    env, remote_dir = _backup_environment(tmp_path)
    result = subprocess.run(
        ["bash", str(BACKUP_SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    local_artifacts = list((tmp_path / "backups").glob("pesaguard-*.dump.age"))
    remote_artifacts = list(remote_dir.glob("pesaguard-*.dump.age"))
    assert len(local_artifacts) == len(remote_artifacts) == 1
    assert base64.b64decode(local_artifacts[0].read_bytes()) == b"synthetic database dump"
    assert local_artifacts[0].read_bytes() == remote_artifacts[0].read_bytes()
    assert "synthetic database dump" not in result.stdout + result.stderr


def test_backup_transfer_failure_is_sanitized_and_nonzero(tmp_path):
    env, remote_dir = _backup_environment(tmp_path, fail_rclone="check")
    result = subprocess.run(
        ["bash", str(BACKUP_SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 9
    assert "verification failed" in result.stderr
    assert "provider credential leaked" not in result.stderr
    assert len(list((tmp_path / "backups").glob("pesaguard-*.dump.age"))) == 1
    assert len(list(remote_dir.glob("pesaguard-*.dump.age"))) == 1


def test_backup_requires_encryption_and_offsite_target(tmp_path):
    env, _ = _backup_environment(tmp_path)
    env.pop("PESAGUARD_BACKUP_AGE_RECIPIENT")
    result = subprocess.run(
        ["bash", str(BACKUP_SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert result.returncode != 0
    assert "PESAGUARD_BACKUP_AGE_RECIPIENT is required" in result.stderr
