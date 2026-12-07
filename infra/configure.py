"""Select deployment configuration without sourcing .env as executable shell code."""
from __future__ import annotations

import argparse
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent.parent
SERVICE_USER = "pesaguard"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from infra.service_env import (
    create_scoped_environment_files,
    remove_scoped_environment_files,
)


def is_production_compose(arguments: list[str]) -> bool:
    if os.environ.get("PESAGUARD_COMPOSE_NON_PRODUCTION") == "1":
        return False
    production_root = (ROOT.parent / "operations.pesaguard/production/docker-compose.yml").resolve()
    for argument in arguments:
        candidate = Path(argument)
        if candidate.name == "docker-compose.production.yml":
            return True
        if candidate.name == production_root.name and candidate.resolve() == production_root:
            return True
    return False


def trusted_compose_environment() -> dict[str, str]:
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "DOCKER_CONFIG",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
    }
    return {
        key: value
        for key, value in os.environ.items()
        if key.upper() in allowed
    }


def server_name(env_file: Path) -> str:
    values = dotenv_values(env_file, interpolate=False)
    name = os.environ.get("API_SERVER_NAME", values.get("API_SERVER_NAME", ""))
    # Accept one DNS hostname only, not nginx directives, wildcards or URLs.
    if not name or len(name) > 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in name.split(".")
    ):
        raise ValueError("API_SERVER_NAME must be a single valid DNS hostname")
    return name


def nginx_rate_limit_per_minute(env_file: Path) -> int:
    key = "PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE"
    values = dotenv_values(env_file, interpolate=False)
    raw_value = os.environ.get(key, values.get(key, "60"))
    try:
        rate = int(raw_value or "60")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be an integer from 1 to 100000.") from exc
    if not 1 <= rate <= 100000:
        raise ValueError(f"{key} must be an integer from 1 to 100000.")
    return rate


def validate_production_env_file(
    env_file: Path,
    original_path: Path,
    *,
    service_user: str = SERVICE_USER,
) -> None:
    if original_path.is_symlink():
        raise ValueError("Production environment file must not be a symbolic link.")
    file_stat = env_file.stat()
    if stat.S_IMODE(file_stat.st_mode) != 0o600:
        raise ValueError("Production environment file permissions must be 0600.")
    try:
        expected_uid = pwd.getpwnam(service_user).pw_uid
    except KeyError:
        raise ValueError("Dedicated production service account is not configured.") from None
    if expected_uid == 0 or file_stat.st_uid != expected_uid:
        raise ValueError("Production environment file must be owned by the dedicated non-root service account.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--service-user", default=SERVICE_USER)
    commands = parser.add_subparsers(dest="command", required=True)
    compose = commands.add_parser("compose", help="Forward arguments to Docker Compose")
    compose.add_argument("args", nargs=argparse.REMAINDER)
    commands.add_parser("render-nginx", help="Print the rendered host nginx configuration")
    prepare_env = commands.add_parser(
        "prepare-runtime-env",
        help="Create private, service-scoped environment files for production Compose",
    )
    prepare_env.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args(argv)
    original_env_file = args.env_file.expanduser()
    env_file = original_env_file.resolve()
    if not env_file.is_file():
        print("Deployment environment file is missing", file=sys.stderr)
        return 2
    try:
        if args.command == "render-nginx":
            template = ROOT / "infra/nginx/pesaguard-api.conf"
            rendered = template.read_text(encoding="utf-8")
            rendered = rendered.replace("${API_SERVER_NAME}", server_name(env_file))
            rendered = rendered.replace(
                "${PESAGUARD_NGINX_RATE_LIMIT_PER_MINUTE}",
                str(nginx_rate_limit_per_minute(env_file)),
            )
            sys.stdout.write(rendered)
            return 0
        if args.command == "prepare-runtime-env":
            validate_production_env_file(
                env_file,
                original_env_file,
                service_user=args.service_user,
            )
            output_directory = args.output_directory.expanduser()
            if not output_directory.is_absolute():
                raise ValueError("Runtime environment directory must be an absolute path.")
            if output_directory.is_symlink():
                raise ValueError("Runtime environment directory must not be a symbolic link.")
            if output_directory.resolve().is_relative_to(ROOT):
                raise ValueError("Runtime environment directory must be outside the repository.")
            output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(output_directory, 0o700)
            if output_directory.stat().st_uid not in {0, os.geteuid()}:
                raise ValueError("Runtime environment directory owner is not trusted.")
            create_scoped_environment_files(env_file, output_directory)
            print("Private service environment files prepared.")
            return 0
        forwarded = args.args
        if forwarded[:1] == ["--"]:
            forwarded = forwarded[1:]
        if any(arg == "--env-file" or arg.startswith("--env-file=") for arg in forwarded):
            raise ValueError("Select --env-file before the compose subcommand")
        production = is_production_compose(forwarded)
        scoped_files: list[Path] = []
        scoped_directory: Path | None = None
        if production:
            validate_production_env_file(
                env_file,
                original_env_file,
                service_user=args.service_user,
            )
            runtime_root = Path(tempfile.gettempdir()).resolve()
            if runtime_root.is_relative_to(ROOT):
                runtime_root = Path("/tmp")
            scoped_directory = Path(tempfile.mkdtemp(prefix="pesaguard-runtime-", dir=runtime_root))
            try:
                scoped_files = create_scoped_environment_files(
                    env_file,
                    scoped_directory,
                )
            except (OSError, ValueError):
                scoped_directory.rmdir()
                raise
        env = trusted_compose_environment() if production else os.environ.copy()
        env["PESAGUARD_COMPOSE_ENV_FILE"] = str(env_file)
        if scoped_directory is not None:
            env["PESAGUARD_RUNTIME_ENV_DIR"] = str(scoped_directory)
        try:
            return subprocess.run(
                ["docker", "compose", "--env-file", str(env_file), *forwarded],
                cwd=ROOT, env=env, check=False,
            ).returncode
        finally:
            remove_scoped_environment_files(scoped_files)
            if scoped_directory is not None:
                try:
                    scoped_directory.rmdir()
                except OSError:
                    pass
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError:
        print("Configuration command could not be executed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
