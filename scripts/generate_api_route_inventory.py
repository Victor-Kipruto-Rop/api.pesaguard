"""Generate route and deployment inventory evidence for API restructuring."""

from __future__ import annotations

import ast
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOTS = [
    ROOT / "src" / "pesaguard",
    ROOT / "pesaguard_backend_pipeline",
]


class ComposeInventoryLoader(yaml.SafeLoader):
    pass


def construct_compose_extension(loader, node) -> object:
    if isinstance(node, SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, ScalarNode):
        return loader.construct_scalar(node)
    raise TypeError(f"Unsupported Compose YAML node: {type(node).__name__}")


for compose_tag in ("!reset", "!override"):
    ComposeInventoryLoader.add_constructor(compose_tag, construct_compose_extension)


def route_decorators(path: Path) -> list[dict[str, object]]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    routes: list[dict[str, object]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            attr = decorator.func
            if not isinstance(attr, ast.Attribute):
                continue
            if attr.attr not in {
                "route", "get", "post", "put", "patch", "delete", "head", "options"
            }:
                continue
            if not decorator.args:
                continue
            route = decorator.args[0]
            if not isinstance(route, ast.Constant) or not isinstance(route.value, str):
                continue
            routes.append({
                "path": route.value,
                "method": "ALL" if attr.attr == "route" else attr.attr.upper(),
                "function": node.name,
                "line": node.lineno,
            })
    return routes


def sanitize_command(value: object) -> list[str]:
    if value is None:
        return []
    parts = value if isinstance(value, list) else [value]
    sanitized = [str(part) for part in parts]
    secret_name = (
        r"[a-z0-9_-]*(?:password|secret|token|api[_-]?key|credential)[a-z0-9_-]*"
    )
    assignment = re.compile(
        rf"(?i)({secret_name}\s*[=:]\s*)[^\s,;]+"
    )
    flag_value = re.compile(
        rf"(?i)(--{secret_name}\s+)\S+"
    )
    sensitive_flag = re.compile(rf"(?i)--{secret_name}(?:=)?")
    for index, part in enumerate(sanitized):
        if index and sensitive_flag.fullmatch(sanitized[index - 1]):
            sanitized[index] = "<redacted>"
        else:
            sanitized[index] = flag_value.sub(
                r"\1<redacted>",
                assignment.sub(r"\1<redacted>", part),
            )
    return sanitized


def compose_service_inventory(path: Path) -> list[dict[str, object]]:
    data = yaml.load(
        path.read_text(encoding="utf-8"),
        Loader=ComposeInventoryLoader,
    ) or {}
    services = data.get("services", {})
    if not isinstance(services, dict):
        return []
    rows = []
    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        build = service.get("build")
        if isinstance(build, dict):
            build_info = {
                key: build[key]
                for key in ("context", "dockerfile", "target")
                if key in build
            }
        elif isinstance(build, str):
            build_info = {"context": build}
        else:
            build_info = None
        environment = service.get("environment", {})
        if isinstance(environment, dict):
            environment_keys = sorted(str(key) for key in environment)
        elif isinstance(environment, list):
            environment_keys = sorted(
                item.split("=", 1)[0]
                for item in environment
                if isinstance(item, str)
            )
        else:
            environment_keys = []
        depends_on = service.get("depends_on", [])
        if isinstance(depends_on, dict):
            dependencies = sorted(str(item) for item in depends_on)
        elif isinstance(depends_on, list):
            dependencies = sorted(str(item) for item in depends_on)
        else:
            dependencies = []
        rows.append({
            "service": str(name),
            "image": service.get("image"),
            "build": build_info,
            "entrypoint": sanitize_command(service.get("entrypoint")),
            "command": sanitize_command(service.get("command")),
            "depends_on": dependencies,
            "environment_keys": environment_keys,
            "volumes": service.get("volumes", []),
            "ports": service.get("ports", []),
            "restart": service.get("restart"),
        })
    return rows


def systemd_service_inventory(path: Path) -> dict[str, object]:
    sections: dict[str, dict[str, list[str]]] = {}
    section = ""
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            sections.setdefault(section, {})
            continue
        key, separator, value = line.partition("=")
        if separator and section:
            sections.setdefault(section, {}).setdefault(key, []).append(value)

    unit = sections.get("Unit", {})
    service = sections.get("Service", {})
    install = sections.get("Install", {})
    environment_names = sorted({
        name
        for value in service.get("Environment", [])
        for name in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=", value)
    })
    command_keys = ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop")
    commands = {
        key: [
            sanitize_command([value])[0]
            for value in service.get(key, [])
        ]
        for key in command_keys
        if service.get(key)
    }
    return {
        "file": str(path.relative_to(ROOT)),
        "description": (unit.get("Description") or [None])[0],
        "unit_dependencies": {
            key: value
            for key, value in unit.items()
            if key in {"After", "Before", "Requires", "Wants", "Conflicts"}
        },
        "service": {
            key: (values if len(values) > 1 else values[0])
            for key, values in service.items()
            if key not in {"Environment", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop"}
        },
        "environment_files": service.get("EnvironmentFile", []),
        "environment_keys": environment_names,
        "commands": commands,
        "install": install,
    }


def main() -> int:
    compose_files = sorted(
        path
        for path in ROOT.rglob("docker-compose*.yml")
        if ".venv" not in path.parts
    )
    systemd_files = sorted(
        path
        for path in ROOT.rglob("*.service")
        if ".venv" not in path.parts
    )
    systemd_services = [systemd_service_inventory(path) for path in systemd_files]
    definitions: dict[str, list[str]] = defaultdict(list)
    for service in systemd_services:
        definition = {key: value for key, value in service.items() if key != "file"}
        definitions[json.dumps(definition, sort_keys=True)].append(str(service["file"]))
    duplicate_systemd_groups = [
        sorted(paths)
        for paths in definitions.values()
        if len(paths) > 1
    ]
    inventory: dict[str, object] = {
        "entrypoints": [
            "pesaguard_backend_pipeline.fastapi_app:app",
            "src/pesaguard.main:app",
            "pesaguard_backend_pipeline.app:app",
            "pesaguard_backend_pipeline.api.dashboard_app:create_app",
        ],
        "compose_files": [str(path.relative_to(ROOT)) for path in compose_files],
        "compose_services": [
            {
                "compose_file": str(path.relative_to(ROOT)),
                **service,
            }
            for path in compose_files
            for service in compose_service_inventory(path)
        ],
        "systemd_services": systemd_services,
        "duplicate_systemd_definitions": duplicate_systemd_groups,
        "route_files": [],
        "limitations": [
            "AST route discovery is incomplete for dynamically registered decorators.",
            "Flask add_url_rule and runtime-generated registrations require caller tracing.",
            "Compose and systemd files do not establish live deployment state.",
            "Live external-caller evidence remains a deployment-only gate.",
        ],
    }
    route_files: list[dict[str, object]] = []
    for root in SOURCE_ROOTS:
        for path in sorted(root.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            routes = route_decorators(path)
            if routes:
                route_files.append({
                    "path": str(path.relative_to(ROOT)),
                    "routes": routes,
                })
    inventory["route_files"] = route_files
    output = ROOT / "docs" / "architecture" / "API_ROUTE_DEPLOYMENT_INVENTORY.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output.relative_to(ROOT)),
        "route_files": len(route_files),
        "compose_files": len(inventory["compose_files"]),
        "compose_services": len(inventory["compose_services"]),
        "systemd_services": len(systemd_services),
        "duplicate_systemd_groups": len(duplicate_systemd_groups),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
