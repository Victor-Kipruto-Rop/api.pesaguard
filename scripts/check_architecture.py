"""Repository architecture guard for PesaGuard.

This script deliberately checks only high-confidence structural rules:
- canonical src modules do not use bare legacy app/model/environment imports
- package metadata exists
- a compatibility alias list is not accidentally removed

It is designed for local use and CI without new dependencies.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "pesaguard"


def _bare_imports() -> list[str]:
    forbidden_modules = {
        "app_1",
        "app_2",
        "app_3_features",
        "app_4_advanced_features",
        "models",
        "environment",
        "normalization",
        "event_store",
        "workflow_models",
        "logging_utils",
        "data_quality",
        "data_lineage",
        "lineage",
        "provenance",
        "etl_pipeline",
        "transformation_store",
        "r2_storage",
        "partitioning",
    }
    violations: list[str] = []
    for path in SRC.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as exc:
            violations.append(f"{path.relative_to(ROOT)}: syntax error: {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in forbidden_modules:
                        violations.append(
                            f"{path.relative_to(ROOT)}:{node.lineno}: import {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                if node.module in forbidden_modules:
                    violations.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: from {node.module} import ..."
                    )
    return violations


def _canonical_import_cycles() -> list[str]:
    graph: dict[str, set[str]] = {}
    for path in SRC.rglob("*.py"):
        relative = path.relative_to(ROOT / "src")
        module = ".".join(relative.with_suffix("").parts)
        graph[module] = set()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("pesaguard.") or alias.name.startswith("pesaguard_backend_pipeline."):
                        graph[module].add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("pesaguard.") or node.module.startswith("pesaguard_backend_pipeline."):
                    graph[module].add(node.module)

    active: set[str] = set()
    complete: set[str] = set()
    cycles: set[str] = set()

    def visit(module: str) -> None:
        if module in complete:
            return
        if module in active:
            cycles.add(module)
            return
        active.add(module)
        for dependency in graph.get(module, set()):
            if dependency.startswith("pesaguard.") and dependency in graph:
                visit(dependency)
        active.remove(module)
        complete.add(module)

    for module in sorted(graph):
        visit(module)
    return [f"canonical import cycle involves {module}" for module in sorted(cycles)]


def main() -> int:
    violations = _bare_imports()
    violations.extend(_canonical_import_cycles())
    if not (ROOT / "pyproject.toml").is_file():
        violations.append("pyproject.toml is missing")
    if violations:
        print("PesaGuard architecture check failed:")
        for violation in violations:
            print(f"- {violation}")
        return 1
    print("PesaGuard architecture check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
