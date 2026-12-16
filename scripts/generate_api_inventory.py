"""Generate a bounded API restructuring inventory."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "pesaguard_backend_pipeline"
CANONICAL = ROOT / "src" / "pesaguard"
SUPPORTING_ROOTS = (ROOT / "tests", ROOT / "infra", ROOT / "scripts")


def py_files(directory: Path) -> list[Path]:
    if not directory.exists():
        return []
    return sorted(
        path
        for path in directory.rglob("*.py")
        if "__pycache__" not in path.parts
        and ".venv" not in path.parts
    )


def imports(path: Path) -> list[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    values: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            values.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            values.append(
                "." * node.level + node.module
                if node.level
                else node.module
            )
    return sorted(set(values))


def module_name(path: Path) -> str:
    if path.is_relative_to(CANONICAL):
        prefix = "pesaguard"
        relative = path.relative_to(CANONICAL)
    elif path.is_relative_to(LEGACY):
        prefix = "pesaguard_backend_pipeline"
        relative = path.relative_to(LEGACY)
    else:
        relative = path.relative_to(ROOT)
        prefix = relative.parts[0] if len(relative.parts) > 1 else ""
        if prefix:
            relative = Path(*relative.parts[1:])
    parts = list(relative.with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join([prefix, *parts])


def import_candidates(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return set()
    current_module = module_name(path)
    package = (
        current_module
        if path.name == "__init__.py"
        else current_module.rpartition(".")[0]
    )
    candidates: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            candidates.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".")
                parent = parts[: len(parts) - node.level + 1]
                base = ".".join([*parent, *(node.module or "").split(".")])
            else:
                base = node.module or ""
            if base:
                candidates.add(base)
                candidates.update(
                    f"{base}.{alias.name}"
                    for alias in node.names
                    if alias.name != "*"
                )
    return candidates


def row(path: Path) -> dict[str, object]:
    internal = [name for name in imports(path) if name.startswith(("pesaguard.", "pesaguard_backend_pipeline."))]
    return {
        "path": str(path.relative_to(ROOT)),
        "module": module_name(path),
        "imports": internal,
        "static_imports": [],
        "imported_by": [],
        "bare_legacy_imports": sorted(
            name
            for name in imports(path)
            if name.split(".")[0]
            in {
                "app_1", "app_2", "app_3_features", "app_4_advanced_features",
                "models", "environment", "normalization", "event_store",
                "workflow_models", "logging_utils", "data_quality", "data_lineage",
                "lineage", "provenance", "etl_pipeline", "transformation_store",
                "r2_storage", "partitioning",
            }
        ),
    }


def main() -> int:
    canonical_paths = py_files(CANONICAL)
    legacy_paths = py_files(LEGACY)
    supporting_paths = [
        path
        for directory in SUPPORTING_ROOTS
        for path in py_files(directory)
    ] + sorted(ROOT.glob("*.py"))
    canonical = [row(path) for path in canonical_paths]
    legacy = [row(path) for path in legacy_paths]
    supporting = [row(path) for path in supporting_paths]
    all_paths = [*canonical_paths, *legacy_paths, *supporting_paths]
    all_rows = canonical + legacy + supporting
    by_module = {str(item["module"]): item for item in all_rows}
    for path, item in zip(all_paths, all_rows, strict=True):
        targets = sorted(
            candidate
            for candidate in import_candidates(path)
            if candidate in by_module and candidate != item["module"]
        )
        item["static_imports"] = targets
        for target in targets:
            by_module[target]["imported_by"].append(item["path"])
    for item in all_rows:
        item["imported_by"] = sorted(set(item["imported_by"]))
    report = {
        "canonical_python_files": len(canonical),
        "legacy_python_files": len(legacy),
        "supporting_python_files": len(supporting),
        "project_python_files": len(all_rows),
        "static_import_edges": sum(len(item["static_imports"]) for item in all_rows),
        "canonical": canonical,
        "legacy": legacy,
        "supporting": supporting,
        "limitations": [
            "AST inventory does not prove dynamic imports.",
            "Static import targets omit unresolved bare legacy imports.",
            "Supporting test, deployment, and script module names are path-derived.",
            "Deployment and external callers require separate evidence.",
            "No file is classified for deletion until runtime tracing is complete.",
        ],
    }
    output = ROOT / "docs" / "architecture" / "API_SOURCE_INVENTORY.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output.relative_to(ROOT)),
        "canonical_python_files": len(canonical),
        "legacy_python_files": len(legacy),
        "supporting_python_files": len(supporting),
        "project_python_files": len(all_rows),
        "static_import_edges": report["static_import_edges"],
        "canonical_bare_legacy_import_files": sum(
            bool(item["bare_legacy_imports"]) for item in canonical
        ),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
