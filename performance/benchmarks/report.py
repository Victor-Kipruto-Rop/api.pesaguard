"""Write a minimal escaped HTML view for a measured performance JSON report."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def _rows(value: Any, prefix: str = "") -> list[str]:
    rows: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            label = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, (dict, list)):
                rows.extend(_rows(item, label))
            else:
                rendered = "Not measured" if item is None else json.dumps(item, ensure_ascii=True)
                rows.append(
                    f"<tr><th>{html.escape(label)}</th><td>{html.escape(rendered)}</td></tr>"
                )
    elif isinstance(value, list):
        for index, item in enumerate(value):
            rows.extend(_rows(item, f"{prefix}[{index}]"))
    else:
        rows.append(
            f"<tr><th>{html.escape(prefix)}</th><td>{html.escape(json.dumps(value))}</td></tr>"
        )
    return rows


def write_report(result: dict[str, Any], json_path: str, html_path: str | None = None) -> tuple[Path, Path]:
    json_file = Path(json_path)
    html_file = Path(html_path) if html_path else json_file.with_suffix(".html")
    json_file.parent.mkdir(parents=True, exist_ok=True)
    html_file.parent.mkdir(parents=True, exist_ok=True)
    json_file.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    title = str(result.get("scenario", "PesaGuard performance report"))
    rows = "\n".join(_rows(result))
    document = f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{html.escape(title)}</title>
<style>body{{font:16px system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#17211b}}table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ddd;padding:.65rem;text-align:left;overflow-wrap:anywhere}}th{{width:35%}}</style>
<h1>{html.escape(title)}</h1><p>Values are measured only when explicitly reported; null fields were not collected.</p>
<table><tbody>{rows}</tbody></table></html>
"""
    html_file.write_text(document, encoding="utf-8")
    return json_file, html_file
