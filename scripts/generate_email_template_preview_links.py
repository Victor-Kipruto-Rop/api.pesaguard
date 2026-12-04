from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pesaguard_backend_pipeline"))

from communications.email_preview import email_template_preview_catalog


def _cell(value: object) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ").strip()


def main() -> None:
    catalog = email_template_preview_catalog()
    templates = catalog["templates"]
    if (
        catalog["total_registered"] != len(templates)
        or catalog["total_rendering_errors"] != 0
        or catalog["total_successfully_rendered"] != len(templates)
    ):
        raise SystemExit(
            "Email preview link register was not generated: "
            f"{catalog['total_rendering_errors']} of {catalog['total_registered']} "
            "registered templates failed validation."
        )

    lines = [
        "# Email template preview links",
        "",
        f"Generated from catalog specification `{catalog['version']}` after validating all "
        f"{catalog['total_registered']} registered templates.",
        "",
        "Open these stable routes in the authenticated PesaGuard platform admin app. "
        "Previews use synthetic data only and never send or queue email.",
        "",
        "| Category | Template | Key | Audience | Preview route |",
        "|---|---|---|---|---|",
    ]
    for template in templates:
        lines.append(
            "| "
            + " | ".join(
                _cell(template[field])
                for field in ("category_label", "title", "key", "audience", "preview_url")
            )
            + " |"
        )
    lines.extend(["", "Regenerate after catalog changes with:", "", "```sh"])
    lines.append("python3 scripts/generate_email_template_preview_links.py")
    lines.extend(["```", ""])

    output = ROOT / "docs/email/EMAIL_TEMPLATE_PREVIEW_LINKS.md"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {len(templates)} validated preview links to {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
