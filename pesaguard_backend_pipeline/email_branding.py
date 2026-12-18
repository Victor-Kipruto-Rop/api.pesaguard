
"""Central branded HTML email renderer for PesaGuard.

Provides a consistent, accessible, light-only email layout for customer
notifications and internal operational communications.

All dynamic text and attribute values must be escaped before insertion.
Email content passed to the renderer must be purpose-built HTML.
"""

from __future__ import annotations

from datetime import UTC, datetime
import html
import re
from urllib.parse import urlsplit

from pesaguard_backend_pipeline.communications.email_design_tokens import (
    EMAIL_DESIGN_TOKENS,
)
from pesaguard_backend_pipeline.communications.urls import (
    app_url,
    is_trusted_email_url,
    is_url_for,
    public_url,
)


_BODY_CONTENT = re.compile(
    r"<body\b[^>]*>(.*?)</body\s*>",
    re.IGNORECASE | re.DOTALL,
)

_STATUS_FOOTER_CAPABILITY = re.compile(
    r"(?:manage|unsubscribe)=[A-Za-z0-9._~-]{1,512}\Z"
)

_INTERNAL_EYEBROW_TERMS = (
    "operations",
    "incident",
    "diagnostic",
    "risk",
    "delivery",
)

_SECURITY_EYEBROW_TERMS = (
    "security",
    "verification",
    "password",
    "account",
)


def escape_email_value(value: object) -> str:
    """Escape a value for safe insertion into HTML text or attributes."""
    return html.escape(
        str(value if value is not None else ""),
        quote=True,
    )


def render_email_action(label: str, url: str, *, accessible_label: str = "") -> str:
    """Render a centered CTA. Callers validate the destination before rendering."""
    t = EMAIL_DESIGN_TOKENS
    title = escape_email_value(label)
    href = escape_email_value(url)
    aria = f' aria-label="{escape_email_value(accessible_label)}"' if accessible_label else ""
    # The central cell and bgcolor also work without modern CSS support.
    return (
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" '
        'data-pesaguard-email-cta="1" style="width:100%;"><tr>'
        '<td align="center" style="padding:18px 0;text-align:center;">'
        '<table role="presentation" align="center" cellspacing="0" cellpadding="0" border="0" '
        'style="margin:0 auto;border-collapse:separate;"><tr>'
        f'<td align="center" bgcolor="{t["primary"]}" '
        f'style="background-color:{t["primary"]};background-image:{t["button_gradient"]};'
        f'border:1px solid {t["button_border"]};border-radius:{t["button_radius"]};'
        'mso-padding-alt:12px 24px;text-align:center;">'
        f'<a href="{href}"{aria} style="display:inline-block;text-align:center;'
        f'padding:{t["button_padding_y"]} {t["button_padding_x"]};'
        f'color:{t["button_ink"]};font-size:14px;line-height:20px;'
        f'font-weight:700;text-decoration:none;">{title}</a>'
        '</td></tr></table></td></tr></table>'
    )


def _is_internal_communication(eyebrow: str) -> bool:
    """Determine whether the email is intended for internal operations."""
    normalized = eyebrow.casefold()
    return any(term in normalized for term in _INTERNAL_EYEBROW_TERMS)


def _is_security_communication(eyebrow: str) -> bool:
    """Determine whether security-specific footer guidance is required."""
    normalized = eyebrow.casefold()
    return any(term in normalized for term in _SECURITY_EYEBROW_TERMS)


def _is_safe_footer_url(url: str) -> bool:
    """Validate an approved PesaGuard destination for the active environment."""
    if not isinstance(url, str) or not url:
        return False

    try:
        parsed_url = urlsplit(url)
    except (TypeError, ValueError):
        return False

    if not is_trusted_email_url(url):
        return False

    # Footer links must not contain arbitrary fragments. The status page
    # has a narrowly scoped capability for supported subscription actions.
    if parsed_url.fragment:
        valid_status_capability = (
            is_url_for("status", url)
            and parsed_url.path in ("", "/")
            and _STATUS_FOOTER_CAPABILITY.fullmatch(
                parsed_url.fragment
            ) is not None
        )

        if not valid_status_capability:
            return False

    return True


def _default_footer_links() -> tuple[tuple[str, str], ...]:
    return (
        ("Support center", public_url("/support")),
        ("Website", public_url("/")),
    )


def _render_footer_links(
    footer_links: tuple[tuple[str, str], ...],
) -> str:
    """Render validated, deduplicated footer links."""
    safe_links: list[str] = []

    for label, url in dict.fromkeys(footer_links):
        if not _is_safe_footer_url(url):
            continue

        safe_links.append(
            (
                f'<a href="{escape_email_value(url)}" '
                'style="color:#0B5D3B;text-decoration:underline;">'
                f"{escape_email_value(label)}</a>"
            )
        )

    return " &nbsp;|&nbsp; ".join(safe_links)


def _footer_content(
    eyebrow: str,
) -> tuple[str, str]:
    """Return footer guidance appropriate to the email category."""
    if _is_internal_communication(eyebrow):
        return (
            (
                "Internal PesaGuard notification. "
                "Review through authorized Operations access."
            ),
            "",
        )

    if _is_security_communication(eyebrow):
        support = (
            '<p style="margin:6px 0 0;font-size:11px;line-height:1.5;">'
            '<a href="mailto:support@pesaguard.co.ke" '
            'style="color:#0B5D3B;text-decoration:underline;">'
            "Contact support</a></p>"
        )

        return (
            (
                "PesaGuard will never ask for your password "
                "or verification code by email."
            ),
            support,
        )

    support = (
        '<p style="margin:6px 0 0;font-size:11px;line-height:1.5;">'
        'Need help? '
        '<a href="mailto:support@pesaguard.co.ke" '
        'style="color:#0B5D3B;text-decoration:underline;">'
        "support@pesaguard.co.ke</a></p>"
    )

    return (
        "This is an automated PesaGuard notification.",
        support,
    )


def ensure_branded_email_html(
    markup: str,
    *,
    title: str,
    preheader: str,
) -> str:
    """Ensure markup is wrapped in the standard PesaGuard email frame."""
    if not isinstance(markup, str):
        raise TypeError("Email markup must be a string.")

    if 'data-pesaguard-email-shell="1"' in markup:
        return markup

    body = _BODY_CONTENT.search(markup)
    content = body.group(1) if body else markup

    return render_branded_email(
        title=title,
        preheader=preheader,
        content=content,
    )


def render_branded_email(
    title: str,
    preheader: str,
    content: str,
    locale: str = "en",
    eyebrow: str = "PesaGuard update",
    footer_links: tuple[tuple[str, str], ...] = (),
) -> str:
    """Render a compact, email-safe PesaGuard branded email.

    Args:
        title: Main email heading.
        preheader: Short preview text displayed by email clients.
        content: Purpose-built HTML email content.
        locale: Supported language identifier (en or sw).
        eyebrow: Short email category label.
        footer_links: Optional approved footer destinations.

    Returns:
        Complete HTML email document.
    """
    if not isinstance(content, str):
        raise TypeError("Email content must be a string.")

    title_html = escape_email_value(title)
    preheader_html = escape_email_value(preheader)
    eyebrow_html = escape_email_value(eyebrow)

    language = "sw" if locale == "sw" else "en"
    year = datetime.now(UTC).year

    effective_footer_links = footer_links or _default_footer_links()

    links_html = _render_footer_links(
        effective_footer_links
    )

    footer_copy, support = _footer_content(eyebrow)

    # Central design tokens.
    tokens = EMAIL_DESIGN_TOKENS

    forest = tokens["forest"]
    ink = tokens["ink"]
    muted = tokens["text_muted"]
    faint = tokens["text_faint"]
    border = tokens["border"]
    paper = tokens["paper"]
    background = tokens["auth_background"]
    canvas_gradient = tokens["canvas_gradient"]
    glass_gradient = tokens["glass_gradient"]
    glass_shadow = tokens["glass_shadow"]
    font_stack = tokens["font_stack"]
    content_width = tokens["content_width"]
    heading_size = tokens["heading_size"]
    body_size = tokens["body_size"]

    footer_links_html = (
        (
            '<p style="margin:7px 0 0;font-size:11px;'
            f'line-height:1.55;">{links_html}</p>'
        )
        if links_html
        else ""
    )

    brand_icon_url = app_url("/pesaguard-brand-mark-email.png")

    return f"""<!doctype html>
<html lang="{language}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>{title_html}</title>
<style>
    body {{
        margin: 0;
        padding: 0;
        background-color: {background};
        color: {ink};
        font-family: {font_stack};
        -webkit-text-size-adjust: 100%;
        -ms-text-size-adjust: 100%;
    }}

    table {{
        border-collapse: collapse;
        border-spacing: 0;
    }}

    img {{
        border: 0;
        outline: none;
        text-decoration: none;
    }}

    a {{
        color: {forest};
    }}

    @media only screen and (max-width: 620px) {{
        .pg-outer-padding {{
            padding: 10px 6px !important;
        }}

        .pg-header {{
            padding: 12px 16px !important;
        }}

        .pg-content {{
            padding: 20px 16px 22px !important;
        }}

        .pg-footer {{
            padding: 12px 16px 15px !important;
        }}

        .pg-brand-name {{
            font-size: 15px !important;
        }}

        .pg-eyebrow {{
            font-size: 10px !important;
        }}
    }}
</style>
</head>

<body
    style="margin:0;padding:0;background-color:{background};background-image:{canvas_gradient};color:{ink};
    font-family:{font_stack};-webkit-text-size-adjust:100%;"
>
<div
    style="display:none;max-height:0;overflow:hidden;opacity:0;
    color:transparent;mso-hide:all;"
>
    {preheader_html}
</div>

<table
    role="presentation"
    width="100%"
    cellspacing="0"
    cellpadding="0"
    border="0"
    bgcolor="{background}"
    style="width:100%;background-color:{background};background-image:{canvas_gradient};"
>
<tr>
<td
    align="center"
    class="pg-outer-padding"
    style="padding:26px 12px;"
>

<table
    data-pesaguard-email-shell="1"
    role="presentation"
    width="{content_width}"
    cellspacing="0"
    cellpadding="0"
    border="0"
    bgcolor="{paper}"
    style="width:100%;max-width:{content_width}px;border-collapse:separate;
    border:1px solid {border};border-radius:24px;background-color:{paper};
    background-image:{glass_gradient};box-shadow:{glass_shadow};"
>

<tr>
<td
    class="pg-header"
    style="padding:17px 24px;background-image:{glass_gradient};
    border-radius:24px 24px 0 0;border-bottom:1px solid {border};"
>
<table
    role="presentation"
    width="100%"
    cellspacing="0"
    cellpadding="0"
    border="0"
>
<tr>
<td
    valign="middle"
    class="pg-brand-name"
    style="color:{forest};font-size:17px;font-weight:700;
    white-space:nowrap;"
>
<img
    src="{brand_icon_url}"
    width="24"
    height="24"
    alt=""
    style="display:inline-block;width:24px;height:24px;
    vertical-align:middle;margin-right:7px;"
>
PesaGuard
</td>

<td
    align="right"
    valign="middle"
    class="pg-eyebrow"
    style="padding-left:10px;color:{muted};font-size:11px;
    line-height:1.5;"
>
{eyebrow_html}
<br>
<span style="font-size:9px;color:{faint};">
M-Pesa Reconciliation and Data Intelligence Infrastructure
</span>
</td>
</tr>
</table>
</td>
</tr>

<tr>
<td
    class="pg-content"
    style="padding:26px 24px 28px;overflow-wrap:anywhere;font-size:{body_size};
    line-height:1.6;color:{ink};"
>
<h1
    style="margin:0 0 15px;color:{forest};
    font-size:{heading_size};line-height:1.3;font-weight:700;"
>
{title_html}
</h1>

{content}

</td>
</tr>

<tr>
<td
    class="pg-footer"
    style="padding:16px 24px 18px;background-image:{glass_gradient};
    border-radius:0 0 24px 24px;
    border-top:1px solid {border};color:{muted};"
>

<p
    style="margin:0;font-size:11px;line-height:1.55;"
>
{escape_email_value(footer_copy)}
</p>

{support}

{footer_links_html}

<p
    style="margin:7px 0 0;color:{faint};
    font-size:10px;line-height:1.5;"
>
© {year} PesaGuard. All rights reserved.
</p>

</td>
</tr>

</table>

</td>
</tr>
</table>

</body>
</html>"""
