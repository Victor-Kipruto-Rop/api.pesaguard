from __future__ import annotations

import html
import re
from urllib.parse import urlsplit


try:
    from .email_cta import EmailCTAConfigurationError, default_email_origin, email_origin
except ImportError:
    from email_cta import EmailCTAConfigurationError, default_email_origin, email_origin


def _brand_surface(surface: str) -> str:
    try:
        return email_origin(surface)
    except EmailCTAConfigurationError:
        return default_email_origin(surface)
_BODY_CONTENT = re.compile(r"<body\b[^>]*>(.*?)</body\s*>", re.IGNORECASE | re.DOTALL)


def ensure_branded_email_html(markup: str, *, title: str, preheader: str) -> str:
    if 'data-pesaguard-email-shell="1"' in markup:
        return markup
    body = _BODY_CONTENT.search(markup)
    content = body.group(1) if body else markup
    return render_branded_email(title, preheader, content)


def escape_email_value(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def render_email_action(label: str, url: str) -> str:
    """Format the caller's approved action URL; leave URL policy to its producer."""
    return (
        '<table role="presentation" cellspacing="0" cellpadding="0" border="0" '
        'style="border-collapse:separate;border-spacing:0;"><tr>'
        '<td align="center" bgcolor="#15392d" style="background-color:#15392d;'
        'border-radius:999px;mso-padding-alt:13px 20px;">'
        f'<a href="{escape_email_value(url)}" style="display:inline-block;padding:13px 20px;'
        'color:#ffffff;background-color:#15392d;border-radius:999px;'
        'font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:20px;'
        f'font-weight:700;text-decoration:none;">{escape_email_value(label)}</a></td></tr></table>'
    )


def render_branded_email(
    title: str,
    preheader: str,
    content: str,
    locale: str = "en",
    eyebrow: str = "PesaGuard update",
    footer_links: tuple[tuple[str, str], ...] = (),
) -> str:
    title_html = escape_email_value(title)
    preheader_html = escape_email_value(preheader)
    language = "sw" if locale == "sw" else "en"
    support_label = "Wasiliana na usaidizi" if locale == "sw" else "Questions? Contact"
    copyright = "&copy; PesaGuard. All rights reserved."
    app_origin = _brand_surface("app")
    public_origin = _brand_surface("public")
    icon_url = app_origin + "/pesaguard-brand-mark-email.png"
    safe_footer_links = []
    for label, url in footer_links:
        try:
            if any(ord(char) <= 32 or ord(char) == 127 for char in url):
                continue
            parsed_url = urlsplit(url)
            origin = f"{parsed_url.scheme}://{parsed_url.netloc}"
            # A receipt may reference the actual approved production policy.
            # Do not rewrite agreed legal text to a staging copy.
            is_approved_policy_origin = (
                parsed_url.scheme == "https"
                and parsed_url.hostname in {"pesaguard.co.ke", "www.pesaguard.co.ke"}
                and parsed_url.port in (None, 443)
            )
            if (
                (origin not in {app_origin, public_origin} and not is_approved_policy_origin)
                or parsed_url.username is not None or parsed_url.password is not None
                or parsed_url.query or parsed_url.fragment or "\\" in url
            ):
                continue
        except (TypeError, ValueError):
            continue
        safe_footer_links.append(
            f'<a href="{escape_email_value(url)}" style="color:#145c3d;text-decoration:underline;">'
            f"{escape_email_value(label)}</a>"
        )
    footer_links_html = (
        '<p style="margin:8px 0 0;color:#52635a;font-size:11px;line-height:1.6;">'
        + " &nbsp;&middot;&nbsp; ".join(safe_footer_links)
        + "</p>"
        if safe_footer_links else ""
    )
    return f"""<!doctype html>
<html lang="{language}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light">
    <meta name="supported-color-schemes" content="light">
    <title>{title_html}</title>
</head>
<body style="margin:0;padding:0;background-color:#f2f8f3;color:#173a2a;font-family:Arial,Helvetica,sans-serif;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;">
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;mso-hide:all;font-size:1px;line-height:1px;">{preheader_html}</div>
    <table data-pesaguard-email-shell="1" role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#f2f8f3" style="width:100%;table-layout:fixed;border-collapse:collapse;background-color:#f2f8f3;">
        <tr>
            <td align="center" style="padding:28px 9px;">
                <!--[if mso]><table role="presentation" width="600" align="center" cellspacing="0" cellpadding="0" border="0"><tr><td><![endif]-->
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#e8f4eb" style="width:100%;max-width:600px;border-collapse:separate;border-spacing:0;background-color:#e8f4eb;border:1px solid #dce8dd;border-radius:22px;">
                    <tr><td style="padding:7px;">
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#ffffff" style="width:100%;border-collapse:separate;border-spacing:0;background-color:#ffffff;border:1px solid #dce8dd;border-radius:16px;">
                    <tr>
                        <td bgcolor="#f6fbf7" style="padding:20px 22px;background-color:#f6fbf7;border-bottom:1px solid #dce8dd;border-radius:15px 15px 0 0;">
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:collapse;">
                                <tr>
                                    <td align="left" valign="middle">
                                        <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
                                            <tr>
                                                <td width="40" height="40" align="center" valign="middle" style="width:40px;height:40px;">
                                                    <img src="{escape_email_value(icon_url)}" width="36" height="36" alt="PesaGuard secure payments icon" style="display:block;width:36px;height:36px;border:0;outline:none;text-decoration:none;">
                                                </td>
                                                <td style="padding-left:11px;color:#12372b;font-size:18px;font-weight:700;letter-spacing:.1px;">PesaGuard</td>
                                            </tr>
                                        </table>
                                    </td>
                                    <td align="right" valign="middle" style="padding-left:9px;">
                                        <span style="display:inline-block;padding:5px 9px;background-color:#e8f4eb;border:1px solid #d1e8d5;border-radius:18px;color:#17643a;font-size:11px;line-height:1.4;font-weight:700;text-align:center;">{escape_email_value(eyebrow)}</span>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>
                    <tr>
                        <td bgcolor="#ffffff" style="padding:30px 22px 28px;background-color:#ffffff;">
                            <h1 style="margin:0;color:#15392d;font-size:27px;line-height:1.25;font-weight:700;letter-spacing:-.5px;word-wrap:break-word;">{title_html}</h1>
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:collapse;">
                                <tr><td style="padding-top:18px;color:#40584b;font-size:15px;line-height:1.7;word-wrap:break-word;overflow-wrap:anywhere;">{content}</td></tr>
                            </table>
                        </td>
                    </tr>
                    <tr>
                        <td bgcolor="#f6fbf7" style="padding:18px 22px 20px;background-color:#f6fbf7;border-top:1px solid #dce8dd;border-radius:0 0 15px 15px;">
                            <p style="margin:0;color:#40584b;font-size:12px;line-height:1.6;">{support_label} <a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;text-decoration:underline;font-weight:700;">support@pesaguard.co.ke</a>.</p>
                            {footer_links_html}
                            <p style="margin:7px 0 0;color:#40584b;font-size:11px;line-height:1.5;">PesaGuard will never ask you to share your password or verification code by email. Ignore messages you did not request.</p>
                            <p style="margin:7px 0 0;color:#52635a;font-size:11px;line-height:1.5;">{copyright}</p>
                        </td>
                    </tr>
                </table>
                    </td></tr>
                </table>
                <!--[if mso]></td></tr></table><![endif]-->
            </td>
        </tr>
    </table>
</body>
</html>"""
