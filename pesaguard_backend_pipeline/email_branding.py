from __future__ import annotations

import html
import re
from urllib.parse import urlsplit


EMAIL_BRAND_ICON_URL = "https://app.pesaguard.co.ke/pesaguard-brand-mark-email.png"
_BODY_CONTENT = re.compile(r"<body\b[^>]*>(.*?)</body\s*>", re.IGNORECASE | re.DOTALL)


def ensure_branded_email_html(markup: str, *, title: str, preheader: str) -> str:
    if 'data-pesaguard-email-shell="1"' in markup:
        return markup
    body = _BODY_CONTENT.search(markup)
    content = body.group(1) if body else markup
    return render_branded_email(title, preheader, content)


def escape_email_value(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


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
    safe_footer_links = []
    for label, url in footer_links:
        try:
            parsed_url = urlsplit(url)
        except ValueError:
            continue
        if (
            parsed_url.scheme != "https"
            or parsed_url.hostname not in {"pesaguard.co.ke", "www.pesaguard.co.ke", "app.pesaguard.co.ke"}
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.port not in (None, 443)
            or parsed_url.fragment
        ):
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
<body style="margin:0;padding:0;background-color:#f2f5f3;color:#173a2a;font-family:Arial,Helvetica,sans-serif;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;">
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;mso-hide:all;font-size:1px;line-height:1px;">{preheader_html}</div>
    <table data-pesaguard-email-shell="1" role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:collapse;background-color:#f2f5f3;">
        <tr>
            <td align="center" style="padding:32px 12px;">
                <table role="presentation" width="600" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:600px;border-collapse:collapse;">
                    <tr>
                        <td style="padding:24px 28px;background-color:#ffffff;border:1px solid #e1e9e4;border-bottom:0;border-radius:14px 14px 0 0;">
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:collapse;">
                                <tr>
                                    <td align="left" valign="middle">
                                        <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
                                            <tr>
                                                <td width="40" height="40" align="center" valign="middle" style="width:40px;height:40px;">
                                                    <img src="{EMAIL_BRAND_ICON_URL}" width="36" height="36" alt="PesaGuard secure payments icon" style="display:block;width:36px;height:36px;border:0;outline:none;text-decoration:none;">
                                                </td>
                                                <td style="padding-left:11px;color:#12372b;font-size:18px;font-weight:700;letter-spacing:.1px;">PesaGuard</td>
                                            </tr>
                                        </table>
                                    </td>
                                    <td align="right" valign="middle" style="padding-left:12px;color:#145c3d;font-size:12px;line-height:1.4;font-weight:600;">{escape_email_value(eyebrow)}</td>
                                </tr>
                            </table>
                        </td>
                    </tr>
                    <tr>
                        <td style="padding:34px 28px 30px;background-color:#ffffff;border-left:1px solid #e1e9e4;border-right:1px solid #e1e9e4;">
                            <h1 style="margin:0;color:#12372b;font-size:26px;line-height:1.25;font-weight:700;letter-spacing:-.4px;">{title_html}</h1>
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:collapse;">
                                <tr><td style="padding-top:22px;color:#40584b;font-size:15px;line-height:1.7;">{content}</td></tr>
                            </table>
                        </td>
                    </tr>
                    <tr>
                        <td style="padding:20px 28px 22px;background-color:#f9fbf9;border:1px solid #e1e9e4;border-top:0;border-radius:0 0 14px 14px;">
                            <p style="margin:0;color:#40584b;font-size:12px;line-height:1.6;">{support_label} <a href="mailto:support@pesaguard.co.ke" style="color:#145c3d;text-decoration:underline;font-weight:700;">support@pesaguard.co.ke</a>.</p>
                            {footer_links_html}
                            <p style="margin:7px 0 0;color:#40584b;font-size:11px;line-height:1.5;">PesaGuard will never ask you to share your password or verification code by email. Ignore messages you did not request.</p>
                            <p style="margin:7px 0 0;color:#52635a;font-size:11px;line-height:1.5;">{copyright}</p>
                        </td>
                    </tr>
                </table>
            </td>
        </tr>
    </table>
</body>
</html>"""
