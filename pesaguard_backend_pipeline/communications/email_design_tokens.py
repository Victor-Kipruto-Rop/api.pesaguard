
"""Central PesaGuard email design tokens.

The values in this module follow the Public website Request Access design system.
Email templates use a light-only presentation and must remain readable
across common email clients.

Keep this module as the single source of truth for shared email styling.
"""

from __future__ import annotations


EMAIL_DESIGN_TOKENS: dict[str, str] = {
    # ------------------------------------------------------------------
    # Brand colors
    # ------------------------------------------------------------------
    "primary": "#2CB34A",
    "primary_hover": "#31BF53",
    "forest": "#0B5D3B",
    "secondary_green": "#0B5D3B",
    "brand_mark": "#43A951",

    # ------------------------------------------------------------------
    # Text colors
    # ------------------------------------------------------------------
    "ink": "#15392D",
    "text": "#15392D",
    "text_muted": "#52665D",
    "text_faint": "#52665D",

    # ------------------------------------------------------------------
    # Background colors
    # ------------------------------------------------------------------
    "paper": "#F8FCF7",
    "paper_sunken": "#EDF6E9",
    "auth_background": "#FBFDF8",
    # Solid colors above remain legible when a client strips gradients.
    "canvas_gradient": (
        "radial-gradient(ellipse at 13% 12%, #F5FFDB 0%, transparent 52%),"
        "radial-gradient(ellipse at 88% 82%, #E3FAE8 0%, transparent 58%),"
        "linear-gradient(135deg,#FCFEF9,#F7FBF5)"
    ),
    "glass_gradient": "linear-gradient(135deg,rgba(255,255,255,.68),rgba(235,248,236,.54))",
    "glass_shadow": "0 14px 36px rgba(28,76,44,.10)",
    "button_ink": "#15392D",
    "button_gradient": "linear-gradient(135deg,#46BF5E,#2CB34A)",
    "button_border": "#2AA849",

    # ------------------------------------------------------------------
    # Borders and separators
    # ------------------------------------------------------------------
    "border": "#DCE8E0",
    "border_soft": "#E8F0E9",

    # ------------------------------------------------------------------
    # Semantic status colors
    # ------------------------------------------------------------------
    "signal_green": "#0B5D3B",
    "signal_amber": "#9A5B0A",
    "signal_red": "#9F3E45",
    "signal_blue": "#52665D",

    # ------------------------------------------------------------------
    # Typography
    # ------------------------------------------------------------------
    "font_stack": (
        '"Segoe UI Variable", Aptos, "Segoe UI", '
        "Arial, Helvetica, sans-serif"
    ),
    "content_width": "600",
    "heading_size": "28px",
    "subheading_size": "17px",
    "body_size": "15px",
    "detail_label_size": "12px",
    "small_text_size": "11px",

    # ------------------------------------------------------------------
    # Spacing
    # ------------------------------------------------------------------
    "space_xs": "4px",
    "space_sm": "8px",
    "space_md": "16px",
    "space_lg": "24px",
    "space_xl": "32px",

    # ------------------------------------------------------------------
    # Component dimensions
    # ------------------------------------------------------------------
    "radius_sm": "6px",
    "radius_md": "9px",
    "radius_lg": "12px",

    # ------------------------------------------------------------------
    # Email-specific layout
    # ------------------------------------------------------------------
    "email_padding": "28px",
    "email_mobile_padding": "18px",
    "section_spacing": "20px",
    "button_padding_y": "12px",
    "button_padding_x": "24px",
    "button_radius": "999px",
}
