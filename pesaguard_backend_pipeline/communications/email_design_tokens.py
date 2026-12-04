
"""Central PesaGuard email design tokens.

The values in this module follow the PesaGuard application design system.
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
    "primary_hover": "#249A3E",
    "forest": "#0B5D3B",
    "secondary_green": "#0B5D3B",
    "brand_mark": "#43A951",

    # ------------------------------------------------------------------
    # Text colors
    # ------------------------------------------------------------------
    "ink": "#1B2A1F",
    "text": "#1B2A1F",
    "text_muted": "#52665D",
    "text_faint": "#718078",

    # ------------------------------------------------------------------
    # Background colors
    # ------------------------------------------------------------------
    "paper": "#FFFFFF",
    "paper_sunken": "#F2F7F4",
    "auth_background": "#F6FAF5",

    # ------------------------------------------------------------------
    # Borders and separators
    # ------------------------------------------------------------------
    "border": "#DCE8DD",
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
    "heading_size": "23px",
    "subheading_size": "17px",
    "body_size": "14px",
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
    "button_padding_x": "18px",
    "button_radius": "6px",
}
