# PesaGuard email design system

## Frame and brand

- Email-safe, table-based outer shell with inline styles, a 600 px maximum content width, responsive viewport metadata, and light background.
- The canonical frame comes from `email_branding.render_branded_email()`. It supplies one PesaGuard header, preheader, and footer; email compositions do not build a second shell.
- Design tokens in `communications/email_design_tokens.py` define forest green `#0B2E24`, emerald `#2ECC87`, light background `#F2F7F4`, white, text, borders, typography, width, and spacing. Most categories use the forest palette; risk and billing use restrained red and amber signals.
- Each template has a unique `PG-E##` design code, a runtime composition identifier, and palette metadata. Templates do not claim decorative motifs.
- Semantic accent and pale wash carry the category; body copy uses dark ink, readable muted text, and clear dividers.

## Composition rules

- Security: action/code, expiry, and safety hierarchy; no synthetic credential in previews.
- Financial and reconciliation: amounts, period, result, and exceptions receive the strongest hierarchy.
- Risk and operations: severity, affected scope, safe diagnostics, owner, and controlled next action.
- Evidence/onboarding: lifecycle state, evidence, review progress, and next step. Approval is distinct from activation.
- Reporting/data: completion or failure state, totals or validation summary, and download/retry lifecycle.
- Billing: invoice, receipt, payment action, and subscription state have distinct compositions. Conditional billing previews are not sent as live billing events.
- Support/service: case state or incident impact is prominent; customer and internal Operations footers differ.

## Text and accessibility

- Every registered event has a plain-text counterpart. Preserve meaningful heading order, descriptive links, visible security guidance, sufficient contrast, and mobile line wrapping.
- Preview/test data carries explicit synthetic markers; secure credential-bearing flows do not accept generic preview data.
- Footer content varies by recipient: security guidance, authorized Operations guidance, or customer support details.

## Verification scope

Automated tests verify catalog mappings, HTML/plain-text rendering, escaping, and delivery integration behavior. Browser screenshots and representative email-client rendering have not been verified in this environment. Local tests do not establish actual inbox delivery or production sender/provider configuration.
