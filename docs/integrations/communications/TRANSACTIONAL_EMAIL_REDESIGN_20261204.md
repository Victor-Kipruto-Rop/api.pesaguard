# Transactional Email Redesign - 2026-12-04

## Verdict

**PARTIAL**

The complete 92-template catalog has centralized PesaGuard application-derived design tokens, one canonical branded HTML shell, plain-text rendering, safe URL handling, and catalog-wide validation. Live email-client and provider delivery verification remain external.

## Application design audit

Verified from `app.pesaguard`:

- Primary green: `#2CB34A`
- Forest: `#15392D`
- Secondary green: `#17643A`
- Ink: `#173A2A`
- Muted text: `#52665D`
- White: `#FFFFFF`
- Light background: `#F6FAF5`
- Auth background: `#FBFDF8`
- Border: `#DCE8DD`
- Brand mark: `#43A951`
- Typography: Segoe UI Variable, Aptos, Segoe UI
- Surface radius: 12px
- Status colors: application green, amber, red, and blue signals

The existing PesaGuard brand mark and PNG email image asset are preserved. SVG remains unsuitable for some email clients.

## Catalog coverage

- Registered templates: 92
- Content specifications: 92
- Resolved design mappings: 92
- Canonical HTML shell: one
- Plain-text renderer: one
- Secure-flow templates remain protected by existing secret-safe delivery paths

## Implementation

Added:

- `pesaguard_backend_pipeline/communications/email_design_tokens.py`

Updated:

- `pesaguard_backend_pipeline/email_branding.py`
- `pesaguard_backend_pipeline/communications/email_catalog_design.py`
- `pesaguard_backend_pipeline/communications/email_catalog.py`
- `pesaguard_backend_pipeline/src/pesaguard/modules/onboarding/assisted_intake.py`
- `pesaguard_backend_pipeline/pesaguard_backend_pipeline/tests/test_email_catalog.py`

The catalog renderer now delegates document framing to `render_branded_email`, so every catalog email uses the same PesaGuard shell.

## Verification

Passed:

- Email catalog and email template suites: 33 passed
- Communication intelligence catalog/delivery tests: 2 passed
- Catalog/communication suites and scoped checks: 37 passed
- C2B durable callback replay/cache suites: 3 passed
- Reconcilation organization scope: 1 passed
- Catalog validation: 92 templates / 92 mappings
- Ruff: passed
- Migration graph: one head

Complete API suite after redesign:

- 1703 passed
- 15 failed
- 24 skipped
- 2 warnings
- 2 subtests passed

The remaining 15 failures are concentrated in onboarding lifecycle fixtures, public-contact notification seeding, device workspace fixtures, and organization/tenant scope assertions. The email catalog-specific failures identified in the redesign rerun were fixed and verified.

## External verification not completed

- Screenshots in Gmail, Outlook, and Apple Mail
- Real Resend/SMPP delivery
- Staging and production email rendering
- Live M-Pesa callbacks
- Production migration and worker/scheduler evidence

## Remaining blocker

Complete provider and deployment verification is blocked by unavailable external credentials and deployment authorization.
