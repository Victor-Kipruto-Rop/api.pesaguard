# PesaGuard Ecosystem Architecture

- `api.pesaguard` owns authentication, onboarding, tenant authorization, business data, webhooks, notifications, and email delivery.
- `app.pesaguard` is the authenticated tenant dashboard.
- `public.pesaguard` owns public marketing, contact, sales, support, and acquisition entry points.
- `status.pesaguard` owns the public status experience and its independent monitoring backend.
- `docs.pesaguard.co.ke` owns product and API documentation.
- `developers.pesaguard.co.ke` is the canonical developer platform URL. No runnable repository is present in this workspace.

The public platform URL registry is `GET /public/platform-config` on the Core API. Frontends must treat it as public metadata, not an authorization boundary.
