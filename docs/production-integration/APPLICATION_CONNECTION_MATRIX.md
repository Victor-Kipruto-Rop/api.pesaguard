# Application Connection Matrix

| Frontend | Feature | Backend | Auth | Local evidence |
|---|---|---|---|---|
| Public | Contact/support/sales | `/contact`, `/sales`, `/contact/*` | Public | Implemented and public unit tests passed |
| Public | Status | Core `/health`, `/public/status` | Public read | Implemented; live deployment not verified |
| App | Authentication/onboarding | `/api/v1/auth/*` | Session/cookie or bearer | Implemented; focused tests have existing source assertions |
| App | Organization/settings | `/api/v1/organizations/*` | Tenant | Implemented locally |
| Status | Public monitoring | `/public/status*` or independent status API | Public read | Implemented; deployment blocked |
| Docs | API reference | Generated OpenAPI | Public | 154-page and OpenAPI checks passed |
