# Authentication and CORS

- The tenant app uses the existing authentication/session architecture.
- Production API CORS must be an explicit HTTPS origin allowlist.
- The default Core API origin allowlist includes the public apex, tenant app, docs, and status domains.
- Credentials are never combined with wildcard origins.
- Authentication cookies must remain HttpOnly, Secure, SameSite=Lax, and scoped only as supported by the existing auth design.
- Frontend route protection is not authorization; tenant and resource checks remain in the API.
