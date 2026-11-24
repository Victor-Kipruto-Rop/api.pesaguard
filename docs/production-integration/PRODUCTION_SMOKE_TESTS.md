# Production Smoke Tests

No production service was contacted or claimed verified. Safe local evidence only:

- Public: typecheck passed; 47 unit tests passed.
- Public Next production build: passed.
- Docs: 154 pages and OpenAPI parity passed.
- Status: 161 tests passed.
- API: syntax and existing test tooling were not fully executable because the API virtualenv is incomplete and Python 3.14 dependency resolution is blocked by `psycopg2`.
