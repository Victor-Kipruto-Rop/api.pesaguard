# API Integration Contracts

Canonical public endpoints include:

- `GET /livez`
- `GET /health`
- `GET /readyz`
- `GET /public/platform-config`
- `GET /public/status`

The public platform-config response contains only product and public-domain metadata. Health responses must continue to distinguish liveness from dependency readiness.
