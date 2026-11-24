# Status Monitoring Architecture

The public status frontend may consume Core API `/public/status` or a separately deployed status backend. Static data is an unverified fallback only.

Current evidence:

- Status frontend tests: 161 passed.
- Live status monitoring deployment: NOT VERIFIED.
- Database/worker/alert delivery: NOT VERIFIED from this workspace.
