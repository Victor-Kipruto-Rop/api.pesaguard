# Public feature concepts

Deploy Core and Alembic migration `20261288_feature_interest` before releasing
the public website forms. Verify all three concept submissions against isolated
staging; include a no-email response, explicit opt-in, and retry of the same
request ID. The endpoint is write-only and does not deliver email, accept files
or grant feature access. Do not use real statements or transaction details.

Authorized operators can group `feature_interest_entries` by `feature` and
`answers` (cast `answers` to JSONB on PostgreSQL when grouping). These counts
are submitted responses, not unique visitors, commitments or active customers.
Keep optional addresses separate from aggregates and use them only for
follow-up about the requested feature. Remove opted-out addresses and purge
research data once no longer needed under the privacy retention policy.
