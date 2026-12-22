# Developer early-access waitlist

Deploy Core with migration `20261287_developer_waitlist` before the public form.
Use the existing public-site API origin/CORS settings and distributed Redis limits.
Verify a synthetic join in staging, repeat it, and confirm exactly one persisted
row and the same response both times. The endpoint is write-only: no public
list, lookup, login, enrollment, or sending email is provided.

The table `developer_waitlist_entries` contains only normalized email,
consent-text version, and the original join timestamp. Read it only via an
authorized operational database session. Review the oldest entries first
(`ORDER BY joined_at, email`) when allocating access. Remove opted-out addresses
before preparing invitations and remove the list when no longer needed under
the privacy retention policy. Do not import it into general marketing lists.
Invites and any account activation are separate rollout actions.
