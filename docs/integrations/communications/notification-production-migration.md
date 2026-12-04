# Notification production migration

Run migrations as an operator-controlled deployment step after database backup:

1. Confirm the migration head and source revision.
2. Upgrade against a production-like copy.
3. Upgrade staging, verify capability tables and notification constraints.
4. Backup production.
5. Deploy migrations before new application workers.
6. Verify provider and webhook environment variables.
7. Verify both workers can claim/decrypt records.

Migration `20261252_communication_manual_resolutions` is additive and records
immutable evidence. Its downgrade refuses to drop the table while evidence exists.
Downgrading reminder capability migrations can leave pending reminders
unrecoverable; use forward recovery and stop reminder producers first.
