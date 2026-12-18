"""Operator-maintained public partner catalog; intentionally empty by default.

Only add an organization after both PesaGuard and the partner have approved
publication of its name and description. Use a reviewed change to this file;
do not seed it from customer, tenant, inquiry, or integration records.

Each row must explicitly set approved_for_publication to True and contain a
public display name (1–120 chars), category (implementation, technology, or
referral), and plain-text description (1–500 chars). Supply just those fields
and the approval flag; do not commit personal, contract, or contact details.
Remove a row if permission to list it is revoked.
"""

APPROVED_PARTNER_CATALOG: tuple[dict[str, object], ...] = ()
