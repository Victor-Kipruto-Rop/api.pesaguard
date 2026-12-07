# Represent payment progress with evidence-backed allocations

Expected payment progress is derived from immutable allocations that link confirmed transactions to one organization-owned expected payment; multiple transaction allocations represent partial payment, and any total above the expected amount is recorded as overpayment on that same payment rather than automatically reused elsewhere. Allocations require validated transaction evidence and never post settlement actions, keeping expected obligations, received transaction facts, and funds movement separate.

Existing reviewer-approved `ManualMatchAssociation` records also remain visible and contribute their reviewed transaction amount to expected-payment progress. Pending reconciliation candidates do not count as receipt evidence. A transaction already linked by a reviewed manual match cannot be allocated again, preventing duplicate recognition while preserving the original association and its review audit.
