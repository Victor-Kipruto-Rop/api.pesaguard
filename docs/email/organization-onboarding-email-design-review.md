# Organization onboarding email design review

All 13 onboarding/catalog notifications have dedicated layout compositions in
`email_catalog_design.py`. Shared primitives provide PesaGuard identity and
responsive email utility; each template retains a distinct purpose and hierarchy.

| ID | Design purpose |
|---|---|
|16|Operations intake record with requester, context, and admin action|
|17|Reassuring request receipt with reference and next step|
|18|Formal submission receipt|
|19|Review progress sequence and current stage|
|20|Document receipt and pending-review state|
|21|Clear replacement/action notice|
|22|Action-required grouped information checklist|
|23|Formal approval distinct from activation|
|24|Respectful factual decision and available options|
|25|Provisioning progress record|
|26|Operational readiness and access handover|
|27|Internal technical incident layout|
|28|Concise previous/new status lifecycle change|

Visual verification status:
- Local catalog rendering tests pass.
- Desktop/mobile browser screenshot evidence is not claimed.
- Real Gmail/Outlook/Apple Mail rendering remains a provider/client external check.
