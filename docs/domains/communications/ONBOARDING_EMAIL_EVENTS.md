# PesaGuard onboarding email events

Onboarding uses separate messages for application submission and workspace activation. Applicants can sign in while their application is pending, but only an activated workspace or an authorized membership in an active workspace unlocks financial features.

| Committed event | Recipient | Email action |
| --- | --- | --- |
| First verified sign-in | Verified account email | Continue onboarding |
| Explicit Save for Later | Confirmed applicant email | Resume the saved draft; routine autosave does not send email |
| Team invitation issued or resent | Invited email | Accept the expiring invitation; each token rotation has its own delivery key |
| Application submitted or resubmitted | Verified applicant | Track application progress; the receipt explains verification, review and workspace preparation |
| Evidence verification decision | Verified organization owner | Review organization status or documents; no verification-only notice when activation occurs in the same decision |
| Application review starts | Verified applicant | Track progress; no response is needed |
| Information or further verification requested from the applicant | Verified applicant | Open the authenticated portal to review the request; no evidence or internal reviewer notes in the email |
| Further verification accepted or not accepted | Verified applicant | Check status or review feedback |
| Application approved but not active | Verified applicant | Check workspace status; no dashboard CTA until activation |
| Application rejected or withdrawn | Verified applicant | View the authenticated decision or withdrawal |
| Provisioning enters a failed state | Verified applicant | Check workspace status; no new application is needed |
| Workspace fully active | Verified owner with an active owner membership | Open dashboard; connect M-Pesa if skipped, import ledger records, and review matching rules |

Document uploads, optional M-Pesa setup or skip, internal review notes, and representative-only tasks do not generate separate applicant emails. Application expiry is not sent: the current backend has no application-expiry transition producer.

Submission confirmations use the existing submission worker. Review, document verification and activation events use the transactional email outbox: the lifecycle change and the queued email are committed together, while the communications worker handles provider attempts and retries afterward. Replayed events do not add a second notification. An outbox entry or provider acceptance is not proof of inbox delivery.

Before production rollout, exercise the stacked changes in staging with approved test addresses. Submit and resubmit once, request evidence, and then approve and activate. Check the expected outbox rows, Resend or fallback provider status, and that status and dashboard CTAs land on authenticated routes. Verify that approval without activation never sends the dashboard CTA.
