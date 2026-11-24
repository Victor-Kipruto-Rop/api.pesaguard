# Partner Referrals

Approved partners may create opaque referral links. New links use `/refer/{token}`; existing `/ref/{token}` links remain supported. Referral codes are persisted only as digests. Validation checks link status, expiry, and current partner status, and reveals only the partner's public display name.

Applicants continue through Self-Service Onboarding. A partner referral is attribution, not a third onboarding method; new referral claims store `SELF_SERVICE` as the onboarding method and preserve referral attribution separately. Authenticated referral acceptance preserves the first referral entry. Partners can list and revoke only their own links. Partner APIs do not expose documents, private review data, tenant data, or M-Pesa credentials.
