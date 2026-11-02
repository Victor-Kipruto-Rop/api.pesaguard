# Onboarding document storage and verification

## Runtime configuration

Configure these values in the protected API and RQ worker environment:

- `CLOUDFLARE_R2_ACCOUNT_ID`
- `CLOUDFLARE_R2_ACCESS_KEY_ID`
- `CLOUDFLARE_R2_SECRET_ACCESS_KEY`
- `CLOUDFLARE_R2_BUCKET=pesaguard-compliance-vault`
- `CLOUDFLARE_R2_ENDPOINT` (optional; must be the account's HTTPS R2 endpoint)
- `CLOUDFLARE_R2_BUCKET_LOCK_CONFIGURED=true`

For local Compose, `infra/unified.env` may provide the equivalent `R2_ACCOUNT_ID`,
`R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET_NAME`,
`R2_OBJECT_PREFIX`, and `R2_ENDPOINT` names; Compose passes them only to the API
and RQ worker. The bucket name is separate from the optional object prefix. Set
`R2_BUCKET_LOCK_CONFIGURED=true` only after an operator has configured and verified
the approved bucket-lock retention rule for the compliance vault. The application
defaults this attestation to false and remains fail-closed until it is confirmed.
R2 object-lock operations are not available through the S3-compatible API used by
this service.
Objects receive unique tenant-scoped keys under `orgs/{tenant_id}/documents/`;
updates never overwrite an existing key. Removing an evidence record detaches its
database reference but does not bypass bucket retention or delete the immutable
object. Configure the approved retention and lifecycle policy out of band.

Keep R2 credentials out of source control, frontend bundles, and logs. The API and
worker need the same bucket and credentials. RQ and the tenant-scoped database
remain required for work to survive browser closure and API connection loss.

## Verification behavior

Uploads are streamed into a bounded temporary spool, hashed, validated, and written
to R2. The tenant-scoped database reference and `processing` storage state are
committed before the R2 write; the state becomes `stored` only after the object
write succeeds. A submission is queued only when all required evidence is stored.
The RQ worker downloads the object, verifies its SHA-256 and signature, runs local
OCR/metadata checks, and persists non-sensitive check outcomes on the job. Exact
SHA-256 duplicates are detected only within the tenant; this does not detect
modified copies of the same document.

Once the authenticated user has validated the KRA PIN and submitted all required,
securely stored evidence, they can continue through the remaining onboarding
configuration while the verification job and admin review proceed asynchronously.
The wizard does not treat submission or background checks as approval. Workspace
activation and dashboard access remain blocked until an authorized reviewer
approves the organization; failed or unavailable verification jobs must be
retried or resolved before the wizard can advance past the document step.

The certificate of incorporation, memorandum/articles, and beneficial-ownership
disclosure are required for every organization type and registration status. A
regulatory license is additionally required when a regulated sector is selected.

Ownership records and authorized-representative declarations are saved in the
authenticated user's tenant-scoped onboarding profile in the database. These
declarations are encrypted at rest, included in the verification submission
manifest, and shown in the authorized review detail. Editing them invalidates a
previous verification approval. A representative declaration does not create a
user account, invite a team member, grant permissions, or verify identity.

The production API/worker images and local development API/worker image install
Tesseract OCR and the Python imaging/PDF dependencies. PDFs with an embedded text
layer use local text extraction without rendering or OCR; image-only PDF pages and
image uploads use local Tesseract OCR. Documents are not sent to an external OCR
service. Processing time depends on file size, page count, and image quality; the
worker enforces a per-page OCR timeout and page/pixel limits.
Company-name OCR matching uses normalized Levenshtein similarity with an 85%
threshold against a complete OCR line; registration numbers must match on token
boundaries. For certificates of incorporation, a labelled OCR incorporation date
must match the organization profile date; an unavailable or mismatched date requires
review. Editing-software metadata, file metadata predating incorporation, duplicate
hashes, other OCR mismatches, and invalid PIN checksums also require review. JPEG
uploads receive an Error Level Analysis summary; it is informational only and must
not be treated as proof of tampering or authenticity. Missing OCR results,
unsupported metadata, or processing errors must not result in automatic approval.

The existing KRA integration verifies PIN status and compares the returned
taxpayer name locally with the declared organization name. An active PIN with a
name discrepancy is allowed to continue to evidence review, but the worker records
a `registry_name_match` review check; it is not an organization approval. The
organization-verification business-registry check remains unavailable because no
BRS/eCitizen provider is configured. Do not treat document checks or KRA PIN
validation as a substitute for that official registry check.

Automated checks are review signals, not proof of authenticity, and **only an
authorized human reviewer can mark an organization verified**.

The verification page hydrates status on entry and polls every five seconds while
open. The API also enforces the verification gate; client-side navigation state is
not an authorization boundary.
