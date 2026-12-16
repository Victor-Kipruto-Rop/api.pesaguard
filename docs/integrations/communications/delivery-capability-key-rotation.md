# Delivery capability key rotation

Configure:

- `PESAGUARD_EMAIL_DELIVERY_ENCRYPTION_KEY`
- `PESAGUARD_EMAIL_DELIVERY_KEY_VERSION`
- previous key and version while draining old capabilities

Deploy the new key before removing the previous key. Test new capabilities,
pending old capabilities, tampered ciphertext, missing keys, and re-encryption.
`reencrypt_delivery_capabilities(session)` re-encrypts valid retained capabilities
without changing their lifecycle or plaintext. Never rotate ordinary deployments
automatically. Retire the old key only after no capabilities refer to its version
or all dependent capabilities are expired/invalidated.
