import base64
import hashlib

import pytest
from cryptography.fernet import Fernet

from data_protection import (
    decrypt_value,
    encrypt_value,
    protect_payload,
    rotate_encrypted_value,
    tokenize_identifier,
    unprotect_payload,
)


def test_sensitive_payload_values_are_encrypted_and_round_trip():
    payload = {"TransID": "tx-1", "MSISDN": "254700000000", "nested": {"account_number": "1234"}}
    protected = protect_payload(payload)

    assert protected["MSISDN"].startswith("enc:v2:")
    assert protected["nested"]["account_number"].startswith("enc:v2:")
    assert "254700000000" not in str(protected)
    assert unprotect_payload(protected) == payload


def test_aes_gcm_envelope_authenticates_ciphertext(monkeypatch):
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "test-key")
    encrypted = encrypt_value({"private": "value"})

    assert encrypted.startswith("enc:v2:")
    assert decrypt_value(encrypted) == {"private": "value"}

    prefix, encoded = encrypted.split(":", 2)[1:]
    ciphertext = bytearray(base64.urlsafe_b64decode(encoded))
    ciphertext[-1] ^= 1
    tampered = f"enc:{prefix}:" + base64.urlsafe_b64encode(ciphertext).decode("ascii")

    with pytest.raises(ValueError, match="Unable to decrypt"):
        decrypt_value(tampered)


def test_legacy_fernet_envelope_decrypts_and_rotation_upgrades_to_aes_gcm(monkeypatch):
    monkeypatch.setenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", "legacy-key")
    monkeypatch.delenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS", raising=False)
    legacy_key = base64.urlsafe_b64encode(
        hashlib.sha256(b"legacy-key").digest()
    )
    plaintext = b'"legacy-secret"'
    legacy = "enc:v1:" + Fernet(legacy_key).encrypt(plaintext).decode("ascii")

    assert decrypt_value(legacy) == "legacy-secret"
    rotated = rotate_encrypted_value(legacy)
    assert rotated.startswith("enc:v2:")
    assert decrypt_value(rotated) == "legacy-secret"


def test_plaintext_passthrough_does_not_require_encryption_configuration(monkeypatch):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("PESAGUARD_PAYLOAD_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("PROVIDER_ENCRYPTION_KEY", raising=False)
    assert decrypt_value("non-encrypted-value") == "non-encrypted-value"


def test_identifier_tokens_are_deterministic_without_revealing_plaintext():
    first = tokenize_identifier("254700000000")
    second = tokenize_identifier("254700000000")

    assert first == second
    assert first.startswith("tok:v1:")
    assert "254700000000" not in first