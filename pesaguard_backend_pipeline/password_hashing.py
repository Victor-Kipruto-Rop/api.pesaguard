from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 65_536
ARGON2_PARALLELISM = 2
ARGON2_HASH_LENGTH = 32
ARGON2_SALT_LENGTH = 16
ARGON2_PARAMETERS = {
    "time_cost": ARGON2_TIME_COST,
    "memory_cost_kib": ARGON2_MEMORY_COST_KIB,
    "parallelism": ARGON2_PARALLELISM,
    "hash_length": ARGON2_HASH_LENGTH,
    "salt_length": ARGON2_SALT_LENGTH,
    "version": 19,
}

_ARGON2 = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LENGTH,
    salt_len=ARGON2_SALT_LENGTH,
)


def hash_password(password: str) -> str:
    return _ARGON2.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return bool(_ARGON2.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError, TypeError, ValueError):
        return False
