"""Identity email normalization and validation."""

from __future__ import annotations

import re


def normalize_email(value: object) -> str | None:
    """Return a trimmed, lowercase email when it meets the identity input policy."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if len(normalized) > 254 or any(ord(char) < 33 for char in normalized):
        return None
    if not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}", normalized):
        return None
    return normalized
