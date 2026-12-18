"""Format validation for organization intake, not a registry verification."""

import re

_CHARACTERS = re.compile(r"[A-Za-z0-9./ -]{2,80}")
_BN_YEAR_SERIAL = re.compile(r"BN/[0-9]{4}/[0-9]{6}", re.IGNORECASE | re.ASCII)
_BN_SLASH_ATTEMPT = re.compile(r"^BN(?:\s*/|[- ]?[0-9]{4}\s*[/ -])", re.IGNORECASE | re.ASCII)


def registration_number_error(value: object, country: str | None) -> str | None:
    number = value.strip() if isinstance(value, str) else ""
    if not number:
        return "Enter the business registration number."
    if (
        (country or "").strip().lower() == "kenya"
        and _BN_SLASH_ATTEMPT.match(number)
        and not _BN_YEAR_SERIAL.fullmatch(number)
    ):
        return "Use BN/YYYY/NNNNNN, for example BN/2014/123456."
    if not _CHARACTERS.fullmatch(number) or not re.search(r"[A-Za-z0-9]", number):
        return "Use 2–80 characters from your certificate: letters, numbers, spaces, slashes, periods or hyphens."
    return None
