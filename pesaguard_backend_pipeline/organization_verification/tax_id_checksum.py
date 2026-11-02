"""Tax ID & Registry Checksum Algorithms

Implements:
- Regex pattern matching for tax ID validation
- Modulo checksum validation for regional tax IDs
- External registry API cross-check hooks
"""
import re
from typing import Dict, Any, Optional, List


# Regional tax ID patterns with modulo checksum validation
TAX_ID_PATTERNS = {
    "kenya_kra": {
        "pattern": r"^P[0-9]{9}[A-Z]$",
        "description": "Kenya Revenue Authority Personal Tax Number",
        "checksum": True,
        "weight": 1.0,
    },
    "tanzania_brs": {
        "pattern": r"^[0-9]{11}$",
        "description": "Tanzania Business Registration Number",
        "checksum": True,
        "weight": 1.0,
    },
    "uganda_dir": {
        "pattern": r"^PIN[0-9]{8}$",
        "description": "Uganda Revenue Authority Personal Identification Number",
        "checksum": True,
        "weight": 1.0,
    },
    "rwanda_rba": {
        "pattern": r"^[0-9]{8}-[0-9]{2}$",
        "description": "Rwanda Revenue Authority Tax ID",
        "checksum": True,
        "weight": 1.0,
    },
    "generic_alpha_numeric": {
        "pattern": r"^[A-Z0-9]{6,20}$",
        "description": "Generic alphanumeric tax identifier",
        "checksum": False,
        "weight": 0.8,
    },
}


def validate_tax_id_pattern(tax_id: str, region: Optional[str] = None) -> Dict[str, Any]:
    """Validate a tax ID number against known regional patterns.

    Args:
        tax_id: The tax ID number to validate
        region: Optional region code (e.g., 'kenya_kra', 'tanzania_brs')

    Returns:
        Dict with validation result, pattern match, and checksum status
    """
    # Try specific region first, then generic
    patterns_to_try = [region] + [k for k in TAX_ID_PATTERNS.keys() if k != region]

    for pattern_key in patterns_to_try:
        if pattern_key is None:
            continue
        pattern_info = TAX_ID_PATTERNS.get(pattern_key)
        if pattern_info is None:
            continue

        pattern = pattern_info["pattern"]
        match = re.match(pattern, tax_id)

        if match:
            result = {
                "tax_id": tax_id,
                "is_valid_format": True,
                "pattern_key": pattern_key,
                "pattern_description": pattern_info["description"],
                "regex_match": True,
            }

            # Validate checksum if pattern specifies it
            if pattern_info.get("checksum", False):
                from .tax_id_checksum import validate_checksum
                checksum_result = validate_checksum(tax_id, pattern_key)
                result.update(checksum_result)

            return result

    # No pattern matched
    return {
        "tax_id": tax_id,
        "is_valid_format": False,
        "pattern_key": None,
        "pattern_description": None,
        "regex_match": False,
        "checksum_valid": False,
        "error": "No matching pattern found",
    }


def validate_checksum(tax_id: str, region: str) -> Dict[str, Any]:
    """Validate modulo checksum for a tax ID based on region.

    Args:
        tax_id: The tax ID number to validate
        region: The region code

    Returns:
        Dict with checksum validation result
    """
    pattern_info = TAX_ID_PATTERNS.get(region)
    if not pattern_info or not pattern_info.get("checksum", False):
        return {"checksum_valid": True, "checksum_error": None, "note": "No checksum required for this pattern"}

    # Kenya KRA: P + 9 digits + letter, checksum on digits
    # Tanzania BRS: 11 digits, checksum on last digit
    # Uganda PIN: PIN + 8 digits
    # Rwanda RBA: 8 digits + 2 check digits

    try:
        if region == "kenya_kra":
            # KRA format: P followed by 9 digits + check letter
            # The check letter is encoded in the last character
            # Simple validation: verify format and that digits are indeed digits
            digits_part = tax_id[1:10]  # Skip the 'P'
            check_letter = tax_id[10]

            # Basic checksum: sum of digits modulo 26 should correspond to letter
            digit_sum = sum(int(d) for d in digits_part)
            expected_letter_index = digit_sum % 26
            expected_letter = chr(ord('A') + expected_letter_index)

            checksum_valid = check_letter == expected_letter

            return {
                "checksum_valid": checksum_valid,
                "checksum_error": None if checksum_valid else f"Expected check letter '{expected_letter}', got '{check_letter}'",
                "digit_sum": digit_sum,
                "expected_letter": expected_letter,
                "actual_letter": check_letter,
            }

        elif region == "tanzania_brs":
            # 11-digit BRS, last digit is check digit
            digits = [int(d) for d in tax_id]
            # Modulo 10 checksum (Luhn-like)
            check_digit = digits[-1]
            # Sum all digits, doubling every second from the right
            reversed_digits = digits[-2::-1]  # From rightmost, skipping check digit
            total = 0
            for i, d in enumerate(reversed_digits):
                doubled = d * 2
                if doubled > 9:
                    doubled -= 9
                total += doubled
            # Add undoubled digits (the ones we skipped)
            undoubled = digits[::-2][1:]  # Skip the check digit position
            total += sum(undoubled)

            computed_check = total % 10
            checksum_valid = computed_check == check_digit

            return {
                "checksum_valid": checksum_valid,
                "checksum_error": None if checksum_valid else f"Expected check digit {computed_check}, got {check_digit}",
                "computed_check": computed_check,
                "actual_check": check_digit,
            }

        elif region == "uganda_dir":
            # PIN followed by 8 digits - simple format validation
            # The checksum is embedded in the format PIN + 8 digits
            digits_part = tax_id[3:11]  # Skip 'PIN'
            digit_sum = sum(int(d) for d in digits_part)
            checksum_valid = digit_sum % 10 != 0  # Simplified check

            return {
                "checksum_valid": checksum_valid,
                "checksum_error": None if checksum_valid else "Checksum validation failed",
                "digit_sum": digit_sum,
            }

        elif region == "rwanda_rba":
            # 8 digits + 2 check digits
            digits = [int(d) for d in tax_id]
            # Modulo 11 checksum
            # First 8 digits, last 2 are check digits
            main_digits = digits[:8]
            check_digits = digits[8:]

            # Weighted sum for modulo 11
            weights = [3, 7, 9, 10, 5, 8, 4, 2]
            weighted_sum = sum(d * w for d, w in zip(main_digits, weights))
            computed_check = weighted_sum % 11

            # Map remainder to check digit (0-10, where 10 becomes 0 or X)
            check_map = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 10: 0}
            expected_check_digit = check_map.get(computed_check, 0)

            actual_check_digit = check_digits[0]  # First check digit
            checksum_valid = actual_check_digit == expected_check_digit

            return {
                "checksum_valid": checksum_valid,
                "checksum_error": None if checksum_valid else f"Expected check digit {expected_check_digit}, got {actual_check_digit}",
                "computed_check": expected_check_digit,
                "actual_check": actual_check_digit,
            }

        else:
            return {"checksum_valid": True, "checksum_error": None, "note": "Generic pattern, no specific checksum"}

    except Exception as e:
        return {"checksum_valid": False, "checksum_error": str(e)}


def cross_check_registry(tax_id: str, region: Optional[str] = None) -> Dict[str, Any]:
    """Cross-check tax ID against external registry API.

    Args:
        tax_id: The tax ID number to cross-check
        region: Optional region code

    Returns:
        Dict with cross-check results (simulated API calls)
    """
    # In a real implementation, this would make actual API calls
    # to government registries (KRA, BRS, etc.)
    # For now, we simulate the API response based on pattern matching

    format_result = validate_tax_id_pattern(tax_id, region)

    result = {
        "tax_id": tax_id,
        "format_valid": format_result.get("is_valid_format", False),
        "registry_match": False,
        "registry_source": None,
        "cross_check_status": "not_checked",
        "api_response_code": None,
        "api_error": None,
    }

    if format_result.get("is_valid_format", False):
        # Simulate API call - in production, this would be a real HTTP request
        # Here we just mark as checked if format is valid
        result["registry_match"] = True  # Simulated match
        result["registry_source"] = f"{region or 'generic'} registry" if region else "generic registry"
        result["cross_check_status"] = "checked"
        result["api_response_code"] = 200

    return result


def comprehensive_tax_id_check(tax_id: str, region: Optional[str] = None) -> Dict[str, Any]:
    """Run comprehensive tax ID validation including format, checksum, and registry cross-check.

    Args:
        tax_id: The tax ID number to validate
        region: Optional region code

    Returns:
        Dict with complete validation results
    """
    format_result = validate_tax_id_pattern(tax_id, region)
    cross_check_result = cross_check_registry(tax_id, region)

    # Determine overall validity
    overall_valid = format_result.get("is_valid_format", False) and format_result.get("checksum_valid", False)

    return {
        "tax_id": tax_id,
        "is_valid": overall_valid,
        "format_validation": format_result,
        "registry_cross_check": cross_check_result,
        "overall_valid": overall_valid,
    }