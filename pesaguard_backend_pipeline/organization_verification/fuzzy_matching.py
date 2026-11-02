"""Fuzzy-Matching & Cross-Validation Algorithms

Implements:
- Levenshtein Distance / Jaro-Winkler Similarity
- Flag discrepancy if similarity < 85%
"""
from typing import Dict, Any, List, Optional, Tuple


def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        s1, s2 = s2, s1
    if len(s2) == 0:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def jaro_winkler_similarity(s1: str, s2: str, winkler_scale: float = 0.1) -> float:
    """Compute Jaro-Winkler similarity between two strings."""
    # Handle empty strings
    if not s1 and not s2:
        return 1.0
    if not s1 or not s2:
        return 0.0

    # Compute Jaro similarity
    s1_len, s2_len = len(s1), len(s2)

    # Maximum distance for matching characters
    match_distance = max(s1_len, s2_len) // 2 - 1

    # Find matching characters in s1
    s1_matches = [False] * s1_len
    s2_matches = [False] * s2_len

    matches = 0
    transpositions = 0

    for i in range(s1_len):
        start = max(0, i - match_distance)
        end = min(s2_len, i + match_distance + 1)
        for j in range(start, end):
            if not s2_matches[j] and s1[i] == s2[j]:
                s1_matches[i] = True
                s2_matches[j] = True
                matches += 1
                break

    if matches == 0:
        return 0.0

    # Count transpositions
    k = 0
    for i in range(s1_len):
        if s1_matches[i]:
            while not s2_matches[k]:
                k += 1
            if s1[i] == s2[k]:
                transpositions += 1
                break
            k += 1

    # Jaro similarity
    jaro = (matches / s1_len + matches / s2_len + (matches - transpositions / 2) / matches) / 3

    # Jaro-Winkler adjustment
    prefix_len = 0
    for i in range(min(4, len(s1), len(s2))):
        if s1[i] == s2[i]:
            prefix_len += 1
        else:
            break

    return jaro + (prefix_len * winkler_scale * (1 - jaro))


def levenshtein_similarity(s1: str, s2: str) -> float:
    """Compute normalized Levenshtein similarity (0-1, where 1 is identical)."""
    if not s1 and not s2:
        return 1.0
    if not s1 or not s2:
        return 0.0
    max_len = max(len(s1), len(s2))
    distance = levenshtein_distance(s1, s2)
    return 1.0 - (distance / max_len)


def compare_strings(s1: str, s2: str, threshold: float = 0.85) -> Dict[str, Any]:
    """Compare two strings using multiple similarity methods.

    Args:
        s1: First string
        s2: Second string
        threshold: Similarity threshold (default 0.85 = 85%)

    Returns:
        Dict with similarity scores and match status
    """
    jaro_sim = jaro_winkler_similarity(s1, s2)
    lev_sim = levenshtein_similarity(s1, s2)

    # Use the higher of the two similarities
    overall_sim = max(jaro_sim, lev_sim)

    return {
        "s1": s1,
        "s2": s2,
        "jaro_winkler_similarity": round(jaro_sim, 4),
        "levenshtein_similarity": round(lev_sim, 4),
        "overall_similarity": round(overall_sim, 4),
        "matches_threshold": overall_sim >= threshold,
        "threshold": threshold,
        "is_match": overall_sim >= threshold,
    }


def fuzzy_match_company_names(extracted_name: str, registered_name: str, threshold: float = 0.85) -> Dict[str, Any]:
    """Compare OCR-extracted company name with registered company name.

    Args:
        extracted_name: Name extracted from document OCR
        registered_name: Name registered in official records
        threshold: Similarity threshold (default 85%)

    Returns:
        Dict with comparison results and compliance flag
    """
    result = compare_strings(extracted_name, registered_name, threshold)

    # Additional business logic
    name_too_short = len(extracted_name.strip()) < 3
    name_too_long = len(extracted_name.strip()) > 100

    return {
        **result,
        "extracted_name": extracted_name,
        "registered_name": registered_name,
        "name_too_short": name_too_short,
        "name_too_long": name_too_long,
        "compliant": result["is_match"] and not name_too_short and not name_too_long,
        "requires_review": not result["is_match"] or name_too_short or name_too_long,
    }