"""Bounded string similarity helpers for verification checks."""

from __future__ import annotations


def levenshtein_similarity(left: str, right: str) -> float:
    """Return normalized Levenshtein similarity, rejecting unbounded inputs."""
    if len(left) > 512 or len(right) > 512:
        raise ValueError("String comparison exceeds the supported length.")
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    if len(left) < len(right):
        left, right = right, left

    previous_row = list(range(len(right) + 1))
    for left_index, left_character in enumerate(left):
        current_row = [left_index + 1]
        for right_index, right_character in enumerate(right):
            current_row.append(min(
                previous_row[right_index + 1] + 1,
                current_row[right_index] + 1,
                previous_row[right_index] + (left_character != right_character),
            ))
        previous_row = current_row
    return 1.0 - previous_row[-1] / max(len(left), len(right))
