import pytest

from string_matching import levenshtein_similarity


def test_levenshtein_similarity_uses_normalized_edit_distance():
    assert levenshtein_similarity("abcdefghijklmnopqrst", "abxdefgXijklmnopqrsY") == 0.85


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("same", "same", 1.0),
        ("", "name", 0.0),
        ("", "", 1.0),
    ],
)
def test_levenshtein_similarity_handles_empty_and_exact_values(left, right, expected):
    assert levenshtein_similarity(left, right) == expected
