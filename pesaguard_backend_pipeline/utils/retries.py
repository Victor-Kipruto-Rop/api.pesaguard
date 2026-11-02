from __future__ import annotations

import random
import math
import time
from typing import Callable, TypeVar

T = TypeVar("T")


def calculate_backoff_delay(
    attempt: int,
    *,
    base: float = 0.5,
    max_backoff: float = 30,
    jitter: str = "full",
    random_value: float | None = None,
) -> float:
    """Return one bounded exponential-backoff delay."""
    if type(attempt) is not int or attempt < 0:
        raise ValueError("attempt must be a non-negative integer")
    if (
        isinstance(base, bool)
        or isinstance(max_backoff, bool)
    ):
        raise ValueError("backoff values must be finite and non-negative")
    try:
        base_value = float(base)
        cap = float(max_backoff)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("backoff values must be finite and non-negative") from exc
    if not math.isfinite(base_value) or not math.isfinite(cap) or base_value < 0 or cap < 0:
        raise ValueError("backoff values must be finite and non-negative")
    if base_value == 0 or cap == 0:
        backoff = 0.0
    elif attempt >= math.ceil(math.log2(cap) - math.log2(base_value)):
        backoff = cap
    else:
        backoff = math.ldexp(base_value, attempt)
    if jitter == "full":
        sample = random.random() if random_value is None else random_value
        if (
            isinstance(sample, bool)
            or not isinstance(sample, (int, float))
            or not math.isfinite(float(sample))
            or not 0 <= sample <= 1
        ):
            raise ValueError("random_value must be between 0 and 1")
        return max(0.0, float(sample) * backoff)
    if jitter in {"none", "off"}:
        return max(0.0, backoff)
    raise ValueError("unsupported jitter strategy")


def retry_with_backoff(
    fn: Callable[[], T],
    retries: int = 5,
    base: float = 0.5,
    max_backoff: float = 30,
    jitter: str = "full",
) -> T:
    """Execute fn with exponential backoff and optional jitter."""
    if retries < 0:
        raise ValueError("retries must be >= 0")

    attempt = 0
    while True:
        try:
            return fn()
        except Exception:
            if attempt >= retries:
                raise

            sleep_for = calculate_backoff_delay(
                attempt,
                base=base,
                max_backoff=max_backoff,
                jitter=jitter,
            )
            time.sleep(sleep_for)
            attempt += 1
