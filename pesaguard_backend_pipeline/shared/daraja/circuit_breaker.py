from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Callable
from typing import Any

from metrics import record_business_metric

logger = logging.getLogger("pesaguard.daraja_circuit_breaker")


class CircuitOpenError(RuntimeError):
    """Raised when a Daraja request is blocked by an open circuit."""

    def __init__(self, retry_after_seconds: int):
        self.retry_after_seconds = max(1, retry_after_seconds)
        super().__init__(
            f"Daraja circuit is open; retry after {self.retry_after_seconds} seconds."
        )


class CircuitBreaker:
    """Thread-safe per-client circuit breaker with a single half-open probe."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(failure_threshold) is not int or failure_threshold < 1:
            raise ValueError("failure_threshold must be a positive integer.")
        if (
            isinstance(recovery_timeout_seconds, bool)
            or not isinstance(recovery_timeout_seconds, (int, float))
            or not math.isfinite(recovery_timeout_seconds)
            or recovery_timeout_seconds <= 0
        ):
            raise ValueError("recovery_timeout_seconds must be finite and positive.")
        if not callable(clock):
            raise ValueError("clock must be callable.")
        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = float(recovery_timeout_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._state = "closed"
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._probe_in_flight = False
        self._generation = 0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            state = self._state
            retry_after = 0
            if state == "open" and self._opened_at is not None:
                remaining = self.recovery_timeout_seconds - (now - self._opened_at)
                if remaining > 0:
                    retry_after = math.ceil(remaining)
                else:
                    state = "half_open"
            return {
                "state": state,
                "consecutive_failures": self._consecutive_failures,
                "retry_after_seconds": retry_after,
                "probe_in_flight": self._probe_in_flight,
            }

    def call(self, operation: Callable[[], Any]) -> Any:
        if not callable(operation):
            raise TypeError("operation must be callable.")
        generation = self._acquire()
        try:
            result = operation()
        except Exception:
            self._record_failure(generation)
            raise
        self._record_success(generation)
        return result

    def _acquire(self) -> int:
        transition = None
        rejection = None
        generation = 0
        with self._lock:
            now = self._clock()
            if self._state == "open":
                assert self._opened_at is not None
                remaining = self.recovery_timeout_seconds - (now - self._opened_at)
                if remaining > 0:
                    rejection = math.ceil(remaining)
                else:
                    self._state = "half_open"
                    self._generation += 1
                    transition = "daraja_circuit_half_open"
            if rejection is None and self._state == "half_open":
                if self._probe_in_flight:
                    rejection = 1
                else:
                    self._probe_in_flight = True
            generation = self._generation
        if transition:
            self._emit_transition(transition, logging.INFO)
        if rejection is not None:
            record_business_metric("daraja_circuit_request_rejected")
            raise CircuitOpenError(rejection)
        return generation

    def _record_failure(self, generation: int) -> None:
        transition = None
        with self._lock:
            if generation != self._generation:
                return
            was_half_open = self._state == "half_open"
            self._probe_in_flight = False
            self._consecutive_failures += 1
            if was_half_open or self._consecutive_failures >= self.failure_threshold:
                self._state = "open"
                self._opened_at = self._clock()
                self._generation += 1
                event = (
                    "daraja_circuit_reopened"
                    if was_half_open
                    else "daraja_circuit_opened"
                )
                transition = event
                failure_count = self._consecutive_failures
        if transition:
            self._emit_transition(
                transition,
                logging.WARNING,
                consecutive_failures=failure_count,
            )

    def _record_success(self, generation: int) -> None:
        transitioned = False
        with self._lock:
            if generation != self._generation:
                return
            transitioned = self._state != "closed"
            self._state = "closed"
            self._consecutive_failures = 0
            self._opened_at = None
            self._probe_in_flight = False
            if transitioned:
                self._generation += 1
        if transitioned:
            self._emit_transition("daraja_circuit_closed", logging.INFO)

    @staticmethod
    def _emit_transition(event: str, level: int, **fields: int) -> None:
        logger.log(
            level,
            "Daraja circuit state changed",
            extra={"event": event, **fields},
        )
        record_business_metric(event)
