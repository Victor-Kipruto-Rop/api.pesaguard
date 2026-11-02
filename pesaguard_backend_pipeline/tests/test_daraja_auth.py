import os
import sys
from types import SimpleNamespace

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from shared.daraja.auth_client import DarajaAuthClient
from shared.daraja.circuit_breaker import CircuitBreaker, CircuitOpenError


class DummyResponse:
    def __init__(self, status_code=200, json_data=None, text=""):
        self.status_code = status_code
        self._json_data = json_data or {}
        self.text = text

    def json(self):
        return self._json_data


def test_token_is_cached(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)

    class DummySession:
        def __init__(self):
            self.calls = 0

        def get(self, url, auth=None, timeout=None):
            self.calls += 1
            return DummyResponse(status_code=200, json_data={"access_token": "token-1", "expires_in": 3600})

    session = DummySession()
    client = DarajaAuthClient(
        tenant_id="tenant-a",
        credentials={"consumer_key": "k", "consumer_secret": "s", "base_url": "https://sandbox.safaricom.co.ke"},
        session=session,
    )

    first = client.get_access_token()
    second = client.get_access_token()

    assert first == "token-1"
    assert second == "token-1"
    assert session.calls == 1


def test_401_triggers_refresh(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)

    class DummySession:
        def __init__(self):
            self.oauth_calls = 0
            self.request_calls = 0

        def get(self, url, auth=None, timeout=None):
            self.oauth_calls += 1
            token = "token-1" if self.oauth_calls == 1 else "token-2"
            return DummyResponse(status_code=200, json_data={"access_token": token, "expires_in": 3600})

        def request(self, method, url, headers=None, **kwargs):
            self.request_calls += 1
            if self.request_calls == 1:
                return DummyResponse(status_code=401, json_data={"error": "expired"})
            return DummyResponse(status_code=200, json_data={"ok": True})

    session = DummySession()
    client = DarajaAuthClient(
        tenant_id="tenant-b",
        credentials={"consumer_key": "k", "consumer_secret": "s", "base_url": "https://sandbox.safaricom.co.ke"},
        session=session,
    )

    response = client.request("POST", "https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest", json={"Amount": 10})

    assert response.status_code == 200
    assert session.oauth_calls >= 2
    assert session.request_calls == 2


def test_circuit_breaker_opens_and_recovers_after_a_single_probe():
    current_time = [100.0]
    breaker = CircuitBreaker(
        failure_threshold=2,
        recovery_timeout_seconds=30,
        clock=lambda: current_time[0],
    )

    for _ in range(2):
        with pytest.raises(RuntimeError, match="provider unavailable"):
            breaker.call(lambda: (_ for _ in ()).throw(RuntimeError("provider unavailable")))

    assert breaker.snapshot() == {
        "state": "open",
        "consecutive_failures": 2,
        "retry_after_seconds": 30,
        "probe_in_flight": False,
    }
    with pytest.raises(CircuitOpenError):
        breaker.call(lambda: "not called")

    current_time[0] += 30
    result = breaker.call(lambda: "recovered")

    assert result == "recovered"
    assert breaker.snapshot() == {
        "state": "closed",
        "consecutive_failures": 0,
        "retry_after_seconds": 0,
        "probe_in_flight": False,
    }


def test_circuit_breaker_allows_only_one_half_open_probe():
    from threading import Event, Thread

    current_time = [0.0]
    breaker = CircuitBreaker(
        failure_threshold=1,
        recovery_timeout_seconds=1,
        clock=lambda: current_time[0],
    )
    with pytest.raises(RuntimeError):
        breaker.call(lambda: (_ for _ in ()).throw(RuntimeError("failure")))
    current_time[0] = 1.0
    probe_started = Event()
    release_probe = Event()
    probe_result = []

    def probe():
        return breaker.call(
            lambda: (probe_started.set(), release_probe.wait(timeout=2), "ok")[-1]
        )

    thread = Thread(target=lambda: probe_result.append(probe()))
    thread.start()
    assert probe_started.wait(timeout=1)
    with pytest.raises(CircuitOpenError):
        breaker.call(lambda: "second probe")
    release_probe.set()
    thread.join(timeout=2)

    assert not thread.is_alive()
    assert probe_result == ["ok"]
    assert breaker.snapshot()["state"] == "closed"


def test_in_flight_success_does_not_close_circuit_after_another_call_opens_it():
    from threading import Event, Thread

    breaker = CircuitBreaker(failure_threshold=1, recovery_timeout_seconds=5)
    operation_started = Event()
    release_operation = Event()
    operation_result = []

    def operation():
        return breaker.call(
            lambda: (
                operation_started.set(),
                release_operation.wait(timeout=2),
                "ok",
            )[-1]
        )

    thread = Thread(target=lambda: operation_result.append(operation()))
    thread.start()
    assert operation_started.wait(timeout=1)

    with pytest.raises(RuntimeError, match="provider unavailable"):
        breaker.call(
            lambda: (_ for _ in ()).throw(RuntimeError("provider unavailable"))
        )
    assert breaker.snapshot()["state"] == "open"

    release_operation.set()
    thread.join(timeout=2)

    assert not thread.is_alive()
    assert operation_result == ["ok"]
    assert breaker.snapshot()["state"] == "open"


def test_daraja_request_circuit_breaker_blocks_calls_until_recovery(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    current_time = [10.0]
    breaker = CircuitBreaker(
        failure_threshold=1,
        recovery_timeout_seconds=5,
        clock=lambda: current_time[0],
    )

    class DummySession:
        def __init__(self):
            self.oauth_calls = 0
            self.request_calls = 0

        def get(self, url, auth=None, timeout=None):
            self.oauth_calls += 1
            return DummyResponse(
                status_code=200,
                json_data={"access_token": "token-1", "expires_in": 3600},
            )

        def request(self, method, url, headers=None, **kwargs):
            self.request_calls += 1
            if self.request_calls == 1:
                return DummyResponse(status_code=503)
            return DummyResponse(status_code=200)

    session = DummySession()
    client = DarajaAuthClient(
        tenant_id="tenant-circuit",
        credentials={"consumer_key": "k", "consumer_secret": "s"},
        session=session,
        circuit_breaker=breaker,
    )
    monkeypatch.setattr(
        "shared.daraja.auth_client.retry_with_backoff",
        lambda operation, **_: operation(),
    )

    with pytest.raises(RuntimeError, match="temporary failure"):
        client.request("GET", "https://sandbox.safaricom.co.ke/test")
    with pytest.raises(CircuitOpenError):
        client.request("GET", "https://sandbox.safaricom.co.ke/test")
    assert session.request_calls == 1

    current_time[0] += 5
    response = client.request("GET", "https://sandbox.safaricom.co.ke/test")

    assert response.status_code == 200
    assert session.request_calls == 2
    assert breaker.snapshot()["state"] == "closed"
