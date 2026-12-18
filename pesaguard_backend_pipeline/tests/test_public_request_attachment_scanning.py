import io

import pytest
from pesaguard.modules.support.attachment_scanning import (
    AttachmentMalwareDetected,
    AttachmentScannerUnavailable,
    scan_request_attachment,
)


class FakeClamSocket:
    def __init__(self, response: bytes):
        self.response = response
        self.sent = bytearray()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def settimeout(self, _timeout):
        pass

    def sendall(self, data: bytes):
        self.sent.extend(data)

    def recv(self, _size: int):
        response, self.response = self.response, b""
        return response


def test_scanner_streams_attachment_and_rewinds_after_clean_result(monkeypatch):
    connection = FakeClamSocket(b"stream: OK\0")
    monkeypatch.setenv("PESAGUARD_CLAMD_HOST", "127.0.0.1")
    monkeypatch.setattr(
        "pesaguard.modules.support.attachment_scanning.socket.create_connection",
        lambda *_args, **_kwargs: connection,
    )
    stream = io.BytesIO(b"sample document")

    scan_request_attachment(stream)

    assert connection.sent.startswith(b"zINSTREAM\0")
    assert b"\0\0\0\x0fsample document" in connection.sent
    assert connection.sent.endswith(b"\0\0\0\0")
    assert stream.tell() == 0


def test_scanner_rejects_detected_malware_and_rewinds(monkeypatch):
    connection = FakeClamSocket(b"stream: Test.Signature FOUND\0")
    monkeypatch.setenv("PESAGUARD_CLAMD_HOST", "127.0.0.1")
    monkeypatch.setattr(
        "pesaguard.modules.support.attachment_scanning.socket.create_connection",
        lambda *_args, **_kwargs: connection,
    )
    stream = io.BytesIO(b"malicious sample")

    with pytest.raises(AttachmentMalwareDetected):
        scan_request_attachment(stream)

    assert stream.tell() == 0


def test_scanner_fails_closed_when_unconfigured(monkeypatch):
    monkeypatch.delenv("PESAGUARD_CLAMD_HOST", raising=False)

    with pytest.raises(AttachmentScannerUnavailable):
        scan_request_attachment(io.BytesIO(b"sample document"))


def test_scanner_rejects_an_incomplete_clean_response(monkeypatch):
    connection = FakeClamSocket(b"stream: OK")
    monkeypatch.setenv("PESAGUARD_CLAMD_HOST", "127.0.0.1")
    monkeypatch.setattr(
        "pesaguard.modules.support.attachment_scanning.socket.create_connection",
        lambda *_args, **_kwargs: connection,
    )

    with pytest.raises(AttachmentScannerUnavailable):
        scan_request_attachment(io.BytesIO(b"sample document"))


def test_scanner_rejects_unexpected_success_text(monkeypatch):
    connection = FakeClamSocket(b"unexpected: OK\0")
    monkeypatch.setenv("PESAGUARD_CLAMD_HOST", "127.0.0.1")
    monkeypatch.setattr(
        "pesaguard.modules.support.attachment_scanning.socket.create_connection",
        lambda *_args, **_kwargs: connection,
    )

    with pytest.raises(AttachmentScannerUnavailable):
        scan_request_attachment(io.BytesIO(b"sample document"))
