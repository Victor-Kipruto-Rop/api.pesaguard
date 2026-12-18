"""Fail-closed malware scanning for customer-submitted request attachments."""

from __future__ import annotations

import math
import os
import socket
import struct
from typing import BinaryIO

MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
SCAN_CHUNK_BYTES = 64 * 1024
MAX_SCANNER_RESPONSE_BYTES = 4096


class AttachmentMalwareDetected(RuntimeError):
    """Raised when the scanner reports a malicious attachment."""


class AttachmentScannerUnavailable(RuntimeError):
    """Raised when a clean scan cannot be confirmed."""


def _scanner_configuration() -> tuple[str, int, float]:
    host = os.getenv("PESAGUARD_CLAMD_HOST", "").strip()
    if not host:
        raise AttachmentScannerUnavailable("The request attachment scanner is not configured.")
    try:
        port = int(os.getenv("PESAGUARD_CLAMD_PORT", "3310"))
        timeout = float(os.getenv("PESAGUARD_CLAMD_TIMEOUT_SECONDS", "30"))
    except ValueError as error:
        raise AttachmentScannerUnavailable("The request attachment scanner configuration is invalid.") from error
    if not 1 <= port <= 65535 or not math.isfinite(timeout) or not 0 < timeout <= 120:
        raise AttachmentScannerUnavailable("The request attachment scanner configuration is invalid.")
    return host, port, timeout


def _read_response(connection: socket.socket) -> bytes:
    response = bytearray()
    while len(response) < MAX_SCANNER_RESPONSE_BYTES:
        chunk = connection.recv(min(1024, MAX_SCANNER_RESPONSE_BYTES - len(response)))
        if not chunk:
            break
        response.extend(chunk)
        if b"\0" in chunk:
            return bytes(response).split(b"\0", maxsplit=1)[0].strip()
    raise AttachmentScannerUnavailable("The request attachment scanner returned an invalid response.")


def scan_request_attachment(stream: BinaryIO) -> None:
    """Scan a bounded seekable stream with ClamAV INSTREAM before durable storage."""
    host, port, timeout = _scanner_configuration()
    total_bytes = 0
    try:
        stream.seek(0)
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(b"zINSTREAM\0")
            while chunk := stream.read(SCAN_CHUNK_BYTES):
                total_bytes += len(chunk)
                if total_bytes > MAX_ATTACHMENT_BYTES:
                    raise AttachmentScannerUnavailable("The request attachment exceeds the scan limit.")
                connection.sendall(struct.pack("!I", len(chunk)))
                connection.sendall(chunk)
            connection.sendall(struct.pack("!I", 0))
            result = _read_response(connection)
    except (OSError, TimeoutError) as error:
        raise AttachmentScannerUnavailable("The request attachment scanner could not be reached.") from error
    finally:
        stream.seek(0)

    if result == b"stream: OK":
        return
    if result.startswith(b"stream: ") and result.endswith(b" FOUND"):
        raise AttachmentMalwareDetected("The request attachment did not pass malware scanning.")
    raise AttachmentScannerUnavailable("The request attachment scanner could not confirm a clean result.")
