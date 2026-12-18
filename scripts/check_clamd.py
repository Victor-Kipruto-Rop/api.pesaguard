"""Verify the configured private scanner with clean and EICAR test bytes."""

from __future__ import annotations

import os
import socket
import sys
from io import BytesIO

from pesaguard.modules.support.attachment_scanning import (
    AttachmentMalwareDetected,
    AttachmentScannerUnavailable,
    scan_request_attachment,
)

EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def main() -> int:
    host = os.getenv("PESAGUARD_CLAMD_HOST", "").strip()
    port = int(os.getenv("PESAGUARD_CLAMD_PORT", "3310"))
    if not host:
        print("Scanner host is not configured.", file=sys.stderr)
        return 2
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(5)
            connection.sendall(b"zPING\0")
            if connection.recv(32).strip(b"\0\r\n ") != b"PONG":
                raise AttachmentScannerUnavailable("Scanner did not answer PING.")
        scan_request_attachment(BytesIO(b"PesaGuard clean scanner test"))
        try:
            scan_request_attachment(BytesIO(EICAR))
        except AttachmentMalwareDetected:
            print("Scanner ready: clean input accepted; EICAR test input rejected.")
            return 0
        raise AttachmentScannerUnavailable("Scanner accepted the EICAR test input.")
    except (OSError, AttachmentScannerUnavailable) as error:
        print(f"Scanner check failed: {type(error).__name__}.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
