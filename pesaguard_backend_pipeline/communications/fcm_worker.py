"""Compatibility entrypoint for the canonical FCM outbox worker."""

from __future__ import annotations

import sys

from pesaguard.workers.notifications import fcm_worker as _implementation

sys.modules[__name__] = _implementation

if __name__ == "__main__":
    _implementation.main()
