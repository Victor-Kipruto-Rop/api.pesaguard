from __future__ import annotations


class CommunicationError(RuntimeError):
    """Base error for communication operations."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        retryable: bool = False,
        status_code: int | None = None,
        error_name: str | None = None,
        provider_message: str | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.status_code = status_code
        self.error_name = error_name
        self.provider_message = provider_message


class TransientCommunicationError(CommunicationError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "PROVIDER_UNAVAILABLE",
        status_code: int | None = None,
        error_name: str | None = None,
        provider_message: str | None = None,
    ):
        super().__init__(
            message,
            code=code,
            retryable=True,
            status_code=status_code,
            error_name=error_name,
            provider_message=provider_message,
        )


class PermanentCommunicationError(CommunicationError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "COMMUNICATION_REJECTED",
        status_code: int | None = None,
        error_name: str | None = None,
        provider_message: str | None = None,
    ):
        super().__init__(
            message,
            code=code,
            retryable=False,
            status_code=status_code,
            error_name=error_name,
            provider_message=provider_message,
        )
