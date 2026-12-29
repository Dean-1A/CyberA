"""Structured CLI errors with deterministic exit codes."""

from __future__ import annotations


class CliError(Exception):
    """Runtime, network, or API error (exit code 1 by default)."""

    def __init__(
        self,
        message: str,
        *,
        exit_code: int = 1,
        status_code: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.status_code = status_code
        self.error_code = error_code


class UsageError(CliError):
    """Invalid CLI invocation or argument combination (exit code 2)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=2)
