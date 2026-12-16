"""Typed error hierarchy for preopen's three-state exit contract (0 / 1 / 2)."""

from __future__ import annotations


class PreopenError(Exception):
    """Base error with machine-readable code and exit code."""

    exit_code: int = 2

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class UnableError(PreopenError):
    """Invalid args, missing target, symlink rejection, or create-only output error (exit code 2)."""

    exit_code = 2
