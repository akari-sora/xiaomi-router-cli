"""Exceptions for expected, reportable failures. `exit_code` is the process exit status (README, Exit codes)."""

from __future__ import annotations

import os
import sys


class RouterError(Exception):
    """The router answered with an error, an unexpected reply, or a check failed."""
    exit_code = 1


class UsageError(RouterError):
    exit_code = 2


class InputRequired(RouterError):
    """A prompt or confirmation was needed but input is off (--no-input, XIAOMI_ROUTER_NO_INPUT=1, no terminal)."""
    exit_code = 3


class AuthRequired(RouterError):
    """No session for this router, the session expired (code 401), or the router refused a login."""
    exit_code = 4


class Unreachable(RouterError):
    """The router did not answer (connection refused, timeout, no route)."""
    exit_code = 6


_no_input = False


def set_no_input(value: bool = True) -> None:
    global _no_input
    _no_input = value


def can_prompt() -> bool:
    """False with --no-input, XIAOMI_ROUTER_NO_INPUT=1, or when stdin is not a terminal."""
    if _no_input or os.environ.get("XIAOMI_ROUTER_NO_INPUT", "") not in ("", "0"):
        return False
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False
