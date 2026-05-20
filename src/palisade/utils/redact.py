"""Redact secrets before they're written into evidence fields."""

from __future__ import annotations


def redact_secret(s: str, keep: int = 4) -> str:
    """Keep the first/last `keep` characters; replace the middle with stars."""
    if len(s) <= keep * 2:
        return "*" * len(s)
    return f"{s[:keep]}{'*' * (len(s) - keep * 2)}{s[-keep:]}"


def redact_line(line: str, secret: str, keep: int = 4) -> str:
    if not secret:
        return line
    return line.replace(secret, redact_secret(secret, keep))
