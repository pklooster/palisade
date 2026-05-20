"""Stable fingerprints for deduplicating findings across runs."""

from __future__ import annotations

from hashlib import sha256


def fingerprint(*parts: str) -> str:
    h = sha256()
    for p in parts:
        h.update(p.encode("utf-8", errors="replace"))
        h.update(b"\x00")
    return h.hexdigest()[:32]
