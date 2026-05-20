"""Minimal GitHub REST client used by the github_config scanner and github_issue notifier.

Reads the token from $GITHUB_TOKEN (preferred) or $GH_TOKEN. Unauthenticated calls
are allowed but rate-limited; we surface 401/403 errors to the caller.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_TIMEOUT = 20.0
USER_AGENT = "palisade-scanner"


def _token() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")


def _headers(token: str | None = None) -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    tok = token or _token()
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


class GitHubClient:
    def __init__(
        self,
        token: str | None = None,
        base_url: str = "https://api.github.com",
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._client = httpx.Client(base_url=base_url, headers=_headers(token), timeout=timeout)

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def close(self) -> None:
        self._client.close()

    def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return self._client.get(path, **kwargs)

    def post(self, path: str, json: dict[str, Any] | None = None) -> httpx.Response:
        return self._client.post(path, json=json)

    def repo(self, owner: str, repo: str) -> dict[str, Any] | None:
        r = self.get(f"/repos/{owner}/{repo}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    def branch_protection(self, owner: str, repo: str, branch: str) -> dict[str, Any] | None:
        r = self.get(f"/repos/{owner}/{repo}/branches/{branch}/protection")
        # 401 = no auth, 403 = auth but no permission, 404 = no protection set
        if r.status_code in (401, 403, 404):
            return None
        r.raise_for_status()
        return r.json()

    def codeowners(self, owner: str, repo: str) -> str | None:
        for path in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
            r = self.get(f"/repos/{owner}/{repo}/contents/{path}")
            if r.status_code == 200:
                return r.json().get("path")
        return None

    def workflows(self, owner: str, repo: str) -> list[dict[str, Any]]:
        r = self.get(f"/repos/{owner}/{repo}/actions/workflows")
        if r.status_code != 200:
            return []
        return r.json().get("workflows", [])

    def file_contents(self, owner: str, repo: str, path: str, ref: str | None = None) -> str | None:
        params = {"ref": ref} if ref else None
        r = self.get(f"/repos/{owner}/{repo}/contents/{path}", params=params)
        if r.status_code != 200:
            return None
        data = r.json()
        if isinstance(data, list):
            return None
        if data.get("encoding") == "base64":
            import base64

            return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        return data.get("content")
