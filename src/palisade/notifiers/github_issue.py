"""Open a GitHub Issue per finding (or a single rollup) when severity threshold is met."""

from __future__ import annotations

import io
import os
from typing import Any

import httpx

from palisade.models import ScanRun, Severity
from palisade.reporters.markdown import MarkdownReporter
from palisade.utils.github_api import _headers


class GitHubIssueNotifier:
    name = "github_issue"

    async def notify(self, run: ScanRun, config: Any) -> None:
        cfg = _cfg(config)
        if not cfg.get("enabled"):
            return
        repo = cfg.get("repo") or os.environ.get("GITHUB_REPOSITORY")
        if not repo or "/" not in repo:
            return
        owner, name = repo.split("/", 1)
        threshold = Severity(cfg.get("severity_threshold", "high"))
        findings = run.filter(threshold)
        if not findings:
            return
        body = _render_body(run)
        title = f"[palisade] {len(findings)} new {threshold.value}+ finding(s)"
        url = f"https://api.github.com/repos/{owner}/{name}/issues"
        labels = list(cfg.get("labels", ["security", "palisade"]))
        async with httpx.AsyncClient(timeout=15.0, headers=_headers()) as client:
            await client.post(url, json={"title": title, "body": body, "labels": labels})


def _render_body(run: ScanRun) -> str:
    sink = io.StringIO()
    MarkdownReporter().render(run, sink)
    return sink.getvalue()[:60000]


def _cfg(config: Any) -> dict:
    if hasattr(config, "model_dump"):
        return config.model_dump()
    if isinstance(config, dict):
        return config
    return {}
