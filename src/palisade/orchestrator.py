"""Orchestrator: discover plugins, run scans, dispatch to reporters/notifiers."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from palisade.config import Config
from palisade.errors import PalisadeError
from palisade.intel.cache import IntelCache
from palisade.models import (
    Finding,
    GitHubTarget,
    ImageTarget,
    RepoTarget,
    ScanContext,
    ScanRun,
    Severity,
    Target,
)
from palisade.registry import (
    load_intel_feeds,
    load_notifiers,
    load_reporters,
    load_scanners,
)

log = logging.getLogger("palisade.orchestrator")


class Palisade:
    def __init__(self, config: Config) -> None:
        self.config = config
        self._scanners = load_scanners()
        self._intel_feeds = load_intel_feeds()
        self._reporters = load_reporters()
        self._notifiers = load_notifiers()
        self.cache = IntelCache(config.cache_path())

    # ---- discovery -----------------------------------------------------

    def list_scanners(self) -> list[str]:
        return sorted(self._scanners.keys())

    def list_intel_feeds(self) -> list[str]:
        return sorted(self._intel_feeds.keys())

    def list_reporters(self) -> list[str]:
        return sorted(self._reporters.keys())

    def list_notifiers(self) -> list[str]:
        return sorted(self._notifiers.keys())

    # ---- scanning ------------------------------------------------------

    def scan_repo(self, path: Path) -> ScanRun:
        return self._scan(RepoTarget(path=str(path.resolve())), workspace=path)

    def scan_image(self, reference: str, workspace: Path | None = None) -> ScanRun:
        return self._scan(ImageTarget(reference=reference), workspace=workspace or Path("."))

    def scan_github(self, owner: str, repo: str, workspace: Path | None = None) -> ScanRun:
        return self._scan(GitHubTarget(owner=owner, repo=repo), workspace=workspace or Path("."))

    def _scan(self, target: Target, workspace: Path) -> ScanRun:
        run = ScanRun(targets=[target])
        ctx = ScanContext(
            workspace=workspace.resolve(),
            config=self.config.model_dump(),
            offline=self.config.intel.offline,
            intel_lookup=self.cache.lookup(),
        )
        target_kind = target.kind if isinstance(target.kind, str) else target.kind.value
        for name in self.config.scanners.enabled:
            scanner_cls = self._scanners.get(name)
            if scanner_cls is None:
                log.warning("scanner %r is not registered; skipping", name)
                continue
            scanner = scanner_cls()
            kinds = getattr(scanner, "target_kinds", set())
            kinds_str = {k if isinstance(k, str) else k.value for k in kinds}
            if target_kind not in kinds_str:
                continue
            run.scanners_run.append(name)
            try:
                for finding in scanner.scan(target, ctx):
                    run.findings.append(_coerce_finding(finding))
            except PalisadeError as e:
                run.errors.append(f"{name}: {e}")
            except Exception as e:
                log.exception("scanner %s raised", name)
                run.errors.append(f"{name}: unhandled {type(e).__name__}: {e}")
        run.finished_at = datetime.now(UTC)
        return run

    # ---- intel ---------------------------------------------------------

    def refresh_intel(self, feeds: list[str] | None = None) -> list[Any]:
        targets = feeds or self.config.intel.feeds
        results = []
        for name in targets:
            feed_cls = self._intel_feeds.get(name)
            if feed_cls is None:
                log.warning("intel feed %r is not registered; skipping", name)
                continue
            feed = feed_cls()
            results.append(feed.refresh(self.cache, self._intel_ctx()))
        return results

    def _intel_ctx(self) -> dict[str, Any]:
        return {
            "timeout": self.config.intel.timeout_seconds,
            "offline": self.config.intel.offline,
        }

    # ---- output --------------------------------------------------------

    def report(self, run: ScanRun, fmt: str, sink: IO[str]) -> None:
        reporter_cls = self._reporters.get(fmt)
        if reporter_cls is None:
            raise PalisadeError(f"unknown reporter format: {fmt}")
        reporter_cls().render(run, sink)

    def notify(self, run: ScanRun) -> None:
        threshold = Severity(self.config.severity_threshold)
        findings = run.filter(threshold)
        if not findings:
            return
        coros = []
        for name, cfg in _enabled_notifiers(self.config):
            notifier_cls = self._notifiers.get(name)
            if notifier_cls is None:
                log.warning("notifier %r is not registered", name)
                continue
            coros.append(notifier_cls().notify(run, cfg))
        if coros:
            asyncio.run(_gather(coros))


def _coerce_finding(f: Any) -> Finding:
    if isinstance(f, Finding):
        return f
    return Finding.model_validate(f)


async def _gather(coros: list[Any]) -> None:
    await asyncio.gather(*coros, return_exceptions=True)


def _enabled_notifiers(config: Config) -> list[tuple[str, Any]]:
    enabled = []
    for name in ("github_issue", "slack", "discord", "webhook"):
        cfg = getattr(config.notifiers, name)
        if cfg.enabled:
            enabled.append((name, cfg))
    return enabled
